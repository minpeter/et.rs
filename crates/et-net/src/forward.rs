use std::collections::VecDeque;
use std::io::{self};
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;

use crossbeam_channel as channel;
use std::time::{Duration, Instant};

use et_core::packet::Packet;
use et_core::proto::{PortForwardData, PortForwardSourceRequest, TerminalPacketType};
use prost::Message;

use crate::forward_endpoint::{Endpoint, ResolvedEndpoint};
use crate::forward_io::BoundSource;
#[cfg(windows)]
use crate::forward_io::{spawn_listener, ListenerStop};
#[cfg(unix)]
use crate::forward_worker::poll::{
    Engine, EngineFd, HandoverLink, ListenerEntry, ListenerRegistry, ServiceError,
};
pub use crate::forward_worker::PeerLink;

/// Opens forwarded Unix destinations somewhere other than this process, e.g.
/// from the terminal's SSH login session (EternalTerminal #934).
#[cfg(unix)]
pub trait UnixConnector: Send + Sync {
    fn connect_unix(&self, path: &std::path::Path) -> io::Result<std::os::unix::net::UnixStream>;
}
use crate::forward_worker::{
    command_channel, run, Command, CommandSender, TryCommandError, WorkerChannels,
};

const CHANNEL_CAPACITY: usize = 256;
/// How many outbound packets the Unix poll worker holds itself when the
/// session has not drained the channel yet, before it blocks.
#[cfg(unix)]
pub(crate) const CHANNEL_SPILL_LIMIT: usize = CHANNEL_CAPACITY;
/// Maximum reverse listeners owned by one terminal session, after DNS fanout
/// and address deduplication.
pub const MAX_SESSION_LISTENERS: usize = 32;
pub(crate) const RESOLVER_WORKERS: usize = 4;
pub(crate) const RESOLVER_QUEUE_CAPACITY: usize = 16;
pub const FORWARD_TIMEOUT_SENTINEL: &str = "\nET_ERR:FORWARD_TIMEOUT";

pub fn encode_forward_timeout(message: &str) -> String {
    format!("{message}{FORWARD_TIMEOUT_SENTINEL}")
}

/// Returns true when an outbound forwarding packet carries no user payload
/// bytes and no error — only a clean EOF/close notification or a receive-window
/// credit update. Dropping such a control packet after the remote session has
/// already ended cleanly (for example, `ssh-agent` closing right as `ssh-add`
/// exits) loses no forwarding data.
pub fn is_benign_teardown_packet(packet: &Packet) -> bool {
    if packet.header() != TerminalPacketType::PortForwardData as u8 {
        return false;
    }
    let Ok(data) = PortForwardData::decode(packet.payload()) else {
        return false;
    };
    let has_data = data
        .buffer
        .as_deref()
        .is_some_and(|bytes| !bytes.is_empty());
    let has_error = data.error.as_deref().is_some_and(|msg| !msg.is_empty());
    !has_data
        && !has_error
        && (data.closed == Some(true) || data.half_close == Some(true) || data.window.is_some())
}

pub(crate) fn is_abandoned_outbound(entry: &Outbound) -> bool {
    match entry {
        Ok(packet) => !is_benign_teardown_packet(packet),
        Err(_) => true,
    }
}

pub fn decode_forward_timeout(message: &str) -> Option<&str> {
    message.strip_suffix(FORWARD_TIMEOUT_SENTINEL)
}

pub trait ForwardResolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<std::net::SocketAddr>>;

    #[cfg(unix)]
    fn listen_tcp_as_user(
        &self,
        address: std::net::SocketAddr,
        uid: u32,
        gid: u32,
        deadline: Instant,
    ) -> io::Result<std::net::TcpListener> {
        crate::user_socket_ops::listen_tcp_as_user_deadline(address, uid, gid, deadline)
    }
}

struct ResolverRequest {
    resolver: Arc<dyn ForwardResolver>,
    host: String,
    port: u16,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    result: mpsc::SyncSender<io::Result<Vec<std::net::SocketAddr>>>,
}

struct ResolverQueue {
    requests: Mutex<VecDeque<ResolverRequest>>,
    changed: Condvar,
}

pub(crate) struct ResolverExecutor {
    queue: Arc<ResolverQueue>,
    _workers: Vec<JoinHandle<()>>,
}

impl ResolverExecutor {
    pub(crate) fn global() -> &'static Self {
        static EXECUTOR: OnceLock<ResolverExecutor> = OnceLock::new();
        EXECUTOR.get_or_init(Self::new)
    }

    fn new() -> Self {
        let queue = Arc::new(ResolverQueue {
            requests: Mutex::new(VecDeque::with_capacity(RESOLVER_QUEUE_CAPACITY)),
            changed: Condvar::new(),
        });
        let mut workers = Vec::with_capacity(RESOLVER_WORKERS);
        for index in 0..RESOLVER_WORKERS {
            let queue = queue.clone();
            if let Ok(worker) = std::thread::Builder::new()
                .name(format!("et-forward-resolver-{index}"))
                .spawn(move || loop {
                    let request = {
                        let mut requests = match queue.requests.lock() {
                            Ok(requests) => requests,
                            Err(_) => return,
                        };
                        while requests.is_empty() {
                            requests = match queue.changed.wait(requests) {
                                Ok(requests) => requests,
                                Err(_) => return,
                            };
                        }
                        let request = requests.pop_front().expect("queue is non-empty");
                        queue.changed.notify_all();
                        request
                    };
                    if request.cancelled.load(Ordering::Acquire)
                        || Instant::now() >= request.deadline
                    {
                        continue;
                    }
                    let result = request.resolver.resolve(&request.host, request.port);
                    if !request.cancelled.load(Ordering::Acquire)
                        && Instant::now() < request.deadline
                    {
                        let _ = request.result.send(result);
                    }
                })
            {
                workers.push(worker);
            }
        }
        ResolverExecutor {
            queue,
            _workers: workers,
        }
    }

    pub(crate) fn resolve(
        &self,
        resolver: Arc<dyn ForwardResolver>,
        host: String,
        port: u16,
        deadline: Instant,
    ) -> io::Result<Vec<std::net::SocketAddr>> {
        self.resolve_with_observers(resolver, host, port, deadline, |_| {}, |_| {})
    }

    fn resolve_with_observers<F, G>(
        &self,
        resolver: Arc<dyn ForwardResolver>,
        host: String,
        port: u16,
        deadline: Instant,
        observe_wait: F,
        observe_result: G,
    ) -> io::Result<Vec<std::net::SocketAddr>>
    where
        F: FnOnce(Duration),
        G: FnOnce(&io::Result<Vec<std::net::SocketAddr>>),
    {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "forwarding setup deadline elapsed")
            })?;
        let (result, receiver) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut request = Some(ResolverRequest {
            resolver,
            host,
            port,
            deadline,
            cancelled: cancelled.clone(),
            result,
        });
        let mut requests = self
            .queue
            .requests
            .lock()
            .map_err(|_| io::Error::other("forwarding resolver is unavailable"))?;
        loop {
            let now = Instant::now();
            requests.retain(|queued| {
                !queued.cancelled.load(Ordering::Acquire) && now < queued.deadline
            });
            if requests.len() < RESOLVER_QUEUE_CAPACITY {
                requests.push_back(request.take().expect("request is admitted once"));
                self.queue.changed.notify_one();
                break;
            }
            let wait = deadline.checked_duration_since(now).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "forwarding resolution deadline elapsed",
                )
            })?;
            let (next, timed) = self
                .queue
                .changed
                .wait_timeout(requests, wait)
                .map_err(|_| io::Error::other("forwarding resolver is unavailable"))?;
            requests = next;
            if timed.timed_out() && Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "forwarding resolution deadline elapsed",
                ));
            }
        }
        drop(requests);
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "forwarding resolution deadline elapsed",
                )
            })?;
        observe_wait(remaining);
        let result = match receiver.recv_timeout(remaining) {
            Ok(_) if Instant::now() >= deadline => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "forwarding resolution deadline elapsed",
            )),
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "forwarding resolution deadline elapsed",
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
                "forwarding resolver terminated unexpectedly",
            )),
        };
        observe_result(&result);
        cancelled.store(true, Ordering::Release);
        self.queue.changed.notify_all();
        result
    }
}

#[derive(Default)]
pub struct SystemForwardResolver;

impl ForwardResolver for SystemForwardResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<std::net::SocketAddr>> {
        use std::net::ToSocketAddrs;
        (host, port).to_socket_addrs().map(Iterator::collect)
    }
}

#[derive(Debug)]
pub enum ForwardError {
    Unsupported,
    Io(std::io::Error),
    Protocol(&'static str),
    Unavailable,
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => write!(formatter, "port forwarding is not implemented"),
            Self::Io(error) => write!(formatter, "port forwarding I/O: {error}"),
            Self::Protocol(message) => write!(formatter, "port forwarding protocol: {message}"),
            Self::Unavailable => write!(formatter, "port forwarding worker is unavailable"),
        }
    }
}

impl std::error::Error for ForwardError {}

impl ForwardError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::TimedOut)
    }
}

impl From<io::Error> for ForwardError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) type Outbound = Result<Packet, ForwardError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardOrigin {
    Explicit,
    SshConfig { strict: bool },
}

pub struct ForwardSource {
    pub request: PortForwardSourceRequest,
    pub origin: ForwardOrigin,
    /// SOCKS dynamic listen (`et -D`). The destination is chosen per connection.
    pub socks: bool,
    /// Bridge an already-open stdio pair (`et -W`) instead of listening.
    pub stdio: bool,
}

impl ForwardSource {
    pub const fn explicit(request: PortForwardSourceRequest) -> Self {
        Self {
            request,
            origin: ForwardOrigin::Explicit,
            socks: false,
            stdio: false,
        }
    }

    pub const fn ssh_config(request: PortForwardSourceRequest, strict: bool) -> Self {
        Self {
            request,
            origin: ForwardOrigin::SshConfig { strict },
            socks: false,
            stdio: false,
        }
    }

    /// Listen for SOCKS clients. `listen` is the local bind endpoint.
    pub const fn dynamic(listen: et_core::proto::SocketEndpoint) -> Self {
        Self {
            request: PortForwardSourceRequest {
                source: Some(listen),
                destination: None,
                environmentvariable: None,
            },
            origin: ForwardOrigin::Explicit,
            socks: true,
            stdio: false,
        }
    }

    /// Tie a later stdio bridge to `destination` (`et -W`). Unix only.
    pub const fn stdio(destination: et_core::proto::SocketEndpoint) -> Self {
        Self {
            request: PortForwardSourceRequest {
                source: None,
                destination: Some(destination),
                environmentvariable: None,
            },
            origin: ForwardOrigin::Explicit,
            socks: false,
            stdio: true,
        }
    }
}

pub struct SkippedForward {
    pub request: PortForwardSourceRequest,
    pub error: io::Error,
}

// A local listener can end independently of its already accepted streams.
// Keeping ownership here avoids waiting for a busy worker to service a mux
// control request (that same caller may be responsible for draining output).
// Unix keeps the same independence through the shared listener registry.
#[cfg(windows)]
struct LocalListener {
    request: PortForwardSourceRequest,
    stop: ListenerStop,
    thread: Option<JoinHandle<()>>,
}

#[cfg(windows)]
impl LocalListener {
    fn spawn(
        mut source: BoundSource,
        commands: CommandSender,
        cancel: channel::Receiver<()>,
        worker_stopped: Arc<AtomicBool>,
        next_client_fd: Arc<AtomicI32>,
    ) -> Result<Self, ForwardError> {
        let request = source
            .request
            .take()
            .expect("local listener has an identity");
        let stop = Arc::new(AtomicBool::new(false));
        let reader = stop.clone();
        let thread = spawn_listener(
            source,
            commands,
            cancel,
            reader,
            worker_stopped,
            next_client_fd,
        );
        Ok(Self {
            request,
            stop,
            thread: Some(thread),
        })
    }
}

#[cfg(windows)]
impl Drop for LocalListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The forwarding descriptors a session loop adds to its own `poll(2)` set,
/// rebuilt every iteration by [`Forwarder::collect_fast_poll_routes`] and
/// serviced by [`Forwarder::service_fast_poll`].
#[cfg(unix)]
pub struct FastPollState {
    entries: Vec<EngineFd>,
    revents: std::cell::RefCell<Vec<rustix::event::PollFlags>>,
    deadline: Option<Instant>,
}

#[cfg(unix)]
impl Default for FastPollState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
impl FastPollState {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            revents: std::cell::RefCell::new(Vec::new()),
            deadline: None,
        }
    }

    pub fn push_descriptors<'a>(&'a self, descriptors: &mut Vec<rustix::event::PollFd<'a>>) {
        descriptors.extend(self.entries.iter().map(EngineFd::poll_fd));
    }

    pub fn record_revents(&self, slice: &[rustix::event::PollFd<'_>]) {
        let mut revents = self.revents.borrow_mut();
        revents.clear();
        revents.extend(slice.iter().map(rustix::event::PollFd::revents));
    }

    /// Latest time the session's poll may sleep: forwarding timers (parked
    /// accepts) or packets waiting to be drained.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

pub struct Forwarder {
    /// Transport state the session loop reports (EternalTerminal #917).
    peer_link: PeerLink,
    commands: CommandSender,
    outbound: channel::Receiver<Outbound>,
    priority: channel::Receiver<Outbound>,
    cancel: Option<channel::Sender<()>>,
    /// Readiness channel for outbound packets. Unix callers poll it exactly
    /// like upstream's `select()`; Windows callers drain [`Forwarder::try_outbound`]
    /// on the client loop's 10ms cadence instead, because a socket pair created
    /// this way is not selectable there. Inline Unix forwarders create this
    /// lazily only if a legacy caller invokes [`Forwarder::wake`].
    #[cfg(unix)]
    wake: OnceLock<(UnixStream, Option<UnixStream>)>,
    #[cfg(unix)]
    wake_writer: Option<Arc<UnixStream>>,
    #[cfg(unix)]
    wake_signalled: Arc<AtomicBool>,
    /// Set by the worker thread before it sleeps with packets spilled past
    /// the full outbound channel. Popping from that channel is the only
    /// thing that makes room, so the popper must wake the worker.
    #[cfg(unix)]
    spill_pending: Arc<AtomicBool>,
    /// The worker, once a session loop took it over (see `Engine`).
    #[cfg(unix)]
    engine: Mutex<Option<Box<Engine>>>,
    #[cfg(unix)]
    engine_active: AtomicBool,
    #[cfg(unix)]
    handover_attempted: AtomicBool,
    #[cfg(unix)]
    handover_request: channel::Sender<()>,
    #[cfg(unix)]
    handover_reply: channel::Receiver<Box<Engine>>,
    #[cfg(unix)]
    listeners: ListenerRegistry,
    #[cfg(windows)]
    routes: crate::forward_worker::FastRoutes,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    abandoned: Arc<AtomicBool>,
    /// Set while an `et -W` stdio bridge still has its local socket.
    stdio_open: Option<Arc<AtomicBool>>,
    #[cfg(windows)]
    local_listeners: Vec<LocalListener>,
    #[cfg(windows)]
    listener_cancel: channel::Receiver<()>,
    #[cfg(windows)]
    next_client_fd: Arc<AtomicI32>,
    resolver: Arc<dyn ForwardResolver>,
    local_mutation_allowed: bool,
}

impl Forwarder {
    pub fn start(sources: Vec<PortForwardSourceRequest>) -> Result<Self, ForwardError> {
        let sources = sources.into_iter().map(ForwardSource::explicit).collect();
        start_forwarder(
            sources,
            None,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
        .map(|(forwarder, _, _)| forwarder)
    }

    pub fn start_with_origins(
        sources: Vec<ForwardSource>,
    ) -> Result<(Self, Vec<SkippedForward>), ForwardError> {
        Self::start_with_origins_deadline(
            sources,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
    }

    pub fn start_with_origins_deadline(
        sources: Vec<ForwardSource>,
        deadline: Instant,
        resolver: Arc<dyn ForwardResolver>,
    ) -> Result<(Self, Vec<SkippedForward>), ForwardError> {
        start_forwarder(sources, None, deadline, resolver)
            .map(|(forwarder, _, skipped)| (forwarder, skipped))
    }

    /// Bind all forwarding sources and return the forwarder together with the
    /// environment variables created for named-pipe requests, mirroring the
    /// upstream server (`PortForwardHandler::createSource` +
    /// `TerminalServer::runTerminal`). `owner` is the session user: UNIX
    /// listen/connect drop to that user (ET #784).
    pub fn start_with_user(
        sources: Vec<PortForwardSourceRequest>,
        owner: Option<(u32, u32)>,
    ) -> Result<(Self, ForwardEnvironment), ForwardError> {
        Self::start_with_user_deadline(
            sources,
            owner,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
    }

    pub fn start_with_user_deadline(
        sources: Vec<PortForwardSourceRequest>,
        owner: Option<(u32, u32)>,
        deadline: Instant,
        resolver: Arc<dyn ForwardResolver>,
    ) -> Result<(Self, ForwardEnvironment), ForwardError> {
        Self::start_with_user_deadline_hook(sources, owner, deadline, resolver, || {})
    }

    /// Like [`Forwarder::start`], but builds the session-driven [`Engine`]
    /// inline on the caller's thread without spawning an `et-forwarding`
    /// thread or wake pipe. Intended for Unix session loops that always drive
    /// forwarding via `collect_fast_poll_routes` / `service_fast_poll`.
    #[cfg(unix)]
    pub fn start_inline(sources: Vec<PortForwardSourceRequest>) -> Result<Self, ForwardError> {
        let sources = sources.into_iter().map(ForwardSource::explicit).collect();
        start_forwarder_inline(
            sources,
            None,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
        .map(|(forwarder, _, _)| forwarder)
    }

    #[cfg(unix)]
    pub fn start_with_origins_inline(
        sources: Vec<ForwardSource>,
    ) -> Result<(Self, Vec<SkippedForward>), ForwardError> {
        Self::start_with_origins_deadline_inline(
            sources,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
    }

    #[cfg(unix)]
    pub fn start_with_origins_deadline_inline(
        sources: Vec<ForwardSource>,
        deadline: Instant,
        resolver: Arc<dyn ForwardResolver>,
    ) -> Result<(Self, Vec<SkippedForward>), ForwardError> {
        start_forwarder_inline(sources, None, deadline, resolver)
            .map(|(forwarder, _, skipped)| (forwarder, skipped))
    }

    #[cfg(unix)]
    pub fn start_with_user_inline(
        sources: Vec<PortForwardSourceRequest>,
        owner: Option<(u32, u32)>,
    ) -> Result<(Self, ForwardEnvironment), ForwardError> {
        Self::start_with_user_deadline_inline(
            sources,
            owner,
            Instant::now() + Duration::from_secs(30),
            Arc::new(SystemForwardResolver),
        )
    }

    #[cfg(unix)]
    pub fn start_with_user_deadline_inline(
        sources: Vec<PortForwardSourceRequest>,
        owner: Option<(u32, u32)>,
        deadline: Instant,
        resolver: Arc<dyn ForwardResolver>,
    ) -> Result<(Self, ForwardEnvironment), ForwardError> {
        let sources = sources.into_iter().map(ForwardSource::explicit).collect();
        start_forwarder_inline(sources, owner, deadline, resolver)
            .map(|(forwarder, environment, _)| (forwarder, environment))
    }

    fn start_with_user_deadline_hook(
        sources: Vec<PortForwardSourceRequest>,
        owner: Option<(u32, u32)>,
        deadline: Instant,
        resolver: Arc<dyn ForwardResolver>,
        before_publish: impl FnOnce(),
    ) -> Result<(Self, ForwardEnvironment), ForwardError> {
        let sources = sources.into_iter().map(ForwardSource::explicit).collect();
        start_forwarder_hook(sources, owner, deadline, resolver, before_publish, || {})
            .map(|(forwarder, environment, _)| (forwarder, environment))
    }
}

fn start_forwarder(
    sources: Vec<ForwardSource>,
    owner: Option<(u32, u32)>,
    deadline: Instant,
    resolver: Arc<dyn ForwardResolver>,
) -> Result<(Forwarder, ForwardEnvironment, Vec<SkippedForward>), ForwardError> {
    start_forwarder_hook(sources, owner, deadline, resolver, || {}, || {})
}

fn start_forwarder_hook(
    sources: Vec<ForwardSource>,
    owner: Option<(u32, u32)>,
    deadline: Instant,
    resolver: Arc<dyn ForwardResolver>,
    before_publish: impl FnOnce(),
    worker_start: impl FnOnce() + Send + 'static,
) -> Result<(Forwarder, ForwardEnvironment, Vec<SkippedForward>), ForwardError> {
    let (sources, environment, skipped) = bind_sources(
        sources,
        owner,
        deadline,
        resolver.clone(),
        MAX_SESSION_LISTENERS,
    )?;
    ensure_setup_deadline(deadline)?;
    let session_user = owner;
    let (commands_tx, commands_rx) = command_channel(CHANNEL_CAPACITY);
    let (outbound_tx, outbound_rx) = channel::bounded(CHANNEL_CAPACITY);
    // Credit returns are CONTROL messages for a flow they regulate, so they
    // must not queue behind the very data they are meant to release. On a
    // small transport window the data backlog is exactly what delays them,
    // which parks both senders. Draining this lane first keeps credit moving.
    let (priority_tx, priority_rx) = channel::bounded(CHANNEL_CAPACITY);
    let (cancel_tx, cancel_rx) = channel::bounded(1);
    let abandoned = Arc::new(AtomicBool::new(false));
    let worker_abandoned = abandoned.clone();
    #[cfg(unix)]
    let (wake, wake_writer, forwarder_wake_writer, wake_signalled) = {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        let shared_writer = Arc::new(writer.try_clone()?);
        (
            reader,
            writer,
            shared_writer,
            Arc::new(AtomicBool::new(false)),
        )
    };
    #[cfg(unix)]
    let worker_wake_signalled = wake_signalled.clone();
    #[cfg(unix)]
    let spill_pending = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    let worker_spill_pending = spill_pending.clone();
    #[cfg(unix)]
    let (handover_request, handover_request_rx) = channel::bounded(1);
    #[cfg(unix)]
    let (handover_reply_tx, handover_reply) = channel::bounded(1);
    #[cfg(windows)]
    let routes: crate::forward_worker::FastRoutes =
        Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    #[cfg(windows)]
    let worker_routes = routes.clone();
    #[cfg(windows)]
    let listener_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(windows)]
    let listener_stop_reader = listener_stop.clone();
    let worker_commands = commands_tx.clone();
    let peer_link = PeerLink::new(&commands_tx);
    let worker_peer_connected = peer_link.flag();
    let stdio_open = sources
        .iter()
        .any(|source| source.stdio)
        .then(|| Arc::new(AtomicBool::new(true)));
    let worker_stdio = stdio_open.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let worker_shutdown = shutdown.clone();
    let next_client_fd = Arc::new(AtomicI32::new(1));
    let worker_next_client_fd = next_client_fd.clone();
    #[cfg(windows)]
    let listener_cancel = cancel_rx.clone();
    #[cfg(windows)]
    let mut local_listeners = Vec::new();
    #[cfg(unix)]
    let listeners = ListenerRegistry::default();
    let mut worker_sources = Vec::new();
    for source in sources {
        // Unix: every listener is polled by the forwarding loop itself (the
        // worker thread, then the session loop), never by its own thread.
        #[cfg(unix)]
        if !source.stdio {
            listeners.push(ListenerEntry::new(source));
            continue;
        }
        #[cfg(windows)]
        if owner.is_none() && source.request.is_some() && !source.socks && !source.stdio {
            local_listeners.push(LocalListener::spawn(
                source,
                commands_tx.clone(),
                cancel_rx.clone(),
                shutdown.clone(),
                next_client_fd.clone(),
            )?);
            continue;
        }
        worker_sources.push(source);
    }
    #[cfg(unix)]
    let worker_listeners = listeners.clone();
    let worker = std::thread::Builder::new()
        .name("et-forwarding".to_owned())
        .spawn(move || {
            worker_start();
            #[cfg(unix)]
            {
                let reply = handover_reply_tx;
                run(
                    worker_sources,
                    WorkerChannels {
                        peer_connected: worker_peer_connected,
                        receiver: commands_rx,
                        sender: worker_commands,
                        outbound: outbound_tx,
                        priority: priority_tx,
                        cancel: cancel_rx,
                        abandoned: worker_abandoned,
                        stdio_open: worker_stdio.clone(),
                        next_client_fd: worker_next_client_fd,
                        listeners: worker_listeners,
                        handover: HandoverLink {
                            request: handover_request_rx,
                            reply,
                        },
                        wake_signalled: worker_wake_signalled,
                        spill_pending: worker_spill_pending,
                    },
                    wake_writer,
                    (session_user, worker_shutdown.clone()),
                );
            }
            #[cfg(windows)]
            {
                run(
                    worker_sources,
                    WorkerChannels {
                        peer_connected: worker_peer_connected,
                        receiver: commands_rx,
                        sender: worker_commands,
                        outbound: outbound_tx,
                        priority: priority_tx,
                        cancel: cancel_rx,
                        abandoned: worker_abandoned,
                        stdio_open: worker_stdio.clone(),
                        next_client_fd: worker_next_client_fd,
                        routes: worker_routes,
                    },
                    (listener_stop_reader, session_user, worker_shutdown.clone()),
                );
                worker_shutdown.store(true, Ordering::Release);
                listener_stop.store(true, std::sync::atomic::Ordering::Release);
            }
        })
        .map_err(ForwardError::Io)?;
    #[cfg(unix)]
    let _ = next_client_fd;
    let forwarder = Forwarder {
        peer_link,
        commands: commands_tx,
        outbound: outbound_rx,
        priority: priority_rx,
        cancel: Some(cancel_tx),
        #[cfg(unix)]
        wake: {
            let cell = OnceLock::new();
            let _ = cell.set((wake, None));
            cell
        },
        #[cfg(unix)]
        wake_writer: Some(forwarder_wake_writer),
        #[cfg(unix)]
        wake_signalled,
        #[cfg(unix)]
        spill_pending,
        #[cfg(unix)]
        engine: Mutex::new(None),
        #[cfg(unix)]
        engine_active: AtomicBool::new(false),
        #[cfg(unix)]
        handover_attempted: AtomicBool::new(false),
        #[cfg(unix)]
        handover_request,
        #[cfg(unix)]
        handover_reply,
        #[cfg(unix)]
        listeners,
        #[cfg(windows)]
        routes,
        shutdown,
        worker: Some(worker),
        abandoned,
        stdio_open,
        #[cfg(windows)]
        local_listeners,
        #[cfg(windows)]
        listener_cancel,
        #[cfg(windows)]
        next_client_fd,
        resolver,
        local_mutation_allowed: owner.is_none(),
    };
    before_publish();
    ensure_setup_deadline(deadline)?;
    Ok((forwarder, environment, skipped))
}

#[cfg(unix)]
fn start_forwarder_inline(
    sources: Vec<ForwardSource>,
    owner: Option<(u32, u32)>,
    deadline: Instant,
    resolver: Arc<dyn ForwardResolver>,
) -> Result<(Forwarder, ForwardEnvironment, Vec<SkippedForward>), ForwardError> {
    let (sources, environment, skipped) = bind_sources(
        sources,
        owner,
        deadline,
        resolver.clone(),
        MAX_SESSION_LISTENERS,
    )?;
    ensure_setup_deadline(deadline)?;
    let (commands_tx, commands_rx) = command_channel(CHANNEL_CAPACITY);
    let (outbound_tx, outbound_rx) = channel::bounded(1);
    let (priority_tx, priority_rx) = channel::bounded(1);
    let (cancel_tx, cancel_rx) = channel::bounded(1);
    let abandoned = Arc::new(AtomicBool::new(false));
    let wake_signalled = Arc::new(AtomicBool::new(false));
    let spill_pending = Arc::new(AtomicBool::new(false));
    let (handover_request, handover_request_rx) = channel::bounded(1);
    let (handover_reply_tx, handover_reply) = channel::bounded(1);
    let peer_link = PeerLink::new(&commands_tx);
    let stdio_open = sources
        .iter()
        .any(|source| source.stdio)
        .then(|| Arc::new(AtomicBool::new(true)));
    let shutdown = Arc::new(AtomicBool::new(false));
    let next_client_fd = Arc::new(AtomicI32::new(1));
    let listeners = ListenerRegistry::default();
    let mut worker_sources = Vec::new();
    for source in sources {
        if !source.stdio {
            listeners.push(ListenerEntry::new(source));
            continue;
        }
        worker_sources.push(source);
    }
    let engine = crate::forward_worker::build_inline_engine(
        worker_sources,
        WorkerChannels {
            peer_connected: peer_link.flag(),
            receiver: commands_rx,
            sender: commands_tx.clone(),
            outbound: outbound_tx,
            priority: priority_tx,
            cancel: cancel_rx,
            abandoned: abandoned.clone(),
            stdio_open: stdio_open.clone(),
            next_client_fd,
            listeners: listeners.clone(),
            handover: HandoverLink {
                request: handover_request_rx,
                reply: handover_reply_tx,
            },
            wake_signalled: wake_signalled.clone(),
            spill_pending: spill_pending.clone(),
        },
        owner,
    )?;
    let forwarder = Forwarder {
        peer_link,
        commands: commands_tx,
        outbound: outbound_rx,
        priority: priority_rx,
        cancel: Some(cancel_tx),
        wake: OnceLock::new(),
        wake_writer: None,
        wake_signalled,
        spill_pending,
        engine: Mutex::new(Some(Box::new(engine))),
        engine_active: AtomicBool::new(true),
        handover_attempted: AtomicBool::new(true),
        handover_request,
        handover_reply,
        listeners,
        shutdown,
        worker: None,
        abandoned,
        stdio_open,
        resolver,
        local_mutation_allowed: owner.is_none(),
    };
    ensure_setup_deadline(deadline)?;
    Ok((forwarder, environment, skipped))
}

impl Forwarder {
    /// Add a local TCP/Unix forward without waiting on the worker's queues.
    /// DNS and binding share a one-second deadline. Duplicate requests are
    /// idempotent; changing the destination is a distinct request.
    pub fn add_local_forward(
        &mut self,
        request: PortForwardSourceRequest,
    ) -> Result<(), ForwardError> {
        self.add_local_forward_deadline(request, Instant::now() + Duration::from_secs(1))
    }

    #[cfg(unix)]
    pub fn add_local_forward_deadline(
        &mut self,
        request: PortForwardSourceRequest,
        deadline: Instant,
    ) -> Result<(), ForwardError> {
        self.check_local_mutation(&request)?;
        ensure_setup_deadline(deadline)?;
        let (open, local) = self.listeners.local_forwards(&request);
        if open {
            return Ok(());
        }
        let remaining = MAX_SESSION_LISTENERS.saturating_sub(local);
        let (sources, _, _) = bind_sources(
            vec![ForwardSource::explicit(request)],
            None,
            deadline,
            self.resolver.clone(),
            remaining,
        )?;
        ensure_setup_deadline(deadline)?;
        self.listeners
            .push(sources.into_iter().filter_map(ListenerEntry::new));
        // A worker thread rebuilds its poll set on wake; the session-driven
        // engine does every iteration anyway.
        if !self.engine_active.load(Ordering::Acquire) {
            self.commands.force_wake();
        }
        Ok(())
    }

    /// Stop accepting on an exact local source/destination request. Existing
    /// admitted streams keep running. Unknown requests return NotFound.
    #[cfg(unix)]
    pub fn cancel_local_forward(
        &mut self,
        request: &PortForwardSourceRequest,
    ) -> Result<(), ForwardError> {
        self.check_local_mutation(request)?;
        let engine_active = self.engine_active.load(Ordering::Acquire);
        let commands = &self.commands;
        let found = self.listeners.cancel(request, || {
            if !engine_active {
                commands.force_wake();
            }
        });
        if !found {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "local forwarding listener not found",
            )
            .into());
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn add_local_forward_deadline(
        &mut self,
        request: PortForwardSourceRequest,
        deadline: Instant,
    ) -> Result<(), ForwardError> {
        self.check_local_mutation(&request)?;
        ensure_setup_deadline(deadline)?;
        self.local_listeners.retain(|listener| {
            listener
                .thread
                .as_ref()
                .is_some_and(|thread| !thread.is_finished())
        });
        if self
            .local_listeners
            .iter()
            .any(|listener| listener.request == request)
        {
            return Ok(());
        }
        let remaining = MAX_SESSION_LISTENERS.saturating_sub(self.local_listeners.len());
        let (sources, _, _) = bind_sources(
            vec![ForwardSource::explicit(request)],
            None,
            deadline,
            self.resolver.clone(),
            remaining,
        )?;
        ensure_setup_deadline(deadline)?;
        let mut listeners = Vec::new();
        for source in sources {
            listeners.push(LocalListener::spawn(
                source,
                self.commands.clone(),
                self.listener_cancel.clone(),
                self.shutdown.clone(),
                self.next_client_fd.clone(),
            )?);
        }
        self.local_listeners.extend(listeners);
        Ok(())
    }

    /// Stop accepting on an exact local source/destination request. Existing
    /// worker-admitted streams keep running. A concurrently accepted stream
    /// still waiting for bounded queue admission is dropped. Unknown requests
    /// return NotFound.
    #[cfg(windows)]
    pub fn cancel_local_forward(
        &mut self,
        request: &PortForwardSourceRequest,
    ) -> Result<(), ForwardError> {
        self.check_local_mutation(request)?;
        let before = self.local_listeners.len();
        self.local_listeners
            .retain(|listener| &listener.request != request);
        if self.local_listeners.len() == before {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "local forwarding listener not found",
            )
            .into());
        }
        Ok(())
    }

    fn check_local_mutation(&self, request: &PortForwardSourceRequest) -> Result<(), ForwardError> {
        if !self.local_mutation_allowed {
            return Err(ForwardError::Protocol(
                "cannot mutate user-owned reverse listeners",
            ));
        }
        if !self.forwarding_alive() || self.shutdown.load(Ordering::Acquire) {
            return Err(ForwardError::Unavailable);
        }
        if request.source.is_none()
            || request.destination.is_none()
            || request.environmentvariable.is_some()
        {
            return Err(ForwardError::Protocol(
                "runtime forwarding requires a local source and destination",
            ));
        }
        Ok(())
    }

    fn forwarding_alive(&self) -> bool {
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            return self
                .engine
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|engine| !engine.failed());
        }
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    /// Run `step` on the session-driven engine, if a session took the
    /// worker over.
    #[cfg(unix)]
    fn with_engine<T>(&self, step: impl FnOnce(&mut Engine) -> T) -> Option<T> {
        if !self.engine_active.load(Ordering::Acquire) {
            return None;
        }
        self.engine.lock().unwrap().as_deref_mut().map(step)
    }

    /// Take the worker over from its thread (once). Blocks only until the
    /// worker reaches its next loop boundary; it never waits on a full
    /// outbound channel while a handover is pending.
    #[cfg(unix)]
    fn take_over(&self) -> bool {
        if self.handover_attempted.swap(true, Ordering::AcqRel)
            || self.shutdown.load(Ordering::Acquire)
            || self.handover_request.try_send(()).is_err()
        {
            return false;
        }
        self.commands.force_wake();
        let Ok(mut engine) = self.handover_reply.recv() else {
            // The worker already stopped; its outcome is in the channels.
            return false;
        };
        engine.adopt_channels(&self.priority, &self.outbound);
        // Wake bytes the thread wrote for packets now held by the engine.
        if self.wake_signalled.load(Ordering::Acquire) {
            if let Some((wake, _)) = self.wake.get() {
                let _ = drain_wake(wake);
            }
            self.wake_signalled.store(false, Ordering::Release);
        }
        *self.engine.lock().unwrap() = Some(engine);
        self.engine_active.store(true, Ordering::Release);
        true
    }

    /// Pollable readiness handle for outbound forwarding packets (Unix only).
    #[cfg(unix)]
    pub fn wake(&self) -> Result<&UnixStream, ForwardError> {
        if !self.engine_active.load(Ordering::Acquire) {
            self.commands.flush_wake();
        }
        if let Some((wake, _)) = self.wake.get() {
            return Ok(wake);
        }
        let (reader, writer) = UnixStream::pair().map_err(ForwardError::Io)?;
        reader.set_nonblocking(true).map_err(ForwardError::Io)?;
        let (wake, _) = self.wake.get_or_init(|| (reader, Some(writer)));
        Ok(wake)
    }

    /// Return the threaded worker's outbound wake handle, or `None` when this
    /// forwarder runs inline in the session loop (saving a poll FD and avoiding
    /// allocating an unused socketpair).
    #[cfg(unix)]
    pub fn wake_if_threaded(&self) -> Option<&UnixStream> {
        if self.engine_active.load(Ordering::Acquire) {
            return None;
        }
        self.commands.flush_wake();
        self.wake.get().map(|(wake, _)| wake)
    }

    /// True while `et -W` still has an active local stdio socket, or reply
    /// bytes for it have not yet been flushed to stdout.
    pub fn stdio_bridge_open(&self) -> bool {
        self.stdio_open
            .as_ref()
            .is_some_and(|open| open.load(Ordering::Acquire))
    }

    /// Hand a forwarding packet to the worker, blocking when its command
    /// queue is full.
    ///
    /// Only safe for callers that never also drain [`Forwarder::try_outbound`]
    /// on the same thread (e.g. tests). Session loops must use
    /// [`Forwarder::try_receive`] instead: the worker can itself be blocked
    /// emitting outbound packets, which only the session loop drains, so a
    /// blocking send from the session loop closes a cycle and deadlocks the
    /// session permanently.
    pub fn receive(&self, packet: Packet) -> Result<(), ForwardError> {
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            let mut queue = VecDeque::from([packet]);
            return self
                .with_engine(|engine| engine.receive(&mut queue, false))
                .unwrap_or(Err(ForwardError::Unavailable));
        }
        self.commands
            .send(Command::Packet(packet))
            .map_err(|_| ForwardError::Unavailable)
    }

    /// Hand a forwarding packet to the worker without blocking.
    ///
    /// Returns the packet back when the worker's command queue is full so the
    /// caller can drain outbound packets (which is what unblocks the worker)
    /// and retry later. Callers must not read further session packets while
    /// holding a returned packet, or forwarding data would be reordered.
    pub fn try_receive(&self, packet: Packet) -> Result<Option<Packet>, ForwardError> {
        // A session-driven engine handles the packet inline.
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            let mut queue = VecDeque::from([packet]);
            self.try_receive_queue(&mut queue)?;
            return Ok(queue.pop_front());
        }
        // The Windows threaded model lets the session loop hand data straight
        // to the writer channel, skipping the worker hop. The Unix poll
        // worker instead wakes once per batch and writes sockets inline, so
        // every packet takes the command queue there.
        #[cfg(windows)]
        if self.commands.is_idle()
            && packet.header() == et_core::proto::TerminalPacketType::PortForwardData as u8
        {
            use prost::Message;
            if let Ok(data) = et_core::proto::PortForwardData::decode(packet.payload()) {
                if data.error.is_none()
                    && !data.closed.unwrap_or(false)
                    && !data.half_close.unwrap_or(false)
                {
                    let socket_id = data.socketid.unwrap_or(0);
                    let role = if data.sourcetodestination.unwrap_or(false) {
                        crate::forward_worker::Role::Destination
                    } else {
                        crate::forward_worker::Role::Source
                    };
                    let buffer = data.buffer.unwrap_or_default();
                    if buffer.len() <= crate::forward_worker::MAX_DATA_PACKET {
                        let routes = self.routes.read().unwrap();
                        if let Some(route) = routes.get(&(role, socket_id)) {
                            if !route.x11_pending.load(Ordering::Acquire) {
                                if !buffer.is_empty() {
                                    if let Some(writer) = &route.writer {
                                        let byte_count = buffer.len();
                                        route.pending_bytes.fetch_add(byte_count, Ordering::AcqRel);
                                        match writer.try_send(buffer) {
                                            Ok(()) => {
                                                if let Some(delivered) =
                                                    crate::forward_worker::state::decode_window(
                                                        data.window,
                                                    )
                                                {
                                                    crate::forward_worker::state::apply_delivery_route(
                                                        route, delivered,
                                                    );
                                                }
                                                return Ok(None);
                                            }
                                            Err(channel::TrySendError::Full(_)) => {
                                                route
                                                    .pending_bytes
                                                    .fetch_sub(byte_count, Ordering::AcqRel);
                                            }
                                            Err(channel::TrySendError::Disconnected(_)) => {
                                                route
                                                    .pending_bytes
                                                    .fetch_sub(byte_count, Ordering::AcqRel);
                                                return Err(ForwardError::Unavailable);
                                            }
                                        }
                                    } else {
                                        if let Some(delivered) =
                                            crate::forward_worker::state::decode_window(data.window)
                                        {
                                            crate::forward_worker::state::apply_delivery_route(
                                                route, delivered,
                                            );
                                        }
                                        return Ok(None);
                                    }
                                } else {
                                    if let Some(delivered) =
                                        crate::forward_worker::state::decode_window(data.window)
                                    {
                                        crate::forward_worker::state::apply_delivery_route(
                                            route, delivered,
                                        );
                                    }
                                    return Ok(None);
                                }
                            }
                        }
                    }
                }
            }
        }
        let send_result =
            if packet.header() == et_core::proto::TerminalPacketType::PortForwardData as u8 {
                self.commands.try_send_batched(Command::Packet(packet))
            } else {
                self.commands.try_send(Command::Packet(packet))
            };
        match send_result {
            Ok(()) => Ok(None),
            Err(TryCommandError::Full(Command::Packet(packet))) => Ok(Some(packet)),
            Err(TryCommandError::Full(_)) | Err(TryCommandError::Closed) => {
                Err(ForwardError::Unavailable)
            }
        }
    }

    /// Build the forwarding descriptors for the session's next poll. The
    /// first call takes the worker over from its thread, so from then on
    /// accepting, destination setup, data, and teardown all run on the
    /// session thread with no wake-up hops.
    #[cfg(unix)]
    pub fn collect_fast_poll_routes(&self, state: &mut FastPollState) {
        state.entries.clear();
        state.deadline = None;
        if !self.engine_active.load(Ordering::Acquire) && !self.take_over() {
            return;
        }
        state.deadline = self
            .with_engine(|engine| engine.collect(&mut state.entries))
            .flatten();
    }

    /// True while the session-driven engine holds packets for the session.
    #[cfg(unix)]
    pub fn has_fast_outbound(&self) -> bool {
        self.with_engine(|engine| engine.has_outbound())
            .unwrap_or(false)
    }

    /// Service the readiness the session's poll recorded for the
    /// descriptors from [`Forwarder::collect_fast_poll_routes`]. Returns
    /// whether packets wait in [`Forwarder::try_outbound`]; a failure is
    /// reported there too.
    #[cfg(unix)]
    pub fn service_fast_poll(&self, state: &mut FastPollState) -> bool {
        match self.service_fast_poll_with(state, |_, _| Ok::<bool, std::convert::Infallible>(false))
        {
            Ok(ready) => ready,
            Err(never) => match never {},
        }
    }

    /// Like [`Forwarder::service_fast_poll`], but offers newly read
    /// `PortForwardData` slices directly to `on_data` when the engine's
    /// outbound queues are empty so the session can encrypt straight from the
    /// forwarding scratch buffer with zero intermediate allocation.
    #[cfg(unix)]
    pub fn service_fast_poll_with<E>(
        &self,
        state: &mut FastPollState,
        on_data: impl FnMut(u8, &[u8]) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let ready = {
            let revents = state.revents.borrow();
            match self.with_engine(|engine| -> Result<bool, E> {
                if !state.entries.is_empty() && revents.len() == state.entries.len() {
                    match engine.service_with(&state.entries, &revents, on_data) {
                        Ok(()) => {}
                        Err(ServiceError::Forward(error)) => engine.record(error),
                        Err(ServiceError::Sink(error)) => return Err(error),
                    }
                }
                Ok(engine.has_outbound())
            }) {
                Some(result) => result,
                None => Ok(false),
            }
        };
        // Release the shared descriptors so a closed socket really closes.
        state.entries.clear();
        ready
    }

    /// Zero-copy fast path for an inbound forwarding packet slice decrypted
    /// in-place by the session's transport reader. Returns `Ok(true)` when
    /// consumed inline without allocating an owned [`Packet`], or `Ok(false)`
    /// to fall back to [`Forwarder::try_receive_queue`].
    #[cfg(unix)]
    pub fn try_receive_slice(&self, header: u8, payload: &[u8]) -> Result<bool, ForwardError> {
        if let Some(result) = self.with_engine(|engine| engine.try_receive_slice(header, payload)) {
            return result;
        }
        Ok(false)
    }

    /// Hand session packets to forwarding. A session-driven engine handles
    /// them inline; otherwise they queue for the worker thread. Packets that
    /// do not fit stay in `queue`, in order.
    #[cfg(unix)]
    pub fn try_receive_queue(&self, queue: &mut VecDeque<Packet>) -> Result<(), ForwardError> {
        if queue.is_empty() {
            return Ok(());
        }
        if let Some(result) = self.with_engine(|engine| engine.receive(queue, true)) {
            return result;
        }
        self.commands.try_send_queue(queue)
    }

    /// Wake the forwarding worker after a batch of [`Forwarder::try_receive`]
    /// calls if it was not already woken mid-batch.
    pub fn flush_receive(&self) {
        #[cfg(unix)]
        if !self.engine_active.load(Ordering::Acquire) {
            self.commands.flush_wake();
        }
    }

    pub fn try_outbound(&self) -> Result<Option<Packet>, ForwardError> {
        #[cfg(unix)]
        if let Some(next) = self.with_engine(Engine::pop_outbound) {
            return next.transpose();
        }
        #[cfg(unix)]
        self.commands.flush_wake();
        if let Ok(result) = self.priority.try_recv() {
            result.map(Some)
        } else {
            match self.outbound.try_recv() {
                Ok(result) => {
                    #[cfg(unix)]
                    self.resume_spilled_worker();
                    result.map(Some)
                }
                Err(channel::TryRecvError::Empty) => {
                    #[cfg(unix)]
                    if self.wake_signalled.load(Ordering::Acquire) {
                        // Drain any old wake bytes first, then clear the flag,
                        // then re-check the queues. If the worker pushed a
                        // packet at any point, the re-check sees it and writes
                        // a fresh byte; the worker's own write cannot be
                        // drained by a stale drain.
                        if let Some((wake, _)) = self.wake.get() {
                            drain_wake(wake)?;
                        }
                        self.wake_signalled.store(false, Ordering::Release);
                        if (!self.priority.is_empty() || !self.outbound.is_empty())
                            && !self.wake_signalled.swap(true, Ordering::AcqRel)
                        {
                            if let Some(writer) = &self.wake_writer {
                                let _ = (&**writer).write(&[1]);
                            }
                        }
                    }
                    Ok(None)
                }
                Err(channel::TryRecvError::Disconnected) => Err(ForwardError::Unavailable),
            }
        }
    }

    pub fn wait_outbound(&self, timeout: Duration) -> Result<Packet, ForwardError> {
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            return self.wait_engine_outbound(Instant::now() + timeout);
        }
        #[cfg(unix)]
        self.commands.flush_wake();
        let packet = wait_outbound_from(&self.priority, &self.outbound, timeout);
        #[cfg(unix)]
        if packet.is_ok() {
            self.resume_spilled_worker();
        }
        packet
    }

    /// Wake a worker thread that parked spilled packets behind the full
    /// outbound channel; the pop that just happened made room for them.
    #[cfg(unix)]
    fn resume_spilled_worker(&self) {
        if self.spill_pending.load(Ordering::SeqCst)
            && self.spill_pending.swap(false, Ordering::SeqCst)
        {
            self.commands.force_wake();
        }
    }

    /// `wait_outbound` for a session-driven engine: pump it on this thread.
    #[cfg(unix)]
    fn wait_engine_outbound(&self, deadline: Instant) -> Result<Packet, ForwardError> {
        let mut state = FastPollState::new();
        loop {
            if let Some(next) = self.with_engine(Engine::pop_outbound).flatten() {
                return next;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ForwardError::Unavailable);
            }
            self.collect_fast_poll_routes(&mut state);
            let wake_at = state.deadline.map_or(deadline, |at| at.min(deadline));
            let timeout = rustix::event::Timespec::try_from(wake_at.saturating_duration_since(now))
                .map_err(|_| ForwardError::Unavailable)?;
            let mut descriptors = Vec::new();
            state.push_descriptors(&mut descriptors);
            match rustix::event::poll(&mut descriptors, Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(ForwardError::Io(io::Error::from(error))),
            }
            state.record_revents(&descriptors);
            drop(descriptors);
            self.service_fast_poll(&mut state);
        }
    }

    /// Replay `binds` (OpenSSH `session-bind@openssh.com` request bodies) on
    /// every new destination connection to `agent_socket_path`, ahead of
    /// forwarded data. An empty list records nothing and leaves forwarding
    /// unchanged. Upstream #881 / #879 are what will supply the bodies.
    pub fn set_ssh_agent_session_binds(
        &self,
        agent_socket_path: impl Into<String>,
        binds: Vec<Vec<u8>>,
    ) -> Result<(), ForwardError> {
        let agent_socket_path = agent_socket_path.into();
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            return self
                .with_engine(|engine| engine.set_ssh_agent_session_binds(agent_socket_path, binds))
                .unwrap_or(Err(ForwardError::Unavailable));
        }
        self.commands
            .send(Command::SetSshAgentSessionBinds {
                agent_socket_path,
                binds,
            })
            .map_err(|_| ForwardError::Unavailable)
    }

    /// Connect Unix destinations the peer requests through `connector`
    /// instead of directly (EternalTerminal #934). Set it before forwarding
    /// packets flow; `None` restores direct connects.
    #[cfg(unix)]
    pub fn set_unix_connector(
        &self,
        connector: Option<Arc<dyn UnixConnector>>,
    ) -> Result<(), ForwardError> {
        if self.engine_active.load(Ordering::Acquire) {
            return self
                .with_engine(|engine| engine.set_unix_connector(connector))
                .unwrap_or(Err(ForwardError::Unavailable));
        }
        self.commands
            .send(Command::SetUnixConnector(connector))
            .map_err(|_| ForwardError::Unavailable)
    }

    /// Configure client-side X11 forwarding routing and setup cookie rewriting
    /// (EternalTerminal #935).
    pub fn set_x11_forward(
        &self,
        forward: Option<crate::x11_forward::X11Forward>,
    ) -> Result<(), ForwardError> {
        #[cfg(unix)]
        if self.engine_active.load(Ordering::Acquire) {
            return self
                .with_engine(|engine| engine.set_x11_forward(forward))
                .unwrap_or(Err(ForwardError::Unavailable));
        }
        self.commands
            .send(Command::SetX11Forward(forward))
            .map_err(|_| ForwardError::Unavailable)
    }

    /// Bind a session-scoped loopback X11 listener (`127.0.0.1:0`, port >= 6000)
    /// targeting `destination` and return its X11 display number (`port - 6000`).
    /// Mirrors upstream `PortForwardHandler::createX11Source`.
    #[cfg(unix)]
    pub fn create_x11_source(&mut self, destination: String) -> Result<u16, ForwardError> {
        if !self.forwarding_alive() || self.shutdown.load(Ordering::Acquire) {
            return Err(ForwardError::Unavailable);
        }
        let (listener, display) =
            crate::forward_endpoint::bind_x11_loopback().map_err(ForwardError::Io)?;
        let source = BoundSource {
            listener: Some(listener),
            destination: et_core::proto::SocketEndpoint {
                name: Some(destination),
                port: None,
            },
            socks: false,
            stdio: false,
            request: None,
        };
        self.listeners.push(ListenerEntry::new(source));
        if !self.engine_active.load(Ordering::Acquire) {
            self.commands.force_wake();
        }
        Ok(display)
    }

    #[cfg(windows)]
    pub fn create_x11_source(&mut self, _destination: String) -> Result<u16, ForwardError> {
        Err(ForwardError::Protocol(
            "X11 forwarding is unavailable on Windows servers",
        ))
    }

    /// Report whether the session's transport to the peer is live. While it
    /// is not, newly accepted forwards are held locally and their
    /// destination requests are only written once it is back, so a reconnect
    /// never replays requests for connections that already expired
    /// (EternalTerminal #917). Forwarders start connected.
    pub fn set_peer_connected(&self, connected: bool) {
        self.peer_link.set_connected(connected);
    }

    /// A handle for code that learns of disconnects without access to the
    /// forwarder (e.g. a reconnect callback).
    pub fn peer_link(&self) -> PeerLink {
        self.peer_link.clone()
    }

    pub fn shutdown(mut self) -> Result<(), ForwardError> {
        self.stop()
    }

    /// Cancel independently of bounded command/output capacity and join the
    /// worker. Returns true when queued commands or outbound packets could not
    /// be completed and were explicitly abandoned.
    pub fn shutdown_hard(&mut self) -> Result<bool, ForwardError> {
        self.shutdown.store(true, Ordering::Release);
        self.cancel.take();
        let mut abandoned = !self.commands.is_empty();
        self.commands.shutdown();
        self.retire_listeners();
        #[cfg(unix)]
        if let Some(mut engine) = self.engine.get_mut().unwrap().take() {
            abandoned |= engine.finish(true);
        }
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| ForwardError::Unavailable)?;
        }
        while let Ok(entry) = self.outbound.try_recv() {
            abandoned |= is_abandoned_outbound(&entry);
        }
        while let Ok(entry) = self.priority.try_recv() {
            abandoned |= is_abandoned_outbound(&entry);
        }
        if !self.commands.is_empty() {
            abandoned = true;
        }
        abandoned |= self.abandoned.load(Ordering::Acquire);
        Ok(abandoned)
    }

    fn retire_listeners(&mut self) {
        #[cfg(unix)]
        self.listeners.retire_all();
        #[cfg(windows)]
        self.local_listeners.clear();
    }

    fn stop(&mut self) -> Result<(), ForwardError> {
        self.retire_listeners();
        #[cfg(unix)]
        if let Some(mut engine) = self.engine.get_mut().unwrap().take() {
            self.shutdown.store(true, Ordering::Release);
            self.commands.shutdown();
            engine.finish(false);
        }
        if let Some(worker) = self.worker.take() {
            self.shutdown.store(true, Ordering::Release);
            self.commands.shutdown();
            worker.join().map_err(|_| ForwardError::Unavailable)?;
        }
        Ok(())
    }
}

fn wait_outbound_from(
    priority: &channel::Receiver<Outbound>,
    outbound: &channel::Receiver<Outbound>,
    timeout: Duration,
) -> Result<Packet, ForwardError> {
    let deadline = Instant::now() + timeout;
    let mut priority_open = true;
    let mut outbound_open = true;
    loop {
        if priority_open {
            match priority.try_recv() {
                Ok(result) => return result,
                Err(channel::TryRecvError::Empty) => {}
                Err(channel::TryRecvError::Disconnected) => priority_open = false,
            }
        }
        if outbound_open {
            match outbound.try_recv() {
                Ok(result) => return result,
                Err(channel::TryRecvError::Empty) => {}
                Err(channel::TryRecvError::Disconnected) => outbound_open = false,
            }
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ForwardError::Unavailable);
        };
        match (priority_open, outbound_open) {
            (true, true) => {
                let timeout = channel::after(remaining);
                channel::select_biased! {
                    recv(priority) -> result => match result {
                        Ok(result) => return result,
                        Err(_) => priority_open = false,
                    },
                    recv(outbound) -> result => match result {
                        Ok(result) => return result,
                        Err(_) => outbound_open = false,
                    },
                    recv(timeout) -> _ => return Err(ForwardError::Unavailable),
                }
            }
            (true, false) => {
                return priority
                    .recv_timeout(remaining)
                    .map_err(|_| ForwardError::Unavailable)?;
            }
            (false, true) => {
                return outbound
                    .recv_timeout(remaining)
                    .map_err(|_| ForwardError::Unavailable)?;
            }
            (false, false) => return Err(ForwardError::Unavailable),
        }
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        // Drop is an abort path and must not block behind bounded forwarding
        // queues. Callers that require graceful completion use `shutdown`.
        let _ = self.shutdown_hard();
    }
}

/// Environment variables created for named-pipe forwards.
pub type ForwardEnvironment = Vec<(String, String)>;

enum PlannedSource {
    Endpoint {
        source: ResolvedEndpoint,
        destination: et_core::proto::SocketEndpoint,
        original: PortForwardSourceRequest,
        origin: ForwardOrigin,
        socks: bool,
    },
    #[cfg(unix)]
    Stdio {
        destination: et_core::proto::SocketEndpoint,
    },
    #[cfg(unix)]
    Environment {
        variable: String,
        destination: et_core::proto::SocketEndpoint,
    },
}

fn bind_sources(
    sources: Vec<ForwardSource>,
    owner: Option<(u32, u32)>,
    deadline: Instant,
    resolver: Arc<dyn ForwardResolver>,
    listener_limit: usize,
) -> Result<(Vec<BoundSource>, ForwardEnvironment, Vec<SkippedForward>), ForwardError> {
    let mut plans = Vec::with_capacity(sources.len());
    let mut skipped = Vec::new();
    let mut listener_count = 0usize;
    for source in sources {
        ensure_setup_deadline(deadline)?;
        let origin = source.origin;
        let socks = source.socks;
        let stdio = source.stdio;
        let original = source.request.clone();
        let request = source.request;
        if socks && stdio {
            return Err(ForwardError::Protocol(
                "a forward cannot be both dynamic SOCKS and stdio",
            ));
        }
        // The destination is passed through verbatim in the
        // PORT_FORWARD_DESTINATION_REQUEST and parsed by the remote side.
        let destination = request.destination.clone().unwrap_or_default();
        if stdio {
            #[cfg(unix)]
            {
                plans.push(PlannedSource::Stdio { destination });
                continue;
            }
            #[cfg(windows)]
            {
                let _ = destination;
                return Err(ForwardError::Protocol(
                    "-W/--stdio-forward is not supported on Windows",
                ));
            }
        }
        let (plan, additional_listeners) = if let Some(variable) = request.environmentvariable {
            if request.source.is_some() {
                return Err(ForwardError::Protocol(
                    "Do not set a source when forwarding named pipes with environment variables",
                ));
            }
            #[cfg(unix)]
            {
                (
                    PlannedSource::Environment {
                        variable,
                        destination,
                    },
                    1,
                )
            }
            #[cfg(windows)]
            {
                let _ = (variable, destination, owner);
                return Err(ForwardError::Protocol(
                    "named-pipe forwarding is not supported on Windows",
                ));
            }
        } else {
            // EternalTerminal #924: a tunnel with neither a source nor an
            // environment variable is malformed client input. Reject it (the
            // caller reports it in INITIAL_RESPONSE) before creating anything.
            if request.source.is_none() {
                return Err(ForwardError::Protocol(
                    "A forward needs a source or an environment variable",
                ));
            }
            let endpoint = Endpoint::parse(request.source).map_err(ForwardError::Io)?;
            let resolved = endpoint.resolve_for_bind_deadline(deadline, resolver.clone());
            let source = match (resolved, origin) {
                (Ok(source), _) => source,
                (Err(error), ForwardOrigin::SshConfig { strict: false }) => {
                    skipped.push(SkippedForward {
                        request: original,
                        error,
                    });
                    continue;
                }
                (
                    Err(error),
                    ForwardOrigin::Explicit | ForwardOrigin::SshConfig { strict: true },
                ) => return Err(ForwardError::Io(error)),
            };
            if owner.is_some()
                && matches!(
                    &source,
                    ResolvedEndpoint::Tcp(addresses)
                        if addresses.iter().any(|address| address.ip().is_unspecified())
                )
            {
                return Err(ForwardError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "authenticated reverse TCP wildcard bind is not permitted",
                )));
            }
            let listener_count = source.listener_count();
            (
                PlannedSource::Endpoint {
                    source,
                    destination,
                    original,
                    origin,
                    socks,
                },
                listener_count,
            )
        };
        let limit_error = if owner.is_some() {
            "reverse listener limit exceeded"
        } else {
            "local listener limit exceeded"
        };
        listener_count = listener_count
            .checked_add(additional_listeners)
            .ok_or(ForwardError::Protocol(limit_error))?;
        if listener_count > listener_limit {
            return Err(ForwardError::Protocol(limit_error));
        }
        plans.push(plan);
    }

    let mut bound = Vec::with_capacity(listener_count);
    #[cfg_attr(windows, allow(unused_mut))]
    let mut environment = Vec::new();
    for plan in plans {
        match plan {
            PlannedSource::Endpoint {
                source,
                destination,
                original,
                origin,
                socks,
            } => match (
                source.bind_with_user_deadline_resolver(owner, deadline, resolver.clone()),
                origin,
            ) {
                (Ok(listeners), _) => {
                    for listener in listeners {
                        bound.push(BoundSource {
                            listener: Some(listener),
                            destination: destination.clone(),
                            socks,
                            stdio: false,
                            request: Some(original.clone()),
                        });
                    }
                }
                (Err(error), ForwardOrigin::SshConfig { strict: false }) => {
                    skipped.push(SkippedForward {
                        request: original,
                        error,
                    });
                }
                (
                    Err(error),
                    ForwardOrigin::Explicit | ForwardOrigin::SshConfig { strict: true },
                ) => return Err(ForwardError::Io(error)),
            },
            #[cfg(unix)]
            PlannedSource::Environment {
                variable,
                destination,
            } => {
                let mut pipe = create_forward_pipe(owner)?;
                let source = Endpoint::Unix(pipe.path.clone())
                    .resolve_for_bind_deadline(deadline, resolver.clone())?;
                let mut listeners =
                    source.bind_with_user_deadline_resolver(owner, deadline, resolver.clone())?;
                environment.push((variable, pipe.path.to_string_lossy().into_owned()));
                let directory = pipe.disarm()?;
                for mut listener in listeners.drain(..) {
                    listener.also_remove_dir(directory.clone());
                    bound.push(BoundSource {
                        listener: Some(listener),
                        destination: destination.clone(),
                        socks: false,
                        stdio: false,
                        request: None,
                    });
                }
            }
            #[cfg(unix)]
            PlannedSource::Stdio { destination } => {
                bound.push(BoundSource {
                    listener: None,
                    destination,
                    socks: false,
                    stdio: true,
                    request: None,
                });
            }
        }
    }
    ensure_setup_deadline(deadline)?;
    Ok((bound, environment, skipped))
}

fn ensure_setup_deadline(deadline: Instant) -> Result<(), ForwardError> {
    if Instant::now() >= deadline {
        Err(ForwardError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "forwarding setup deadline elapsed",
        )))
    } else {
        Ok(())
    }
}

/// Create the private directory for a named-pipe forward and return the
/// socket path inside it (upstream `et_forward_sock_XXXXXX/sock`).
#[cfg(unix)]
fn create_forward_pipe(owner: Option<(u32, u32)>) -> Result<ForwardPipe, ForwardError> {
    create_forward_pipe_with(owner, |_| Ok(()))
}

#[cfg(unix)]
fn create_forward_pipe_with(
    owner: Option<(u32, u32)>,
    after_create: impl FnOnce(&std::path::Path) -> io::Result<()>,
) -> Result<ForwardPipe, ForwardError> {
    use std::os::unix::fs::DirBuilderExt;
    let (suffix, _) = et_core::keys::gen_id_passkey();
    let directory = std::env::temp_dir().join(format!("et_forward_sock_{suffix}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(ForwardError::Io)?;
    let pipe = ForwardPipe {
        path: directory.join("sock"),
        directory: Some(directory),
    };
    after_create(
        pipe.directory
            .as_deref()
            .ok_or(ForwardError::Protocol("forward pipe directory missing"))?,
    )
    .map_err(ForwardError::Io)?;
    if let (Some((uid, gid)), Some(directory)) = (owner, pipe.directory.as_deref()) {
        std::os::unix::fs::chown(directory, Some(uid), Some(gid)).map_err(ForwardError::Io)?;
    }
    Ok(pipe)
}

#[cfg(unix)]
struct ForwardPipe {
    path: std::path::PathBuf,
    directory: Option<std::path::PathBuf>,
}

#[cfg(unix)]
impl ForwardPipe {
    fn disarm(&mut self) -> Result<std::path::PathBuf, ForwardError> {
        self.directory
            .take()
            .ok_or(ForwardError::Protocol("forward pipe directory missing"))
    }
}

#[cfg(unix)]
impl Drop for ForwardPipe {
    fn drop(&mut self) {
        if let Some(directory) = self.directory.as_ref() {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_dir(directory);
        }
    }
}

#[cfg(unix)]
fn drain_wake(mut wake: &UnixStream) -> Result<(), ForwardError> {
    let mut buffer = [0u8; 64];
    loop {
        match wake.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(ForwardError::Io(error)),
        }
    }
}

pub fn is_forward_packet(header: u8) -> bool {
    header == TerminalPacketType::PortForwardDestinationRequest as u8
        || header == TerminalPacketType::PortForwardDestinationResponse as u8
        || header == TerminalPacketType::PortForwardData as u8
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use et_core::proto::{PortForwardData, PortForwardDestinationRequest, SocketEndpoint};
    use prost::Message;
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, TcpListener};
    use std::os::unix::net::UnixListener;
    use std::sync::{Barrier, Condvar};

    #[test]
    fn cancel_listener_does_not_wait_for_full_worker_queue() {
        let path = std::env::temp_dir().join(format!("et-cancel-full-{}.sock", std::process::id()));
        let request = PortForwardSourceRequest {
            source: Some(SocketEndpoint {
                name: Some(path.to_string_lossy().into_owned()),
                port: None,
            }),
            destination: Some(SocketEndpoint {
                name: Some("localhost".to_owned()),
                port: Some(1),
            }),
            environmentvariable: None,
        };
        let (release, gate) = mpsc::sync_channel(1);
        let (mut forwarder, _, _) = start_forwarder_hook(
            vec![ForwardSource::explicit(request.clone())],
            None,
            Instant::now() + Duration::from_secs(3),
            Arc::new(SystemForwardResolver),
            || {},
            move || {
                gate.recv().unwrap();
            },
        )
        .unwrap();
        for _ in 0..CHANNEL_CAPACITY {
            assert!(forwarder
                .commands
                .try_send(Command::Packet(Packet::new(255, vec![])))
                .is_ok());
        }
        // A client is waiting in the listener backlog while the worker is
        // busy and its queue is full.
        let _peer = UnixStream::connect(&path).unwrap();
        let emergency = forwarder.commands.clone();
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let cancelling = std::thread::spawn(move || {
            let result = forwarder.cancel_local_forward(&request);
            let closed = !path.exists();
            done_tx.send((result, closed)).unwrap();
            (forwarder, path)
        });
        let result = done_rx.recv_timeout(Duration::from_secs(3));
        // Release both possible blockers even if the assertion will fail.
        emergency.shutdown();
        release.send(()).unwrap();
        let (mut forwarder, path) = cancelling.join().unwrap();
        forwarder.shutdown_hard().unwrap();
        let (result, closed) = result.expect("cancel waited on full worker queue");
        result.unwrap();
        // The busy worker held no reference, so the listener closed at once.
        assert!(closed);
        assert!(!path.exists());
    }

    #[test]
    fn disconnected_priority_does_not_mask_buffered_outbound_packet() {
        let (priority_tx, priority_rx) = channel::bounded::<Outbound>(1);
        let (outbound_tx, outbound_rx) = channel::bounded::<Outbound>(1);
        outbound_tx
            .send(Ok(Packet::new(
                TerminalPacketType::PortForwardData as u8,
                vec![1, 2, 3],
            )))
            .unwrap();
        drop(priority_tx);

        let packet =
            wait_outbound_from(&priority_rx, &outbound_rx, Duration::from_secs(1)).unwrap();

        assert_eq!(packet.payload(), &[1, 2, 3]);
    }

    struct GatedResolver {
        started: mpsc::SyncSender<()>,
        completed: Option<mpsc::SyncSender<()>>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl ForwardResolver for GatedResolver {
        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<std::net::SocketAddr>> {
            self.started.send(()).unwrap();
            let (released, changed) = &*self.gate;
            let mut released = released.lock().unwrap();
            while !*released {
                released = changed.wait(released).unwrap();
            }
            if let Some(completed) = self.completed.as_ref() {
                completed.send(()).unwrap();
            }
            Ok(Vec::new())
        }
    }

    #[test]
    fn queue_admission_time_does_not_extend_resolution_deadline() {
        let executor = Arc::new(ResolverExecutor::new());
        let active_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (active_started_tx, active_started_rx) = mpsc::sync_channel(RESOLVER_WORKERS);
        let start_barrier = Arc::new(Barrier::new(RESOLVER_WORKERS + 1));
        let mut active = Vec::new();
        for index in 0..RESOLVER_WORKERS {
            let executor = executor.clone();
            let gate = active_gate.clone();
            let started = active_started_tx.clone();
            let barrier = start_barrier.clone();
            active.push(std::thread::spawn(move || {
                barrier.wait();
                executor.resolve(
                    Arc::new(GatedResolver {
                        started,
                        completed: None,
                        gate,
                    }),
                    format!("active-{index}"),
                    1,
                    Instant::now() + Duration::from_secs(10),
                )
            }));
        }
        start_barrier.wait();
        for _ in 0..RESOLVER_WORKERS {
            active_started_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
        }

        let admission_delay = Duration::from_millis(1500);
        let queued_deadline = Instant::now() + admission_delay;
        let mut queued_receivers = Vec::new();
        {
            let mut requests = executor.queue.requests.lock().unwrap();
            for index in 0..RESOLVER_QUEUE_CAPACITY {
                let (result, receiver) = mpsc::sync_channel(1);
                queued_receivers.push(receiver);
                requests.push_back(ResolverRequest {
                    resolver: Arc::new(SystemForwardResolver),
                    host: format!("expired-{index}"),
                    port: 1,
                    deadline: queued_deadline,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    result,
                });
            }
            assert_eq!(requests.len(), RESOLVER_QUEUE_CAPACITY);
        }

        let target_start = Instant::now();
        let target_deadline = target_start + Duration::from_secs(3);
        let target_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (target_started_tx, target_started_rx) = mpsc::sync_channel(1);
        let (target_completed_tx, target_completed_rx) = mpsc::sync_channel(1);
        let (target_wait_tx, target_wait_rx) = mpsc::sync_channel(1);
        let (target_decision_tx, target_decision_rx) = mpsc::sync_channel(1);
        let (target_done_tx, target_done_rx) = mpsc::sync_channel(1);
        let target_executor = executor.clone();
        let target_gate_for_resolver = target_gate.clone();
        let target = std::thread::spawn(move || {
            let result = target_executor.resolve_with_observers(
                Arc::new(GatedResolver {
                    started: target_started_tx,
                    completed: Some(target_completed_tx),
                    gate: target_gate_for_resolver,
                }),
                "target".to_owned(),
                1,
                target_deadline,
                |remaining| target_wait_tx.send(remaining).unwrap(),
                |result| {
                    target_decision_tx
                        .send(result.as_ref().map(|_| ()).map_err(io::Error::kind))
                        .unwrap()
                },
            );
            target_done_tx.send(result).unwrap();
        });

        assert!(matches!(
            target_done_rx.recv_timeout(admission_delay),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        executor.queue.changed.notify_all();
        {
            let (released, changed) = &*active_gate;
            *released.lock().unwrap() = true;
            changed.notify_all();
        }
        let target_wait = target_wait_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("target caller did not begin its result wait after admission");
        target_started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("target resolver did not start after delayed admission");
        let decision = target_decision_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("target caller did not make a bounded timeout decision");

        {
            let (released, changed) = &*target_gate;
            *released.lock().unwrap() = true;
            changed.notify_all();
        }
        target_completed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("late target callback did not complete after release");
        let result = target_done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("target caller did not return its timeout decision");
        target.join().unwrap();
        for worker in active {
            worker.join().unwrap().unwrap();
        }
        drop(queued_receivers);

        assert!(
            target_wait <= target_deadline.duration_since(target_start) - admission_delay,
            "queue admission extended the caller's result-wait budget"
        );
        assert_eq!(decision, Err(io::ErrorKind::TimedOut));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn later_unix_source_failure_rolls_back_prior_tcp_listener() {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = probe.local_addr().unwrap();
        drop(probe);
        let directory =
            std::env::temp_dir().join(format!("et-forward-rollback-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let occupied = directory.join("occupied.sock");
        std::fs::write(&occupied, b"occupied").unwrap();
        let requests = vec![
            PortForwardSourceRequest {
                source: Some(SocketEndpoint {
                    name: Some(Ipv4Addr::LOCALHOST.to_string()),
                    port: Some(i32::from(address.port())),
                }),
                destination: None,
                environmentvariable: None,
            },
            PortForwardSourceRequest {
                source: Some(SocketEndpoint {
                    name: Some(occupied.to_string_lossy().into_owned()),
                    port: None,
                }),
                destination: None,
                environmentvariable: None,
            },
        ];
        assert!(Forwarder::start_with_user_deadline(
            requests,
            None,
            Instant::now() + Duration::from_secs(1),
            Arc::new(SystemForwardResolver),
        )
        .is_err());
        TcpListener::bind(address).expect("later source failure retained prior listener");
        std::fs::remove_file(occupied).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn shutdown_completes_with_command_and_outbound_queues_saturated() {
        let directory = std::env::temp_dir().join(format!(
            "et-forward-saturated-shutdown-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("listener.sock");
        let request = PortForwardSourceRequest {
            source: Some(SocketEndpoint {
                name: Some(path.to_string_lossy().into_owned()),
                port: None,
            }),
            destination: Some(SocketEndpoint {
                name: Some("localhost".to_owned()),
                port: Some(1),
            }),
            environmentvariable: None,
        };
        let forwarder = Forwarder::start(vec![request]).unwrap();
        let mut fd = 1;
        loop {
            let packet = Packet::new(
                TerminalPacketType::PortForwardDestinationRequest as u8,
                PortForwardDestinationRequest {
                    destination: None,
                    fd: Some(fd),
                    window: None,
                }
                .encode_to_vec(),
            );
            match forwarder.commands.try_send(Command::Packet(packet)) {
                Ok(()) => fd += 1,
                Err(TryCommandError::Full(_)) => break,
                Err(TryCommandError::Closed) => {
                    panic!("forwarding worker stopped before saturation")
                }
            }
        }
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let result = forwarder.shutdown();
            let _ = done_tx.send(result);
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("forwarder shutdown hung with both queues saturated")
            .unwrap();
        assert!(!path.exists(), "owned Unix listener was not retired");
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn shutdown_and_drop_ignore_a_full_non_emitting_command_queue() {
        for drop_only in [false, true] {
            let directory = std::env::temp_dir().join(format!(
                "ef{}{}",
                std::process::id(),
                u8::from(drop_only)
            ));
            std::fs::create_dir_all(&directory).unwrap();
            let path = directory.join("s");
            let request = PortForwardSourceRequest {
                source: Some(SocketEndpoint {
                    name: Some(path.to_string_lossy().into_owned()),
                    port: None,
                }),
                destination: Some(SocketEndpoint {
                    name: Some("localhost".to_owned()),
                    port: Some(1),
                }),
                environmentvariable: None,
            };
            let (worker_entered_tx, worker_entered_rx) = mpsc::sync_channel(1);
            let (worker_release_tx, worker_release_rx) = mpsc::sync_channel(1);
            let (forwarder, _, _) = start_forwarder_hook(
                vec![ForwardSource::explicit(request)],
                None,
                Instant::now() + Duration::from_secs(3),
                Arc::new(SystemForwardResolver),
                || {},
                move || {
                    worker_entered_tx.send(()).unwrap();
                    worker_release_rx.recv().unwrap();
                },
            )
            .unwrap();
            worker_entered_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("forwarding worker did not reach its deterministic gate");

            for socket_id in 1..=CHANNEL_CAPACITY {
                let packet = Packet::new(
                    TerminalPacketType::PortForwardData as u8,
                    PortForwardData {
                        sourcetodestination: Some(false),
                        socketid: Some(i32::try_from(socket_id).unwrap()),
                        buffer: None,
                        error: None,
                        closed: Some(true),
                        window: None,

                        half_close: None,
                    }
                    .encode_to_vec(),
                );
                forwarder
                    .commands
                    .try_send(Command::Packet(packet))
                    .unwrap_or_else(|_| panic!("command queue filled before capacity"));
            }
            let overflow = Packet::new(
                TerminalPacketType::PortForwardData as u8,
                PortForwardData {
                    sourcetodestination: Some(false),
                    socketid: Some(i32::MAX),
                    buffer: None,
                    error: None,
                    closed: Some(true),
                    window: None,

                    half_close: None,
                }
                .encode_to_vec(),
            );
            assert!(matches!(
                forwarder.commands.try_send(Command::Packet(overflow)),
                Err(TryCommandError::Full(_))
            ));

            let shutdown_observer = forwarder.commands.clone();
            let (done_tx, done_rx) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let result = if drop_only {
                    drop(forwarder);
                    Ok(())
                } else {
                    forwarder.shutdown()
                };
                let _ = done_tx.send(result);
            });
            let shutdown_observed = shutdown_observer.wait_shutdown_timeout(Duration::from_secs(2));
            if !shutdown_observed {
                // Failure-only cleanup: release the worker through the queue's
                // independent cancellation path before reporting the defect.
                shutdown_observer.shutdown();
            }
            worker_release_tx.send(()).unwrap();
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("queue-independent shutdown did not join the worker")
                .unwrap();
            assert!(
                shutdown_observed,
                "Forwarder shutdown did not signal queue-independent cancellation"
            );
            assert!(!path.exists(), "shutdown retained the owned Unix listener");
            std::fs::remove_dir(directory).unwrap();
        }
    }

    #[test]
    fn named_pipe_failure_after_directory_creation_cleans_and_retries() {
        // Given
        let created = RefCell::new(None);

        // When
        let error = match create_forward_pipe_with(None, |directory| {
            *created.borrow_mut() = Some(directory.to_path_buf());
            Err(io::Error::other("injected before chown"))
        }) {
            Ok(_) => panic!("injected directory failure succeeded"),
            Err(error) => error,
        };
        let directory = created.into_inner().unwrap();

        // Then
        assert!(matches!(error, ForwardError::Io(_)));
        assert!(!directory.exists());
        std::fs::create_dir(&directory).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn named_pipe_post_bind_failure_cleans_socket_and_directory_then_retries() {
        // Given
        let pipe = create_forward_pipe(None).unwrap();
        let directory = pipe.directory.as_ref().unwrap().clone();
        let path = pipe.path.clone();
        let listener = UnixListener::bind(&path).unwrap();

        // When: a later bind/configuration step fails and ownership never transfers.
        drop(pipe);

        // Then
        assert!(!path.exists());
        assert!(!directory.exists());
        drop(listener);
        std::fs::create_dir(&directory).unwrap();
        let retry = UnixListener::bind(&path).unwrap();
        drop(retry);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn inline_forwarder_spawns_no_worker_and_supports_zero_copy_tx_rx() {
        let dest_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();
        let src_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let src_port = src_probe.local_addr().unwrap().port();
        drop(src_probe);

        let request = PortForwardSourceRequest {
            source: Some(SocketEndpoint {
                name: Some(Ipv4Addr::LOCALHOST.to_string()),
                port: Some(i32::from(src_port)),
            }),
            destination: Some(SocketEndpoint {
                name: Some(Ipv4Addr::LOCALHOST.to_string()),
                port: Some(i32::from(dest_addr.port())),
            }),
            environmentvariable: None,
        };
        let src_fwd = Forwarder::start_inline(vec![request]).unwrap();
        let dst_fwd = Forwarder::start_inline(Vec::new()).unwrap();
        assert!(src_fwd.worker.is_none());
        assert!(dst_fwd.worker.is_none());
        assert!(src_fwd.wake_if_threaded().is_none());
        assert!(dst_fwd.wake_if_threaded().is_none());

        let mut app_client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, src_port)).unwrap();
        app_client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let mut src_state = FastPollState::new();
        let mut dst_state = FastPollState::new();
        let pump = |fwd: &Forwarder, state: &mut FastPollState| {
            fwd.collect_fast_poll_routes(state);
            let mut fds = Vec::new();
            state.push_descriptors(&mut fds);
            let timeout = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 20_000_000,
            };
            let _ = rustix::event::poll(&mut fds, Some(&timeout));
            state.record_revents(&fds);
            drop(fds);
        };

        // 1. Accept on source -> DestinationRequest -> Destination connects -> Response
        let req = loop {
            pump(&src_fwd, &mut src_state);
            src_fwd.service_fast_poll(&mut src_state);
            if let Some(pkt) = src_fwd.try_outbound().unwrap() {
                break pkt;
            }
        };
        dst_fwd.receive(req).unwrap();
        let (mut app_server, _) = dest_listener.accept().unwrap();
        app_server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let resp = loop {
            pump(&dst_fwd, &mut dst_state);
            dst_fwd.service_fast_poll(&mut dst_state);
            if let Some(pkt) = dst_fwd.try_outbound().unwrap() {
                break pkt;
            }
        };
        src_fwd.receive(resp).unwrap();

        // 2. Client writes payload -> source captures zero-copy via service_fast_poll_with
        //    -> delivered straight into destination via try_receive_slice!
        let msg = b"zero-copy-inline-payload";
        app_client.write_all(msg).unwrap();
        let mut direct_slices: Vec<(u8, Vec<u8>)> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while direct_slices.is_empty() {
            assert!(Instant::now() < deadline, "timed out waiting for direct TX");
            pump(&src_fwd, &mut src_state);
            src_fwd
                .service_fast_poll_with(&mut src_state, |header, payload| {
                    direct_slices.push((header, payload.to_vec()));
                    Ok::<bool, std::convert::Infallible>(true)
                })
                .unwrap();
        }
        assert!(src_fwd.try_outbound().unwrap().is_none());
        for (header, payload) in direct_slices {
            assert!(dst_fwd.try_receive_slice(header, &payload).unwrap());
        }
        let mut received = vec![0u8; msg.len()];
        app_server.read_exact(&mut received).unwrap();
        assert_eq!(&received, msg);

        // 3. Reply flows back via fallback (on_data returns Ok(false))
        let reply = b"reply-via-fallback";
        app_server.write_all(reply).unwrap();
        let reply_pkt = loop {
            assert!(Instant::now() < deadline, "timed out waiting for reply");
            pump(&dst_fwd, &mut dst_state);
            dst_fwd
                .service_fast_poll_with(&mut dst_state, |_, _| {
                    Ok::<bool, std::convert::Infallible>(false)
                })
                .unwrap();
            if let Some(pkt) = dst_fwd.try_outbound().unwrap() {
                break pkt;
            }
        };
        assert!(src_fwd
            .try_receive_slice(reply_pkt.header(), reply_pkt.payload())
            .unwrap());
        let mut got_reply = vec![0u8; reply.len()];
        app_client.read_exact(&mut got_reply).unwrap();
        assert_eq!(&got_reply, reply);

        src_fwd.shutdown().unwrap();
        dst_fwd.shutdown().unwrap();
    }
}
