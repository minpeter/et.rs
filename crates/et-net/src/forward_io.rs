use std::io::{self, Read, Write};
use std::net::Shutdown;
#[cfg(windows)]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crossbeam_channel as channel;

use crate::forward_endpoint::{Endpoint, ForwardListener, ForwardStream};
#[cfg(windows)]
use crate::ssh_agent_session_bind::AgentSessionBindReplies;
#[cfg(windows)]
use crate::x11_forward::X11Setup;
use et_core::proto::SocketEndpoint;

#[cfg(windows)]
use super::forward_worker::Role;
#[cfg(windows)]
use super::forward_worker::TryCommandError;
use super::forward_worker::{Command, CommandSender};

pub(crate) const READ_CHUNK: usize = 64 * 1024;
/// Bytes read from a forwarded socket per data packet. A whole read encodes
/// to a `PortForwardData` frame that still fits the allocator's 64 KiB size
/// class (like the terminal pipe's 65,472-byte chunks); the receive bound
/// stays `MAX_DATA_PACKET` for compatibility with peers that send 64 KiB.
#[cfg(unix)]
pub(crate) const FORWARD_READ_LEN: usize = READ_CHUNK - 64;

#[cfg(windows)]
const IO_CANCEL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
/// Incomplete SOCKS handshakes beyond this are closed on accept.
pub(crate) const MAX_PENDING_SOCKS: usize = 64;
/// A SOCKS handshake that does not finish within this is closed.
pub(crate) const SOCKS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Admit one incomplete SOCKS handshake, or refuse when the cap is reached.
pub(crate) fn try_admit_socks(pending: &AtomicUsize) -> bool {
    let previous = pending.fetch_add(1, Ordering::AcqRel);
    if previous >= MAX_PENDING_SOCKS {
        pending.fetch_sub(1, Ordering::AcqRel);
        false
    } else {
        true
    }
}

struct SocksAdmit(Arc<AtomicUsize>);

impl Drop for SocksAdmit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FlowWindow {
    pub(crate) bytes: i64,
    pub(crate) packets: i64,
}

#[cfg(windows)]
pub(crate) fn subtract_saturating(counter: &AtomicI64, amount: i64) -> i64 {
    if amount <= 0 {
        return counter.load(Ordering::Acquire);
    }
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            Some(current.saturating_sub(amount).max(0))
        })
        .unwrap_or(0)
}

#[cfg(windows)]
pub(crate) fn commit_reservation(active: &ActiveIo, bytes: i64) {
    if bytes <= 0 || active.window.load(Ordering::Acquire) < 0 {
        return;
    }
    active.in_flight.fetch_add(bytes, Ordering::AcqRel);
    active.packets_in_flight.fetch_add(1, Ordering::AcqRel);
    subtract_saturating(&active.reserved_bytes, bytes);
    subtract_saturating(&active.reserved_packets, 1);
}

pub(crate) struct BoundSource {
    pub(crate) listener: Option<ForwardListener>,
    pub(crate) destination: SocketEndpoint,
    pub(crate) socks: bool,
    pub(crate) stdio: bool,
    pub(crate) request: Option<et_core::proto::PortForwardSourceRequest>,
}

#[cfg(windows)]
#[derive(Clone)]
pub(crate) struct DirectLanes {
    pub(crate) outbound: channel::Sender<crate::forward::Outbound>,
    pub(crate) priority: channel::Sender<crate::forward::Outbound>,
    #[cfg(unix)]
    pub(crate) wake_writer: Arc<std::os::unix::net::UnixStream>,
    #[cfg(unix)]
    pub(crate) wake_signalled: Arc<AtomicBool>,
    pub(crate) active_flag: Arc<AtomicBool>,
}

#[cfg(windows)]
impl DirectLanes {
    pub(crate) fn signal_wake(&self) {
        #[cfg(unix)]
        if !self.wake_signalled.swap(true, Ordering::AcqRel) {
            let _ = (&*self.wake_writer).write(&[1]);
        }
    }
}

#[cfg(windows)]
pub(crate) struct ActiveIo {
    // Dropping the sole sender requests shutdown after the queued data drains.
    pub(crate) writer: Option<channel::Sender<Vec<u8>>>,
    pub(crate) control: ForwardStream,
    pub(crate) cancel: channel::Receiver<()>,
    pub(crate) pending_bytes: Arc<AtomicUsize>,
    pub(crate) abandoned: Arc<AtomicBool>,
    pub(crate) active_flag: Arc<AtomicBool>,
    /// Stdio (`-W`) EOF shuts the remote write side and keeps the reply open.
    pub(crate) half_close_on_eof: bool,
    /// Bytes sent on this socket but not yet confirmed delivered by the peer.
    pub(crate) in_flight: Arc<AtomicI64>,
    /// Data packets sent but not yet confirmed delivered by the peer.
    pub(crate) packets_in_flight: Arc<AtomicI64>,
    /// Bytes read or being read but not yet emitted by the worker.
    pub(crate) reserved_bytes: Arc<AtomicI64>,
    /// Reads pending emission by the worker.
    pub(crate) reserved_packets: Arc<AtomicI64>,
    /// The peer's advertised byte window, or `-1` for a legacy peer.
    pub(crate) window: Arc<AtomicI64>,
    /// The peer's advertised packet window, or `-1` for a legacy peer.
    pub(crate) packet_window: Arc<AtomicI64>,
    /// Signals the parked reader that either in-flight counter dropped.
    pub(crate) in_flight_wake: channel::Sender<()>,
    /// Unit-test synchronization: reports both in-flight counts at a wait.
    #[cfg(test)]
    pub(crate) reader_window_blocked: channel::Receiver<FlowWindow>,
    /// Unit-test synchronization: reports sent counters before a read begins.
    #[cfg(test)]
    pub(crate) reader_read_started: channel::Receiver<FlowWindow>,
    /// Bytes received but not yet confirmed drained, batched for credit.
    pub(crate) credit_to_return: i64,
    /// Packets received but not yet confirmed drained, batched for credit.
    pub(crate) packet_credit_to_return: i64,
    /// Pending X11 setup cookie rewrite for X11 destination sockets.
    pub(crate) x11_setup: Option<X11Setup>,
    /// True while `x11_setup` is still active so the fast path defers to the worker.
    pub(crate) x11_pending: Arc<AtomicBool>,
}

/// Signal used to stop Windows listener threads. Windows cannot poll a
/// socket pair created this way, so the loop uses a non-blocking accept with
/// the same 10ms cadence upstream's `select()` timeout provides, driven by a
/// shared flag. Unix polls listeners from the forwarding loop instead.
#[cfg(windows)]
pub(crate) type ListenerStop = Arc<AtomicBool>;

/// Accept cadence for the Windows listener loop, matching the 10ms `select()`
/// timeout upstream uses for its accept/update loop.
#[cfg(windows)]
const ACCEPT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

#[cfg(windows)]
pub(crate) fn spawn_listener(
    source: BoundSource,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    stop: ListenerStop,
    worker_stopped: Arc<AtomicBool>,
    next_client_fd: Arc<AtomicI32>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let BoundSource {
            listener,
            destination,
            socks: _,
            stdio: _,
            request: _,
        } = source;
        let Some(listener) = listener else {
            return;
        };
        loop {
            if stop.load(Ordering::Acquire) || worker_stopped.load(Ordering::Acquire) {
                return;
            }
            let mut accepted_any = false;
            loop {
                match listener.accept() {
                    Ok(stream) => {
                        accepted_any = true;
                        let client_fd = next_client_fd.fetch_add(1, Ordering::Relaxed);
                        if client_fd <= 0 {
                            return;
                        }
                        if !send_accepted_until_stopped(
                            &commands,
                            &cancel,
                            &stop,
                            Command::Accepted {
                                client_fd,
                                destination: destination.clone(),
                                stream,
                                early: Vec::new(),
                                socks_version: None,
                                half_close_on_eof: false,
                                stdio: false,
                            },
                        ) {
                            return;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
            if !accepted_any {
                thread::sleep(ACCEPT_INTERVAL);
            }
        }
    })
}

// Listener cancellation must not wait for the transport pump to drain a full
// worker queue. A stream is admitted only once its Accepted command is queued;
// those already-admitted streams remain owned by the worker.
#[cfg(windows)]
fn send_accepted_until_stopped(
    commands: &CommandSender,
    cancel: &channel::Receiver<()>,
    stop: &ListenerStop,
    mut command: Command,
) -> bool {
    loop {
        if cancellation_requested(cancel) || stop.load(Ordering::Acquire) {
            return false;
        }
        match commands.try_send(command) {
            Ok(()) => return true,
            Err(TryCommandError::Closed) => return false,
            Err(TryCommandError::Full(pending)) => command = pending,
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(windows)]
pub(crate) fn spawn_socks_listener(
    source: BoundSource,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    stop: ListenerStop,
    next_client_fd: Arc<AtomicI32>,
) -> JoinHandle<()> {
    let pending_socks = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        let BoundSource { listener, .. } = source;
        let Some(listener) = listener else {
            return;
        };
        loop {
            if stop.load(Ordering::Acquire) {
                return;
            }
            match listener.accept() {
                Ok(stream) => {
                    let client_fd = next_client_fd.fetch_add(1, Ordering::Relaxed);
                    if client_fd <= 0 || cancellation_requested(&cancel) {
                        stream.shutdown();
                        return;
                    }
                    spawn_socks_handshake(
                        client_fd,
                        stream,
                        &pending_socks,
                        commands.clone(),
                        cancel.clone(),
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
            thread::sleep(ACCEPT_INTERVAL);
        }
    })
}

/// Finish one accepted SOCKS client's handshake on its own thread (it reads
/// with timeouts), then hand the stream to the worker as `Accepted`.
/// Incomplete handshakes beyond `MAX_PENDING_SOCKS` are closed at once.
pub(crate) fn spawn_socks_handshake(
    client_fd: i32,
    stream: ForwardStream,
    pending_socks: &Arc<AtomicUsize>,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
) {
    if cancellation_requested(&cancel) || !try_admit_socks(pending_socks) {
        stream.shutdown();
        return;
    }
    let admit = SocksAdmit(pending_socks.clone());
    thread::spawn(move || {
        let _admit = admit;
        let deadline = std::time::Instant::now() + SOCKS_HANDSHAKE_TIMEOUT;
        if let Some(accepted) = finish_socks_handshake(client_fd, stream, &cancel, deadline) {
            let _ = commands.send(accepted);
        }
    });
}

fn finish_socks_handshake(
    client_fd: i32,
    mut stream: ForwardStream,
    cancel: &channel::Receiver<()>,
    deadline: std::time::Instant,
) -> Option<Command> {
    use crate::socks::{feed_socks_handshake, SocksHandshake, SocksParseStatus};

    #[cfg(unix)]
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    #[cfg(windows)]
    let _ = stream.set_nonblocking(true);
    let mut state = SocksHandshake::default();
    let mut buffer = [0u8; 1024];
    let outcome = loop {
        if cancellation_requested(cancel) {
            return None;
        }
        match feed_socks_handshake(&mut state) {
            SocksParseStatus::Complete => break true,
            SocksParseStatus::Error => {
                if !state.reply.is_empty() {
                    #[cfg(unix)]
                    let _ = stream.write_all(&state.reply);
                    #[cfg(windows)]
                    let _ = write_all_cancellable(&mut stream, &state.reply, cancel);
                }
                break false;
            }
            SocksParseStatus::NeedMore => {
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                if !state.reply.is_empty() {
                    let reply = std::mem::take(&mut state.reply);
                    #[cfg(unix)]
                    let wrote = stream.write_all(&reply).is_ok();
                    #[cfg(windows)]
                    let wrote =
                        matches!(write_all_cancellable(&mut stream, &reply, cancel), Ok(true));
                    if !wrote {
                        break false;
                    }
                }
                match stream.read(&mut buffer) {
                    Ok(0) => break false,
                    Ok(count) => state.push(&buffer[..count]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    #[cfg(unix)]
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    #[cfg(windows)]
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        let wait_until = deadline
                            .min(std::time::Instant::now() + std::time::Duration::from_millis(200));
                        match crate::connection_nonblocking::wait_readable(
                            stream.tcp_stream(),
                            wait_until,
                        ) {
                            Ok(()) => {}
                            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                            Err(_) => break false,
                        }
                    }
                    Err(_) => break false,
                }
            }
        }
    };
    if !outcome || cancellation_requested(cancel) {
        stream.shutdown();
        return None;
    }
    // Follow-on bytes can already be buffered after CONNECT completes.
    // Cap at one forwarding data packet so pipelined clients cannot cause
    // unbounded memory growth or exceed MAX_DATA_PACKET; remaining bytes
    // stay in the socket receive buffer and are read in order once active.
    let _ = stream.set_nonblocking(true);
    while state.early_data.len() < crate::forward_worker::MAX_DATA_PACKET {
        let remaining = crate::forward_worker::MAX_DATA_PACKET - state.early_data.len();
        let limit = remaining.min(buffer.len());
        match stream.read(&mut buffer[..limit]) {
            Ok(0) | Err(_) => break,
            Ok(count) => state.early_data.extend_from_slice(&buffer[..count]),
        }
    }
    let _ = stream.set_nonblocking(false);
    #[cfg(unix)]
    let _ = stream.set_read_timeout(None);
    Some(Command::Accepted {
        client_fd,
        destination: state.destination,
        stream,
        early: state.early_data,
        socks_version: Some(state.version),
        half_close_on_eof: false,
        stdio: false,
    })
}

#[cfg(unix)]
pub(crate) fn spawn_stdio(
    destination: SocketEndpoint,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    next_client_fd: Arc<AtomicI32>,
    bridge: (
        Option<Arc<AtomicBool>>,
        Option<std::os::unix::net::UnixStream>,
    ),
) -> io::Result<JoinHandle<()>> {
    spawn_stdio_with(
        destination,
        commands,
        cancel,
        next_client_fd,
        bridge,
        (io::stdin(), io::stdout()),
    )
}

#[cfg(unix)]
fn spawn_stdio_with<I, O>(
    destination: SocketEndpoint,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    next_client_fd: Arc<AtomicI32>,
    bridge: (
        Option<Arc<AtomicBool>>,
        Option<std::os::unix::net::UnixStream>,
    ),
    (mut stdin, mut stdout): (I, O),
) -> io::Result<JoinHandle<()>>
where
    I: Read + Send + 'static,
    O: Write + Send + 'static,
{
    let (bridge_open, mut bridge_wake) = bridge;
    let stdout_commands = bridge_wake.is_none().then(|| commands.clone());
    let (worker_end, app_end) = std::os::unix::net::UnixStream::pair()?;
    let client_fd = next_client_fd.fetch_add(1, Ordering::Relaxed);
    if client_fd <= 0 {
        return Err(io::Error::other("stdio forward client id exhausted"));
    }
    let mut inbound = app_end.try_clone()?;
    let mut outbound = app_end;
    thread::spawn(move || {
        let mut buffer = [0u8; READ_CHUNK];
        loop {
            if cancellation_requested(&cancel) {
                let _ = inbound.shutdown(Shutdown::Write);
                break;
            }
            match stdin.read(&mut buffer) {
                Ok(0) => {
                    let _ = inbound.shutdown(Shutdown::Write);
                    break;
                }
                Ok(count) => {
                    if inbound.write_all(&buffer[..count]).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    let _ = inbound.shutdown(Shutdown::Write);
                    break;
                }
            }
        }
    });
    thread::spawn(move || {
        let mut buffer = [0u8; READ_CHUNK];
        loop {
            match outbound.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if stdout.write_all(&buffer[..count]).is_err() || stdout.flush().is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        // Upstream writes stdout synchronously before it closes the stdio
        // forward. Report the bridge closed only after every reply byte the
        // worker queued has reached stdout, then wake the session loop.
        if let Some(open) = &bridge_open {
            open.store(false, Ordering::Release);
        }
        if let Some(wake) = bridge_wake.as_mut() {
            let _ = wake.write(&[1]);
        } else if let Some(commands) = stdout_commands {
            commands.force_wake();
        }
    });
    Ok(thread::spawn(move || {
        let _ = commands.send(Command::Accepted {
            client_fd,
            destination,
            stream: ForwardStream::Unix(worker_end),
            early: Vec::new(),
            socks_version: None,
            half_close_on_eof: true,
            stdio: true,
        });
    }))
}

pub(crate) fn spawn_connector(
    client_fd: i32,
    socket_id: i32,
    destination: Endpoint,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    session_user: Option<(u32, u32)>,
    #[cfg(unix)] unix_connector: Option<Arc<dyn crate::forward::UnixConnector>>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        // EternalTerminal #934: the terminal's login session opens it.
        #[cfg(unix)]
        let result = match (&destination, unix_connector) {
            (Endpoint::Unix(path), Some(connector)) => {
                connector.connect_unix(path).map(ForwardStream::Unix)
            }
            _ => destination.connect_with_user(session_user),
        };
        #[cfg(windows)]
        let result = destination.connect_with_user(session_user);
        if !cancellation_requested(&cancel) {
            let _ = commands.send(Command::Connected {
                client_fd,
                socket_id,
                result,
            });
        }
    })
}

#[cfg(all(test, windows))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_io(
    role: Role,
    socket_id: i32,
    stream: ForwardStream,
    peer_window: Option<FlowWindow>,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    abandoned: Arc<AtomicBool>,
    bind_replies: Option<AgentSessionBindReplies>,
) -> io::Result<(ActiveIo, [JoinHandle<()>; 2])> {
    spawn_io_direct(
        role,
        socket_id,
        stream,
        peer_window,
        commands,
        cancel,
        abandoned,
        bind_replies,
        None,
    )
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_io_direct(
    role: Role,
    socket_id: i32,
    stream: ForwardStream,
    peer_window: Option<FlowWindow>,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    abandoned: Arc<AtomicBool>,
    bind_replies: Option<AgentSessionBindReplies>,
    direct: Option<DirectLanes>,
) -> io::Result<(ActiveIo, [JoinHandle<()>; 2])> {
    spawn_io_inner(
        ReaderSetup {
            role,
            socket_id,
            peer_window,
            read_limit: READ_CHUNK,
            bind_replies,
            direct,
        },
        stream,
        commands,
        cancel,
        abandoned,
    )
}

#[cfg(all(test, windows))]
fn spawn_io_with_read_limit(
    socket: (Role, i32),
    stream: ForwardStream,
    peer_window: Option<FlowWindow>,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    abandoned: Arc<AtomicBool>,
    read_limit: usize,
) -> io::Result<(ActiveIo, [JoinHandle<()>; 2])> {
    spawn_io_inner(
        ReaderSetup {
            role: socket.0,
            socket_id: socket.1,
            peer_window,
            read_limit,
            bind_replies: None,
            direct: None,
        },
        stream,
        commands,
        cancel,
        abandoned,
    )
}

#[cfg(windows)]
struct ReaderSetup {
    role: Role,
    socket_id: i32,
    peer_window: Option<FlowWindow>,
    read_limit: usize,
    bind_replies: Option<AgentSessionBindReplies>,
    direct: Option<DirectLanes>,
}

#[cfg(windows)]
fn spawn_io_inner(
    setup: ReaderSetup,
    stream: ForwardStream,
    commands: CommandSender,
    cancel: channel::Receiver<()>,
    abandoned: Arc<AtomicBool>,
) -> io::Result<(ActiveIo, [JoinHandle<()>; 2])> {
    let ReaderSetup {
        role,
        socket_id,
        peer_window,
        read_limit,
        bind_replies,
        direct,
    } = setup;
    let active_flag = direct.as_ref().map_or_else(
        || Arc::new(AtomicBool::new(true)),
        |lanes| lanes.active_flag.clone(),
    );
    let _ = stream.tcp_stream().set_nodelay(true);
    // Never use SO_RCVTIMEO/SO_SNDTIMEO with retry-on-TimedOut on Winsock:
    // when a blocking send() times out (WSAETIMEDOUT), AFD.SYS may already
    // have queued part or all of the buffer into TCP before cancelling the
    // IRP, so retrying from offset 0 silently duplicates stream bytes.
    // Nonblocking I/O + WSAPoll reports exact transfer counts (or 0 bytes on
    // WSAEWOULDBLOCK) while still observing cancellation every
    // IO_CANCEL_INTERVAL on both reader and writer threads.
    stream.set_nonblocking(true)?;
    let mut reader = stream.try_clone()?;
    let control = stream.try_clone()?;
    let (writer_tx, writer_rx) = channel::bounded::<Vec<u8>>(128);
    let reader_commands = commands.clone();
    let reader_cancel = cancel.clone();
    let reader_active_flag = active_flag.clone();
    let in_flight = Arc::new(AtomicI64::new(0));
    let packets_in_flight = Arc::new(AtomicI64::new(0));
    let reserved_bytes = Arc::new(AtomicI64::new(0));
    let reserved_packets = Arc::new(AtomicI64::new(0));
    // Install the negotiated window before the reader starts. Starting with a
    // disabled sentinel and applying the window after spawn let a ready socket
    // enqueue uncharged data during the handshake.
    let window = Arc::new(AtomicI64::new(peer_window.map_or(-1, |limit| limit.bytes)));
    let packet_window = Arc::new(AtomicI64::new(
        peer_window.map_or(-1, |limit| limit.packets),
    ));
    let (in_flight_wake_tx, in_flight_wake_rx) = channel::bounded::<()>(1);
    #[cfg(test)]
    let (reader_window_blocked_tx, reader_window_blocked_rx) = channel::bounded::<FlowWindow>(2);
    #[cfg(test)]
    let (reader_read_started_tx, reader_read_started_rx) = channel::bounded::<FlowWindow>(2);
    let reader_in_flight = in_flight.clone();
    let reader_packets_in_flight = packets_in_flight.clone();
    let reader_reserved_bytes = reserved_bytes.clone();
    let reader_reserved_packets = reserved_packets.clone();
    let reader_window = window.clone();
    let reader_packet_window = packet_window.clone();
    let mut bind_replies = bind_replies;
    let reader_direct = direct.clone();
    let (committed_tx, commit_received) = channel::bounded::<()>(128);
    let reader_handle = thread::spawn(move || {
        let mut buffer = [0u8; READ_CHUNK];
        let mut uncommitted = 0usize;
        loop {
            if cancellation_requested(&reader_cancel) || !reader_active_flag.load(Ordering::Acquire)
            {
                return;
            }
            let (read_len, windowed) = loop {
                while commit_received.try_recv().is_ok() {
                    uncommitted = uncommitted.saturating_sub(1);
                }
                let byte_window = reader_window.load(Ordering::Acquire);
                let packet_window = reader_packet_window.load(Ordering::Acquire);
                if byte_window < 0 || packet_window < 0 {
                    break (read_limit, false);
                }
                let bytes = reader_in_flight
                    .load(Ordering::Acquire)
                    .saturating_add(reader_reserved_bytes.load(Ordering::Acquire));
                let packets = reader_packets_in_flight
                    .load(Ordering::Acquire)
                    .saturating_add(reader_reserved_packets.load(Ordering::Acquire));
                let remaining_bytes = byte_window.saturating_sub(bytes);
                let remaining_packets = packet_window.saturating_sub(packets);
                if remaining_bytes <= 0 || remaining_packets <= 0 {
                    if uncommitted > 0 {
                        channel::select! {
                            recv(commit_received) -> result => {
                                if result.is_err() {
                                    return;
                                }
                                uncommitted = uncommitted.saturating_sub(1);
                            }
                            recv(reader_cancel) -> _ => return,
                        }
                        continue;
                    }
                    #[cfg(test)]
                    let _ = reader_window_blocked_tx.try_send(FlowWindow { bytes, packets });
                    channel::select! {
                        recv(in_flight_wake_rx) -> result => {
                            if result.is_err() {
                                return;
                            }
                        }
                        recv(reader_cancel) -> _ => return,
                    }
                    continue;
                }
                let read_len = remaining_bytes.min(read_limit as i64);
                reader_reserved_bytes.fetch_add(read_len, Ordering::AcqRel);
                reader_reserved_packets.fetch_add(1, Ordering::AcqRel);
                break (usize::try_from(read_len).unwrap_or(read_limit), true);
            };
            #[cfg(test)]
            let _ = reader_read_started_tx.try_send(FlowWindow {
                bytes: reader_reserved_bytes.load(Ordering::Acquire),
                packets: reader_reserved_packets.load(Ordering::Acquire),
            });
            let release_reservation = |bytes: i64| {
                if windowed {
                    subtract_saturating(&reader_reserved_bytes, bytes);
                    subtract_saturating(&reader_reserved_packets, 1);
                }
            };
            match reader.read(&mut buffer[..read_len]) {
                Ok(0) => {
                    release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                    if !cancellation_requested(&reader_cancel) {
                        let _ = reader_commands.send(Command::Closed { role, socket_id });
                    }
                    return;
                }
                Ok(count) => {
                    let forwarded = if let Some(replies) = bind_replies.as_mut() {
                        match replies.consume(&buffer[..count]) {
                            Ok(forwarded) => forwarded,
                            Err(()) => {
                                // Already logged. The stream cannot be resynchronized.
                                release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                                if !cancellation_requested(&reader_cancel) {
                                    let _ = reader_commands.send(Command::IoFailed {
                                        role,
                                        socket_id,
                                        error: io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "invalid ssh agent reply to session binding",
                                        ),
                                    });
                                }
                                return;
                            }
                        }
                    } else {
                        buffer[..count].to_vec()
                    };
                    if forwarded.is_empty() {
                        // Only session-bind replies so far. Do not charge the
                        // window or present an empty read as EOF.
                        release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                        if cancellation_requested(&reader_cancel) {
                            return;
                        }
                        continue;
                    }
                    let actual = i64::try_from(forwarded.len()).unwrap_or(i64::MAX);
                    if windowed {
                        let reserved = i64::try_from(read_len).unwrap_or(i64::MAX);
                        subtract_saturating(
                            &reader_reserved_bytes,
                            reserved.saturating_sub(actual.min(reserved)),
                        );
                    }
                    if cancellation_requested(&reader_cancel) {
                        release_reservation(actual);
                        return;
                    }
                    if let Some(lanes) = reader_direct.as_ref() {
                        if !lanes.active_flag.load(Ordering::Acquire) {
                            release_reservation(actual);
                            return;
                        }
                        if windowed && actual > 0 {
                            reader_in_flight.fetch_add(actual, Ordering::AcqRel);
                            reader_packets_in_flight.fetch_add(1, Ordering::AcqRel);
                            subtract_saturating(&reader_reserved_bytes, actual);
                            subtract_saturating(&reader_reserved_packets, 1);
                        }
                        use prost::Message;
                        let packet = Ok(et_core::packet::Packet::new(
                            et_core::proto::TerminalPacketType::PortForwardData as u8,
                            et_core::proto::PortForwardData {
                                sourcetodestination: Some(role == Role::Source),
                                socketid: Some(socket_id),
                                buffer: Some(forwarded),
                                error: None,
                                closed: None,
                                half_close: None,
                                window: None,
                            }
                            .encode_to_vec(),
                        ));
                        channel::select! {
                            send(lanes.outbound, packet) -> result => {
                                if result.is_err() {
                                    return;
                                }
                            }
                            recv(reader_cancel) -> _ => return,
                        }
                        lanes.signal_wake();
                    } else {
                        if reader_commands
                            .send(Command::Read {
                                role,
                                socket_id,
                                buffer: forwarded,
                                committed: committed_tx.clone(),
                            })
                            .is_err()
                        {
                            release_reservation(actual);
                            return;
                        }
                        if windowed {
                            uncommitted += 1;
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                    if cancellation_requested(&reader_cancel)
                        || !reader_active_flag.load(Ordering::Acquire)
                    {
                        return;
                    }
                    match crate::connection_nonblocking::wait_readable(
                        reader.tcp_stream(),
                        std::time::Instant::now() + IO_CANCEL_INTERVAL,
                    ) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                        Err(error) => {
                            if !cancellation_requested(&reader_cancel)
                                && reader_active_flag.load(Ordering::Acquire)
                            {
                                let _ = reader_commands.send(Command::IoFailed {
                                    role,
                                    socket_id,
                                    error,
                                });
                            }
                            return;
                        }
                    }
                }
                Err(error) => {
                    release_reservation(i64::try_from(read_len).unwrap_or(i64::MAX));
                    if !cancellation_requested(&reader_cancel)
                        && reader_active_flag.load(Ordering::Acquire)
                    {
                        let _ = reader_commands.send(Command::IoFailed {
                            role,
                            socket_id,
                            error,
                        });
                    }
                    return;
                }
            }
        }
    });
    let writer_commands = commands;
    let writer_cancel = cancel.clone();
    let pending_bytes = Arc::new(AtomicUsize::new(0));
    let writer_pending_bytes = pending_bytes.clone();
    let writer_abandoned = abandoned.clone();
    let writer_window = window.clone();
    let writer_direct = direct;
    let writer_handle = thread::spawn(move || {
        let mut writer = stream;
        let mut credit_to_return = 0i64;
        let mut packet_credit_to_return = 0i64;
        let flush_credit = |lanes: &DirectLanes,
                            credit: &mut i64,
                            packets: &mut i64,
                            cancel: &channel::Receiver<()>|
         -> bool {
            let bytes = std::mem::take(credit);
            let pkt = std::mem::take(packets);
            if bytes <= 0 || pkt <= 0 {
                return true;
            }
            use prost::Message;
            let packet = Ok(et_core::packet::Packet::new(
                et_core::proto::TerminalPacketType::PortForwardData as u8,
                et_core::proto::PortForwardData {
                    sourcetodestination: Some(role == Role::Source),
                    socketid: Some(socket_id),
                    buffer: None,
                    error: None,
                    closed: None,
                    half_close: None,
                    window: Some(et_core::proto::PortForwardWindow {
                        bytes: Some(bytes),
                        packets: Some(i32::try_from(pkt).unwrap_or(i32::MAX)),
                    }),
                }
                .encode_to_vec(),
            ));
            channel::select! {
                send(lanes.priority, packet) -> result => {
                    if result.is_err() {
                        return false;
                    }
                }
                recv(cancel) -> _ => return false,
            }
            lanes.signal_wake();
            true
        };
        loop {
            let buffer = if credit_to_return > 0 && writer_rx.is_empty() {
                channel::select! {
                    recv(writer_rx) -> command => match command {
                        Ok(command) => command,
                        Err(_) => {
                            if let Some(lanes) = writer_direct.as_ref() {
                                let _ = flush_credit(
                                    lanes,
                                    &mut credit_to_return,
                                    &mut packet_credit_to_return,
                                    &writer_cancel,
                                );
                            }
                            shutdown_write(&writer);
                            break;
                        }
                    },
                    recv(writer_cancel) -> _ => break,
                    default(std::time::Duration::from_millis(2)) => {
                        if let Some(lanes) = writer_direct.as_ref() {
                            if !flush_credit(
                                lanes,
                                &mut credit_to_return,
                                &mut packet_credit_to_return,
                                &writer_cancel,
                            ) {
                                break;
                            }
                        }
                        continue;
                    }
                }
            } else {
                channel::select! {
                    recv(writer_rx) -> command => match command {
                        Ok(command) => command,
                        Err(_) => {
                            // Disconnection is observed only after all admitted
                            // buffers drain, without needing a spare queue slot.
                            if let Some(lanes) = writer_direct.as_ref() {
                                let _ = flush_credit(
                                    lanes,
                                    &mut credit_to_return,
                                    &mut packet_credit_to_return,
                                    &writer_cancel,
                                );
                            }
                            shutdown_write(&writer);
                            break;
                        }
                    },
                    recv(writer_cancel) -> _ => break,
                }
            };
            let delivered = match write_all_cancellable(&mut writer, &buffer, &writer_cancel) {
                Ok(delivered) => delivered,
                Err(error) => {
                    if !cancellation_requested(&writer_cancel) {
                        let _ = writer_commands.send(Command::IoFailed {
                            role,
                            socket_id,
                            error,
                        });
                    }
                    break;
                }
            };
            if !delivered {
                break;
            }
            writer_pending_bytes.fetch_sub(buffer.len(), Ordering::AcqRel);
            if let Some(lanes) = writer_direct.as_ref() {
                if writer_window.load(Ordering::Acquire) >= 0 {
                    let drained = i64::try_from(buffer.len()).unwrap_or(i64::MAX);
                    credit_to_return = credit_to_return.saturating_add(drained);
                    packet_credit_to_return = packet_credit_to_return.saturating_add(1);
                    if (credit_to_return >= crate::forward_worker::state::CREDIT_RETURN_THRESHOLD
                        || packet_credit_to_return
                            >= crate::forward_worker::state::PACKET_CREDIT_RETURN_THRESHOLD)
                        && !flush_credit(
                            lanes,
                            &mut credit_to_return,
                            &mut packet_credit_to_return,
                            &writer_cancel,
                        )
                    {
                        break;
                    }
                }
            } else {
                // Return credit only after delivery to the local socket.
                let _ = writer_commands.send(Command::Drained {
                    role,
                    socket_id,
                    bytes: buffer.len(),
                });
            }
        }
        if writer_pending_bytes.load(Ordering::Acquire) != 0 {
            writer_abandoned.store(true, Ordering::Release);
        }
    });
    Ok((
        ActiveIo {
            writer: Some(writer_tx),
            control,
            cancel,
            pending_bytes,
            abandoned,
            active_flag,
            half_close_on_eof: false,
            in_flight,
            packets_in_flight,
            reserved_bytes,
            reserved_packets,
            window,
            packet_window,
            in_flight_wake: in_flight_wake_tx,
            #[cfg(test)]
            reader_window_blocked: reader_window_blocked_rx,
            #[cfg(test)]
            reader_read_started: reader_read_started_rx,
            credit_to_return: 0,
            packet_credit_to_return: 0,
            x11_setup: None,
            x11_pending: Arc::new(AtomicBool::new(false)),
        },
        [reader_handle, writer_handle],
    ))
}

pub(crate) fn shutdown_write(stream: &ForwardStream) {
    let _ = match stream {
        ForwardStream::Tcp(stream) => stream.shutdown(Shutdown::Write),
        #[cfg(unix)]
        ForwardStream::Unix(stream) => stream.shutdown(Shutdown::Write),
    };
}

#[cfg(windows)]
fn write_all_cancellable(
    writer: &mut ForwardStream,
    mut remaining: &[u8],
    cancel: &channel::Receiver<()>,
) -> io::Result<bool> {
    while !remaining.is_empty() {
        if cancellation_requested(cancel) {
            return Ok(false);
        }
        match writer.write(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => remaining = &remaining[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                match crate::connection_nonblocking::wait_writable(
                    writer.tcp_stream(),
                    std::time::Instant::now() + IO_CANCEL_INTERVAL,
                ) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

pub(crate) fn cancellation_requested(cancel: &channel::Receiver<()>) -> bool {
    !matches!(cancel.try_recv(), Err(channel::TryRecvError::Empty))
}

#[cfg(windows)]
pub(crate) fn close_write(io: &mut ActiveIo) {
    io.writer.take();
}

#[cfg(windows)]
pub(crate) fn stop_io(mut io: ActiveIo) {
    io.active_flag.store(false, Ordering::Release);
    close_write(&mut io);
    if !cancellation_requested(&io.cancel) {
        io.control.shutdown_read();
    } else {
        if io.pending_bytes.load(Ordering::Acquire) != 0 {
            io.abandoned.store(true, Ordering::Release);
        }
        io.control.shutdown();
    }
}

#[cfg(windows)]
pub(crate) fn abort_io(io: ActiveIo) {
    io.active_flag.store(false, Ordering::Release);
    // Hard cancellation abandons queued output and closes both socket halves
    // before joining, waking a writer blocked inside write_all.
    io.control.shutdown();
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crossbeam_channel as channel;
    use et_core::proto::SocketEndpoint;

    use super::{spawn_stdio_with, ForwardStream};
    use crate::forward_worker::{command_channel, Command};

    const EVENT_TIMEOUT: Duration = Duration::from_secs(3);

    #[test]
    fn stdio_bridge_reports_closed_only_after_the_final_reply_reaches_stdout() {
        struct GatedStdout {
            stream: UnixStream,
            flushing: channel::Sender<()>,
            release: Option<channel::Receiver<()>>,
        }
        impl Write for GatedStdout {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.stream.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                if let Some(release) = self.release.take() {
                    self.flushing.send(()).unwrap();
                    release.recv_timeout(EVENT_TIMEOUT).unwrap();
                }
                self.stream.flush()
            }
        }
        // Given: an `et -W` stdio bridge whose stdin stays open.
        let (_stdin_writer, stdin) = UnixStream::pair().unwrap();
        let (stdout, mut stdout_reader) = UnixStream::pair().unwrap();
        stdout_reader.set_read_timeout(Some(EVENT_TIMEOUT)).unwrap();
        let (flushing, flush_started) = channel::bounded(1);
        let (release, flush_release) = channel::bounded(1);
        let stdout = GatedStdout {
            stream: stdout,
            flushing,
            release: Some(flush_release),
        };
        let (wake_writer, mut wake_reader) = UnixStream::pair().unwrap();
        wake_reader.set_read_timeout(Some(EVENT_TIMEOUT)).unwrap();
        let open = Arc::new(AtomicBool::new(true));
        let (commands, command_receiver) = command_channel(8);
        // The test receiver reports Disconnected once every sender is gone.
        let _sender = commands.clone();
        let (_cancel, cancel_receiver) = channel::bounded(1);
        spawn_stdio_with(
            SocketEndpoint::default(),
            commands,
            cancel_receiver,
            Arc::new(AtomicI32::new(1)),
            (Some(open.clone()), Some(wake_writer)),
            (stdin, stdout),
        )
        .unwrap()
        .join()
        .unwrap();
        let Command::Accepted {
            stream: ForwardStream::Unix(mut worker_end),
            ..
        } = command_receiver.recv_timeout(EVENT_TIMEOUT).unwrap()
        else {
            panic!("stdio bridge did not announce its socket");
        };

        // When: the remote side closes first. The worker flushes the last
        // reply, then shuts its write half, while stdin is still open.
        worker_end.write_all(b"final-reply").unwrap();
        worker_end.shutdown(Shutdown::Write).unwrap();
        flush_started.recv_timeout(EVENT_TIMEOUT).unwrap();
        assert!(
            open.load(Ordering::Acquire),
            "bridge reported closed while stdout flush was still blocked"
        );
        release.send(()).unwrap();
        let mut reply = [0u8; 11];
        stdout_reader.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"final-reply");

        // Then: with every reply byte on stdout, the bridge reports closed
        // and wakes the session loop, as upstream closes the stdio forward.
        let mut byte = [0u8; 1];
        assert_eq!(wake_reader.read(&mut byte).unwrap(), 1);
        assert!(!open.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod socks_limits {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use crossbeam_channel as channel;

    use super::{finish_socks_handshake, try_admit_socks, MAX_PENDING_SOCKS};
    use crate::forward_endpoint::ForwardStream;
    use crate::forward_worker::Command;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (client, accepted)
    }

    #[test]
    fn socks_admission_stops_at_the_pending_cap() {
        let pending = AtomicUsize::new(0);
        for _ in 0..MAX_PENDING_SOCKS {
            assert!(try_admit_socks(&pending));
        }
        assert!(!try_admit_socks(&pending));
        assert_eq!(pending.load(Ordering::Acquire), MAX_PENDING_SOCKS);
        pending.fetch_sub(1, Ordering::AcqRel);
        assert!(try_admit_socks(&pending));
    }

    #[test]
    fn a_stalled_socks_handshake_is_closed_at_the_deadline() {
        let (mut peer, accepted) = pair();
        let _ = peer.set_read_timeout(Some(Duration::from_secs(2)));
        let (_cancel_tx, cancel) = channel::bounded::<()>(1);
        let started = Instant::now();
        let accepted = finish_socks_handshake(
            7,
            ForwardStream::Tcp(accepted),
            &cancel,
            Instant::now() - Duration::from_secs(1),
        );
        assert!(accepted.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn a_finished_socks_handshake_still_reports_the_destination() {
        let (mut peer, accepted) = pair();
        let _ = peer.set_read_timeout(Some(Duration::from_secs(2)));
        let (_cancel_tx, cancel) = channel::bounded::<()>(1);
        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&[0x00, 80]);
        peer.write_all(&request).unwrap();
        let accepted = finish_socks_handshake(
            8,
            ForwardStream::Tcp(accepted),
            &cancel,
            Instant::now() + Duration::from_secs(2),
        )
        .expect("handshake");
        match accepted {
            Command::Accepted {
                client_fd,
                destination,
                early,
                socks_version,
                ..
            } => {
                assert_eq!(client_fd, 8);
                assert_eq!(destination.name.as_deref(), Some("example.com"));
                assert_eq!(destination.port, Some(80));
                assert!(early.is_empty());
                assert_eq!(socks_version, Some(5));
            }
            _ => panic!("expected an accepted command"),
        }
    }

    #[test]
    fn pipelined_socks_early_data_is_capped_and_preserves_stream_order() {
        use crate::forward_worker::MAX_DATA_PACKET;

        let (mut peer, accepted) = pair();
        let (_cancel_tx, cancel) = channel::bounded::<()>(1);
        let mut request = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&[0x00, 80]);
        let payload: Vec<u8> = (0..(MAX_DATA_PACKET + 4096))
            .map(|index| (index % 251) as u8)
            .collect();
        let expected = payload.clone();
        let writer = std::thread::spawn(move || {
            peer.write_all(&request).unwrap();
            peer.write_all(&payload).unwrap();
            let _ = peer.shutdown(std::net::Shutdown::Write);
        });
        writer.join().unwrap();

        let accepted = finish_socks_handshake(
            9,
            ForwardStream::Tcp(accepted),
            &cancel,
            Instant::now() + Duration::from_secs(2),
        )
        .expect("handshake");
        match accepted {
            Command::Accepted {
                mut stream, early, ..
            } => {
                assert_eq!(early.len(), MAX_DATA_PACKET);
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).unwrap();
                assert_eq!(rest.len(), 4096);
                let mut combined = early;
                combined.extend_from_slice(&rest);
                assert_eq!(combined, expected);
            }
            _ => panic!("expected an accepted command"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn write_all_cancellable_preserves_exact_bytes_under_backpressure() {
        let (mut peer, accepted) = pair();
        let mut writer = ForwardStream::Tcp(accepted);
        writer.set_nonblocking(true).unwrap();
        let (_cancel_tx, cancel) = channel::bounded::<()>(1);
        let payload: Vec<u8> = (0..(2 * 1024 * 1024))
            .map(|index| ((index * 31 + 17) % 251) as u8)
            .collect();
        let expected = payload.clone();
        let reader = std::thread::spawn(move || {
            let mut received = Vec::with_capacity(expected.len());
            let mut chunk = [0u8; 4096];
            loop {
                match peer.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => {
                        received.extend_from_slice(&chunk[..count]);
                        if received.len() % (256 * 1024) < count {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("peer read failed: {error}"),
                }
            }
            received
        });
        for chunk in payload.chunks(65_536) {
            assert!(super::write_all_cancellable(&mut writer, chunk, &cancel).unwrap());
        }
        super::shutdown_write(&writer);
        let received = reader.join().unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }
}
