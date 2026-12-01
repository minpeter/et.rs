//! Forwarded Unix sockets opened from the SSH login session (upstream #934,
//! `TerminalSocket.cpp`). Linux only.
//!
//! `etserver` relays a forwarded Unix destination, but the connection should
//! come from the user's login session so the listener can check which login
//! opened it (`SO_PEERCRED`, cgroup, SELinux label). For each request
//! `etserver` makes a `SOCK_SEQPACKET` pair, writes the destination path on
//! its end, and sends `etterminal` the bare `TERMINAL_SOCKET_CONNECT` type byte
//! on the router stream with the other end attached (`SCM_RIGHTS`).
//! `etterminal` connects and answers on that pair with a native-endian `int`
//! errno, plus the connected socket when it is zero. A separate reply socket
//! for each open lets `etserver` keep draining terminal output meanwhile.

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::{
    recv, recvmsg, sendmsg, socket_with, socketpair, sockopt, AddressFamily, RecvAncillaryBuffer,
    RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, SocketAddrUnix, SocketFlags, SocketType,
};

use et_core::proto::TerminalPacketType;

/// Upstream `MAX_PENDING_REQUESTS`: opens queued on either side at once.
pub const MAX_PENDING_REQUESTS: usize = 64;
/// How long `etserver` waits for one open, upstream's five seconds.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Pause before retrying an open `etterminal` refused with `EAGAIN`.
pub const RETRY_DELAY: Duration = Duration::from_millis(50);
/// `sizeof(sockaddr_un::sun_path)` on Linux.
const SUN_PATH_LEN: usize = 108;

/// The router type byte that carries a request.
pub const SOCKET_CONNECT: u8 = TerminalPacketType::TerminalSocketConnect as u8;

fn errno(error: Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

/// `sendValue`: one value, optionally with a descriptor, never blocking and
/// never raising `SIGPIPE`.
fn send_value(socket: BorrowedFd<'_>, value: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let rights;
    if let Some(fd) = fd {
        rights = [fd];
        if !control.push(SendAncillaryMessage::ScmRights(&rights)) {
            return Err(errno(Errno::NOBUFS));
        }
    }
    loop {
        match sendmsg(
            socket,
            &[IoSlice::new(value)],
            &mut control,
            SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
        ) {
            Ok(sent) if sent == value.len() => return Ok(()),
            Ok(_) => return Err(errno(Errno::PROTO)),
            Err(Errno::INTR) => {}
            Err(error) => return Err(errno(error)),
        }
    }
}

/// `receiveValue`: fill `value` without blocking and take at most one
/// attached descriptor. Returns the byte count (0 at end of stream). A short,
/// truncated or descriptor-truncated message drops any descriptor; the first
/// two are `EPROTO`.
fn receive_value(socket: BorrowedFd<'_>, value: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let received = loop {
        match recvmsg(
            socket,
            &mut [IoSliceMut::new(value)],
            &mut control,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(received) => break received,
            Err(Errno::INTR) => {}
            Err(error) => return Err(errno(error)),
        }
    };
    // Every descriptor that arrived is owned here; all but one close on drop.
    let mut fd = None;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            for right in rights {
                if fd.is_none() {
                    fd = Some(right);
                }
            }
        }
    }
    let invalid = (received.bytes != 0 && received.bytes != value.len())
        || received.flags.contains(ReturnFlags::TRUNC);
    if invalid || received.flags.contains(ReturnFlags::CTRUNC) {
        fd = None;
    }
    if invalid {
        return Err(errno(Errno::PROTO));
    }
    Ok((received.bytes, fd))
}

/// Read one router type byte, keeping a request descriptor only when it is
/// attached to `TERMINAL_SOCKET_CONNECT` (upstream `readCommand`). Any other
/// descriptor is closed. `Ok(None)` means the router would block.
pub fn read_command(router: BorrowedFd<'_>) -> io::Result<Option<(u8, Option<OwnedFd>)>> {
    let mut command = [0u8; 1];
    match receive_value(router, &mut command) {
        Ok((0, _)) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok((_, fd)) => Ok(Some((
            command[0],
            fd.filter(|_| command[0] == SOCKET_CONNECT),
        ))),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

/// `requestTerminalSocket`, first half: the reply socket `etserver` waits on
/// and the request end to send with [`send_request`].
pub fn request_pair(path: &Path) -> io::Result<(OwnedFd, OwnedFd)> {
    let path = path.as_os_str().as_encoded_bytes();
    if path.len() >= SUN_PATH_LEN {
        return Err(errno(Errno::NAMETOOLONG));
    }
    if path.is_empty() || path.contains(&0) {
        return Err(errno(Errno::INVAL));
    }
    let (reply, request) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(errno)?;
    loop {
        match rustix::net::send(&reply, path, SendFlags::NOSIGNAL) {
            Ok(sent) if sent == path.len() => return Ok((reply, request)),
            Ok(_) => return Err(errno(Errno::PROTO)),
            Err(Errno::INTR) => {}
            Err(error) => return Err(errno(error)),
        }
    }
}

/// `requestTerminalSocket`, second half: the bare type byte on the router
/// stream with `request` attached. Must be written at a message boundary;
/// `WouldBlock` leaves nothing sent.
pub fn send_request(router: BorrowedFd<'_>, request: BorrowedFd<'_>) -> io::Result<()> {
    send_value(router, &[SOCKET_CONNECT], Some(request))
}

/// `receiveTerminalSocket`: `etterminal`'s answer on `reply`. `Ok(None)`
/// means it has not answered yet. The socket must be a connected `AF_UNIX`
/// stream; anything else, or a reply closed unanswered, is `EPROTO`.
pub fn receive_socket(reply: BorrowedFd<'_>) -> io::Result<Option<UnixStream>> {
    let mut value = [0u8; 4];
    let (count, fd) = match receive_value(reply, &mut value) {
        Ok(received) => received,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(error) => return Err(error),
    };
    let error = i32::from_ne_bytes(value);
    if let Some(fd) = fd {
        let stream_socket = count == value.len()
            && error == 0
            && sockopt::socket_type(&fd).is_ok_and(|kind| kind == SocketType::STREAM)
            && rustix::net::getpeername(&fd)
                .ok()
                .flatten()
                .is_some_and(|peer| peer.address_family() == AddressFamily::UNIX);
        if stream_socket {
            let stream = UnixStream::from(fd);
            // etterminal opened it non-blocking; the open file description
            // is shared, and forwarding expects a blocking stream.
            stream.set_nonblocking(false)?;
            return Ok(Some(stream));
        }
    }
    Err(if count == value.len() && error > 0 {
        io::Error::from_raw_os_error(error)
    } else {
        errno(Errno::PROTO)
    })
}

/// Wait until `reply` is readable or `deadline` passes; `false` on timeout.
pub fn wait_readable(reply: BorrowedFd<'_>, deadline: Instant) -> io::Result<bool> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        let timeout =
            rustix::event::Timespec::try_from(remaining).map_err(|_| errno(Errno::INVAL))?;
        let mut fds = [PollFd::new(&reply, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => {}
            Ok(_) => return Ok(true),
            Err(Errno::INTR) => {}
            Err(error) => return Err(errno(error)),
        }
    }
}

/// `openRequestedSocket`: `etterminal` connects to the requested path as the
/// login session and answers on `reply`.
pub fn open_requested_socket(reply: BorrowedFd<'_>) {
    let mut path = [0u8; SUN_PATH_LEN];
    let len = loop {
        match recv(reply, &mut path[..], RecvFlags::TRUNC | RecvFlags::DONTWAIT) {
            Ok((_, len)) => break Some(len),
            Err(Errno::INTR) => {}
            Err(_) => break None,
        }
    };
    let Some(len) = len.filter(|len| *len > 0 && *len < SUN_PATH_LEN) else {
        let _ = send_value(reply, &Errno::INVAL.raw_os_error().to_ne_bytes(), None);
        return;
    };
    let path = &path[..len];
    if path.contains(&0) {
        let _ = send_value(reply, &Errno::INVAL.raw_os_error().to_ne_bytes(), None);
        return;
    }
    // Skip a queued open if etserver has already abandoned the reply.
    let abandoned = loop {
        let mut fds = [PollFd::new(&reply, PollFlags::IN)];
        match poll(
            &mut fds,
            Some(&rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        ) {
            Ok(ready) => break ready != 0,
            Err(Errno::INTR) => {}
            Err(_) => break true,
        }
    };
    if abandoned {
        return;
    }
    let path = std::ffi::OsStr::from_bytes(path);
    let connected = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .and_then(|fd| {
        let address = SocketAddrUnix::new(path)?;
        rustix::net::connect(&fd, &address).map(|()| fd)
    });
    let _ = match connected {
        Ok(fd) => send_value(reply, &0i32.to_ne_bytes(), Some(fd.as_fd())),
        Err(error) => send_value(reply, &error.raw_os_error().to_ne_bytes(), None),
    };
}

/// Answer `EAGAIN` so `etserver` retries. The path is consumed first: closing
/// a `SOCK_SEQPACKET` socket with unread data resets its peer, which would
/// turn the retry into an `ECONNRESET` failure.
fn refuse(reply: OwnedFd) {
    let mut path = [0u8; SUN_PATH_LEN];
    while let Err(Errno::INTR) = recv(
        &reply,
        &mut path[..],
        RecvFlags::TRUNC | RecvFlags::DONTWAIT,
    ) {}
    let _ = send_value(
        reply.as_fd(),
        &Errno::AGAIN.raw_os_error().to_ne_bytes(),
        None,
    );
}

/// `etterminal`'s `TerminalSocketOpener`: one worker thread opens requests in
/// order, at most [`MAX_PENDING_REQUESTS`] at a time; beyond that a request
/// is refused with `EAGAIN` so `etserver` retries.
#[derive(Default)]
pub struct SocketOpener {
    stopping: Arc<AtomicBool>,
    pending: Arc<AtomicUsize>,
    worker: Option<(mpsc::Sender<OwnedFd>, JoinHandle<()>)>,
}

impl SocketOpener {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue an open for the request descriptor `etserver` attached.
    pub fn submit(&mut self, reply: OwnedFd) {
        if self.pending.load(Ordering::Acquire) >= MAX_PENDING_REQUESTS {
            return refuse(reply);
        }
        let Some(sender) = self.sender() else {
            return refuse(reply);
        };
        self.pending.fetch_add(1, Ordering::AcqRel);
        if let Err(mpsc::SendError(reply)) = sender.send(reply) {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            refuse(reply);
        }
    }

    fn sender(&mut self) -> Option<mpsc::Sender<OwnedFd>> {
        if self.worker.is_none() {
            let (sender, receiver) = mpsc::channel::<OwnedFd>();
            let stopping = Arc::clone(&self.stopping);
            let pending = Arc::clone(&self.pending);
            let handle = std::thread::Builder::new()
                .name("et-terminal-socket".to_owned())
                .spawn(move || {
                    while let Ok(reply) = receiver.recv() {
                        if !stopping.load(Ordering::Acquire) {
                            open_requested_socket(reply.as_fd());
                        }
                        drop(reply);
                        pending.fetch_sub(1, Ordering::AcqRel);
                    }
                })
                .ok()?;
            self.worker = Some((sender, handle));
        }
        self.worker.as_ref().map(|(sender, _)| sender.clone())
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }
}

impl Drop for SocketOpener {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some((sender, handle)) = self.worker.take() {
            drop(sender);
            let _ = handle.join();
        }
    }
}

/// `etserver`'s `TerminalSocketRequests` for one session whose terminal
/// advertised `supports_socket_connect`.
///
/// Forwarding connects on its own threads, but only the terminal bridge may
/// write the router stream, and only between messages. [`connect`] queues the
/// request end and wakes the bridge, which sends it with [`flush`]; the
/// caller then waits on its reply socket, retrying after `EAGAIN`, for at
/// most [`REQUEST_TIMEOUT`] like upstream.
///
/// [`connect`]: Self::connect
/// [`flush`]: Self::flush
pub struct TerminalSocketRequests {
    queue: Mutex<VecDeque<QueuedRequest>>,
    pending: AtomicUsize,
    wake_reader: UnixStream,
    wake_writer: UnixStream,
}

struct QueuedRequest {
    request: OwnedFd,
    /// Errno of a failed send, reported to the waiting connect.
    failure: Arc<AtomicI32>,
}

impl TerminalSocketRequests {
    pub fn new() -> io::Result<Self> {
        let (wake_reader, wake_writer) = UnixStream::pair()?;
        wake_reader.set_nonblocking(true)?;
        wake_writer.set_nonblocking(true)?;
        Ok(Self {
            queue: Mutex::new(VecDeque::new()),
            pending: AtomicUsize::new(0),
            wake_reader,
            wake_writer,
        })
    }

    /// Readable when [`flush`](Self::flush) has requests to send.
    pub fn wake(&self) -> BorrowedFd<'_> {
        self.wake_reader.as_fd()
    }

    /// Consume pending wakes; [`has_queued`](Self::has_queued) says what is
    /// left to send.
    pub fn drain_wake(&self) {
        let mut drained = [0u8; 64];
        while matches!((&self.wake_reader).read(&mut drained), Ok(count) if count > 0) {}
    }

    /// Whether requests wait for the router to become writable.
    pub fn has_queued(&self) -> bool {
        self.queue.lock().is_ok_and(|queue| !queue.is_empty())
    }

    /// Send queued requests on `router` until it would block. Call only at a
    /// router message boundary.
    pub fn flush(&self, router: BorrowedFd<'_>) {
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        while let Some(next) = queue.pop_front() {
            match send_request(router, next.request.as_fd()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    queue.push_front(next);
                    return;
                }
                Err(error) => {
                    // Dropping the request end ends the reply unanswered;
                    // the waiting connect reports this errno instead.
                    next.failure.store(
                        error.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
                        Ordering::Release,
                    );
                }
            }
        }
    }

    /// Open `path` from the terminal's login session.
    pub fn connect(&self, path: &Path) -> io::Result<UnixStream> {
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING_REQUESTS {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return Err(errno(Errno::AGAIN));
        }
        let result = self.connect_until(path, Instant::now() + REQUEST_TIMEOUT);
        self.pending.fetch_sub(1, Ordering::AcqRel);
        result
    }

    /// Forget a request its connect stopped waiting for, if still unsent,
    /// so an abandoned request never reaches the terminal or holds a slot.
    fn cancel(&self, failure: &Arc<AtomicI32>) {
        if let Ok(mut queue) = self.queue.lock() {
            queue.retain(|queued| !Arc::ptr_eq(&queued.failure, failure));
        }
    }

    #[cfg(test)]
    fn queued_count(&self) -> usize {
        self.queue.lock().map_or(0, |queue| queue.len())
    }

    fn connect_until(&self, path: &Path, deadline: Instant) -> io::Result<UnixStream> {
        loop {
            let (reply, request) = request_pair(path)?;
            let failure = Arc::new(AtomicI32::new(0));
            self.queue
                .lock()
                .map_err(|_| errno(Errno::IO))?
                .push_back(QueuedRequest {
                    request,
                    failure: Arc::clone(&failure),
                });
            let _ = (&self.wake_writer).write(&[1]);
            loop {
                if !wait_readable(reply.as_fd(), deadline)? {
                    self.cancel(&failure);
                    return Err(errno(Errno::TIMEDOUT));
                }
                match receive_socket(reply.as_fd()) {
                    Ok(Some(stream)) => return Ok(stream),
                    Ok(None) => {}
                    Err(error) if error.raw_os_error() == Some(Errno::AGAIN.raw_os_error()) => {
                        break
                    }
                    Err(error) => {
                        return Err(match failure.load(Ordering::Acquire) {
                            0 => error,
                            sent => io::Error::from_raw_os_error(sent),
                        })
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(errno(Errno::TIMEDOUT));
            }
            std::thread::sleep(remaining.min(RETRY_DELAY));
        }
    }
}

impl crate::forward::UnixConnector for TerminalSocketRequests {
    fn connect_unix(&self, path: &Path) -> io::Result<UnixStream> {
        self.connect(path)
    }
}

#[cfg(test)]
#[path = "terminal_socket_tests.rs"]
mod tests;
