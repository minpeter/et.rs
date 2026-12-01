use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

fn errno_of(error: &io::Error) -> Option<i32> {
    error.raw_os_error()
}

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_socket(name: &str) -> (TempDir, std::path::PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "et-tsock-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    (TempDir(dir), path)
}

/// Upstream "Terminal commands survive truncated control data": kernel
/// credentials overflow the one-descriptor control buffer, yet every command
/// byte still comes through.
#[test]
fn commands_survive_truncated_control_data() {
    let (writer, reader) = UnixStream::pair().unwrap();
    sockopt::set_socket_passcred(&reader, true).unwrap();
    let close = TerminalPacketType::TerminalClose as u8;
    (&writer).write_all(&[SOCKET_CONNECT, close]).unwrap();
    for expected in [SOCKET_CONNECT, close] {
        let (command, fd) = read_command(reader.as_fd()).unwrap().unwrap();
        assert_eq!(command, expected);
        assert!(fd.is_none());
    }
    reader.set_nonblocking(true).unwrap();
    assert!(read_command(reader.as_fd()).unwrap().is_none());
    drop(writer);
    assert_eq!(
        read_command(reader.as_fd()).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

/// A descriptor attached to any other command is closed, not kept.
#[test]
fn descriptors_on_other_commands_are_closed() {
    let (router, terminal) = UnixStream::pair().unwrap();
    let (kept, sent) = UnixStream::pair().unwrap();
    send_value(
        router.as_fd(),
        &[TerminalPacketType::TerminalClose as u8],
        Some(sent.as_fd()),
    )
    .unwrap();
    drop(sent);
    let (command, fd) = read_command(terminal.as_fd()).unwrap().unwrap();
    assert_eq!(command, TerminalPacketType::TerminalClose as u8);
    assert!(fd.is_none());
    // Every copy of the other end is gone, so `kept` sees end of stream.
    let mut byte = [0u8; 1];
    assert_eq!((&kept).read(&mut byte).unwrap(), 0);
}

#[test]
fn invalid_paths_are_refused_before_any_request() {
    let too_long = std::path::PathBuf::from(format!("/{}", "a".repeat(SUN_PATH_LEN)));
    assert_eq!(
        errno_of(&request_pair(&too_long).unwrap_err()),
        Some(Errno::NAMETOOLONG.raw_os_error())
    );
    assert_eq!(
        errno_of(&request_pair(Path::new("")).unwrap_err()),
        Some(Errno::INVAL.raw_os_error())
    );
}

/// Play `etterminal`: read one command off the router and hand its request to
/// a [`SocketOpener`].
fn serve_one(terminal: &UnixStream, opener: &mut SocketOpener) {
    let (command, fd) = read_command(terminal.as_fd()).unwrap().unwrap();
    assert_eq!(command, SOCKET_CONNECT);
    opener.submit(fd.expect("request descriptor"));
}

/// Run `connect` on another thread while this one plays the bridge and the
/// terminal, the way a session does.
fn connect_through(
    requests: &Arc<TerminalSocketRequests>,
    path: &Path,
) -> std::thread::JoinHandle<io::Result<UnixStream>> {
    let requests = Arc::clone(requests);
    let path = path.to_owned();
    std::thread::spawn(move || requests.connect(&path))
}

fn wait_queued(requests: &TerminalSocketRequests) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !requests.has_queued() {
        assert!(Instant::now() < deadline, "request never queued");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_terminal_opens_the_destination_and_hands_it_back() {
    let (_dir, path) = temp_socket("dest.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (router, terminal) = UnixStream::pair().unwrap();
    let requests = Arc::new(TerminalSocketRequests::new().unwrap());
    let connecting = connect_through(&requests, &path);
    wait_queued(&requests);
    requests.drain_wake();
    requests.flush(router.as_fd());
    assert!(!requests.has_queued());
    let mut opener = SocketOpener::new();
    serve_one(&terminal, &mut opener);
    let mut stream = connecting.join().unwrap().unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    // A blocking stream, whatever etterminal opened it as.
    assert!(!rustix::fs::fcntl_getfl(&stream)
        .unwrap()
        .contains(rustix::fs::OFlags::NONBLOCK));
    stream.write_all(b"ping").unwrap();
    let mut buffer = [0u8; 4];
    accepted.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"ping");
    accepted.write_all(b"pong").unwrap();
    stream.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"pong");
    // The listener sees the opener's credentials (here, this process).
    let peer = sockopt::socket_peercred(&accepted).unwrap();
    assert_eq!(peer.pid, rustix::process::getpid());
}

/// Upstream "Terminal socket handoff waits for a writable router": a full
/// router keeps the request queued, and it goes out once there is room.
#[test]
fn handoff_waits_for_a_writable_router() {
    let (router, terminal) = UnixStream::pair().unwrap();
    router.set_nonblocking(true).unwrap();
    terminal.set_nonblocking(true).unwrap();
    let data = [0u8; 4096];
    while (&router).write(&data).is_ok() {}
    let requests = Arc::new(TerminalSocketRequests::new().unwrap());
    let connecting = connect_through(&requests, Path::new("/dev/null/not-a-socket"));
    wait_queued(&requests);
    requests.flush(router.as_fd());
    assert!(requests.has_queued(), "a full router must keep the request");
    let mut sink = [0u8; 4096];
    while (&terminal).read(&mut sink).is_ok() {}
    requests.flush(router.as_fd());
    assert!(!requests.has_queued());
    terminal.set_nonblocking(false).unwrap();
    let mut opener = SocketOpener::new();
    serve_one(&terminal, &mut opener);
    let error = connecting.join().unwrap().unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::NOTDIR.raw_os_error()));
}

#[test]
fn a_refused_open_is_retried() {
    let (_dir, path) = temp_socket("retry.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (router, terminal) = UnixStream::pair().unwrap();
    let requests = Arc::new(TerminalSocketRequests::new().unwrap());
    let connecting = connect_through(&requests, &path);
    wait_queued(&requests);
    requests.flush(router.as_fd());
    // A busy etterminal answers EAGAIN.
    let (_, refused) = read_command(terminal.as_fd()).unwrap().unwrap();
    refuse(refused.unwrap());
    wait_queued(&requests);
    requests.flush(router.as_fd());
    let mut opener = SocketOpener::new();
    serve_one(&terminal, &mut opener);
    connecting.join().unwrap().unwrap();
    listener.accept().unwrap();
}

#[test]
fn an_unanswered_request_times_out() {
    let requests = TerminalSocketRequests::new().unwrap();
    let error = requests
        .connect_until(
            Path::new("/tmp/never"),
            Instant::now() + Duration::from_millis(100),
        )
        .unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::TIMEDOUT.raw_os_error()));
    // The abandoned request is never sent later.
    assert_eq!(requests.queued_count(), 0);
    assert!(!requests.has_queued());
}

#[test]
fn a_failed_send_reports_its_errno() {
    let (router, terminal) = UnixStream::pair().unwrap();
    drop(terminal);
    let requests = Arc::new(TerminalSocketRequests::new().unwrap());
    let connecting = connect_through(&requests, Path::new("/tmp/never"));
    wait_queued(&requests);
    requests.flush(router.as_fd());
    let error = connecting.join().unwrap().unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::PIPE.raw_os_error()));
}

#[test]
fn pending_requests_are_capped() {
    let requests = Arc::new(TerminalSocketRequests::new().unwrap());
    requests
        .pending
        .store(MAX_PENDING_REQUESTS, Ordering::Release);
    let error = requests.connect(Path::new("/tmp/never")).unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::AGAIN.raw_os_error()));
}

/// A queued open whose reply etserver already dropped is skipped.
#[test]
fn abandoned_requests_are_not_opened() {
    let (_dir, path) = temp_socket("abandoned.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (reply, request) = request_pair(&path).unwrap();
    drop(reply);
    open_requested_socket(request.as_fd());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn only_connected_unix_streams_are_accepted() {
    let (reply, request) = request_pair(Path::new("/tmp/x")).unwrap();
    let (datagram, _other) = std::os::unix::net::UnixDatagram::pair().unwrap();
    send_value(request.as_fd(), &0i32.to_ne_bytes(), Some(datagram.as_fd())).unwrap();
    let mut path = [0u8; SUN_PATH_LEN];
    let _ = recv(&request, &mut path[..], RecvFlags::DONTWAIT);
    let error = receive_socket(reply.as_fd()).unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::PROTO.raw_os_error()));
}

#[test]
fn the_opener_refuses_beyond_its_limit() {
    let mut opener = SocketOpener::new();
    opener
        .pending
        .store(MAX_PENDING_REQUESTS, Ordering::Release);
    let (reply, request) = request_pair(Path::new("/tmp/never")).unwrap();
    opener.submit(request);
    assert!(wait_readable(reply.as_fd(), Instant::now() + Duration::from_secs(1)).unwrap());
    let error = receive_socket(reply.as_fd()).unwrap_err();
    assert_eq!(errno_of(&error), Some(Errno::AGAIN.raw_os_error()));
    assert_eq!(opener.pending(), MAX_PENDING_REQUESTS);
}
