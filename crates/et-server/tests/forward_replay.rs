#![forbid(unsafe_code)]
//! EternalTerminal #917 (81e28e8, 2b1287d, c61b534, 2e789e9): a reverse
//! forward accepted by etserver while the client is away must not put a
//! destination request into the recovery buffer. Reconnect would replay it
//! long after the connection it names had expired. The held request goes out
//! live, exactly once, when the client is back.

mod runtime_support;
mod support;

use std::io;
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::proto::{
    CatchupBuffer, ConnectStatus, PortForwardDestinationRequest, PortForwardSourceRequest,
    SequenceHeader, SocketEndpoint, TerminalPacketType,
};
use et_net::connection::Connection;
use et_net::framing_io::{read_proto_limited, write_proto};
use prost::Message;
use runtime_support::{default_payload, initialize, TestRuntime, ID_A, KEY_A, TIMEOUT};

const REQUEST: u8 = TerminalPacketType::PortForwardDestinationRequest as u8;

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn endpoint(port: u16) -> SocketEndpoint {
    SocketEndpoint {
        name: Some("127.0.0.1".to_owned()),
        port: Some(i32::from(port)),
    }
}

/// Next destination request the client receives, skipping other traffic.
/// Reads without blocking: a timed-out blocking read drops the transport.
fn next_request(
    client: &mut Connection,
    within: Duration,
) -> Option<PortForwardDestinationRequest> {
    let deadline = Instant::now() + within;
    let mut next_keepalive = Instant::now();
    while Instant::now() < deadline {
        // Keep answering like a live client.
        if Instant::now() >= next_keepalive {
            client
                .write_packet(TerminalPacketType::KeepAlive as u8, &[])
                .unwrap();
            next_keepalive = Instant::now() + Duration::from_millis(200);
        }
        match client.try_read_packet().unwrap() {
            Some(packet) if packet.header() == REQUEST => {
                return Some(PortForwardDestinationRequest::decode(packet.payload()).unwrap());
            }
            Some(_) => {}
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
    None
}

/// Relays a recovery and records the server's catchup buffer: exactly what
/// reconnect replays.
fn recovery_proxy(mut server: TcpStream) -> (u16, mpsc::Receiver<CatchupBuffer>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (catchup_tx, catchup) = mpsc::sync_channel(1);
    server.set_read_timeout(None).unwrap();
    server.set_write_timeout(None).unwrap();
    thread::spawn(move || -> io::Result<()> {
        let (mut client, _) = listener.accept()?;
        let mut client_read = client.try_clone()?;
        let mut server_write = server.try_clone()?;
        thread::spawn(move || io::copy(&mut client_read, &mut server_write));
        let sequence: SequenceHeader = read_proto_limited(&mut server, 4 * 1024)?;
        let buffer: CatchupBuffer = read_proto_limited(&mut server, 64 * 1024 * 1024)?;
        let _ = catchup_tx.send(buffer.clone());
        write_proto(&mut client, &sequence)?;
        write_proto(&mut client, &buffer)?;
        io::copy(&mut server, &mut client)?;
        let _ = client.shutdown(Shutdown::Both);
        Ok(())
    });
    (port, catchup)
}

/// A session with one reverse tunnel, proven live, then severed.
struct Severed {
    _server: TestRuntime,
    _terminal: std::os::unix::net::UnixStream,
    _live: TcpStream,
    client: Connection,
    live: PortForwardDestinationRequest,
    source_port: u16,
}

fn severed_session() -> Severed {
    let server = TestRuntime::start();
    let terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let source_port = free_port();
    let mut payload = default_payload();
    payload.reversetunnels = vec![PortForwardSourceRequest {
        source: Some(endpoint(source_port)),
        destination: Some(endpoint(9)),
        environmentvariable: None,
    }];
    let (mut client, initial) = initialize(stream, &key, payload);
    assert_eq!(initial.error, None);

    // While connected, a forward is requested at once: the test can see one.
    let live_socket = TcpStream::connect((Ipv4Addr::LOCALHOST, source_port)).unwrap();
    let live = next_request(&mut client, TIMEOUT).expect("no request while connected");

    // Sever the client; etserver notices the dead transport.
    client
        .try_clone_stream()
        .unwrap()
        .shutdown(Shutdown::Both)
        .unwrap();
    client.disconnect();
    thread::sleep(Duration::from_millis(500));
    Severed {
        _server: server,
        _terminal: terminal,
        _live: live_socket,
        client,
        live,
        source_port,
    }
}

/// Reconnect through a proxy that records what etserver replays.
fn reconnect(severed: &mut Severed) -> CatchupBuffer {
    let (returning, response) = severed._server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    let (proxy_port, catchup) = recovery_proxy(returning);
    let recovery_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).unwrap();
    severed.client.recover(recovery_stream).unwrap();
    // etserver installs the recovered transport once the client proves it
    // holds the session key with a live packet, as real clients do.
    severed
        .client
        .write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();
    catchup.recv_timeout(TIMEOUT).unwrap()
}

fn has_request(catchup: &CatchupBuffer) -> bool {
    catchup
        .buffer
        .iter()
        .any(|packet| packet.get(1) == Some(&REQUEST))
}

#[test]
fn reverse_forwards_accepted_while_the_client_is_away_are_not_replayed() {
    let mut severed = severed_session();
    let source_port = severed.source_port;
    // Accepted while the client is away, then several bridge passes in which
    // an unfixed loop would have written the request.
    let _held = TcpStream::connect((Ipv4Addr::LOCALHOST, source_port)).unwrap();
    thread::sleep(Duration::from_millis(500));

    let replayed = reconnect(&mut severed);
    assert!(
        !has_request(&replayed),
        "reconnect replayed a destination request written while the client was away"
    );

    // The held forward is requested live once the client is back, once.
    let held =
        next_request(&mut severed.client, TIMEOUT).expect("the held forward was never requested");
    assert_ne!(held.fd, severed.live.fd);
    assert_eq!(held.destination.and_then(|end| end.port), Some(9));
    assert!(next_request(&mut severed.client, Duration::from_millis(300)).is_none());
}

/// The case #917 is about: a forward that expires (30 s pending timeout)
/// while the client is away is closed and never requested, so a long sleep
/// does not end with the client opening a destination for each one.
#[test]
fn reverse_forwards_that_expire_while_the_client_is_away_are_never_requested() {
    use std::io::Read;
    let mut severed = severed_session();
    let mut held = TcpStream::connect((Ipv4Addr::LOCALHOST, severed.source_port)).unwrap();
    held.set_read_timeout(Some(Duration::from_secs(40)))
        .unwrap();
    let mut byte = [0u8; 1];
    // etserver closes the parked connection at its pending timeout.
    let started = Instant::now();
    match held.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("parked forward was not closed at its timeout: {other:?}"),
    }
    assert!(started.elapsed() >= Duration::from_secs(25));

    let replayed = reconnect(&mut severed);
    assert!(!has_request(&replayed));
    assert!(
        next_request(&mut severed.client, Duration::from_secs(1)).is_none(),
        "a forward that expired while the client was away was requested on reconnect"
    );
    // The tunnel still works for new connections.
    let _fresh = TcpStream::connect((Ipv4Addr::LOCALHOST, severed.source_port)).unwrap();
    let fresh = next_request(&mut severed.client, TIMEOUT).expect("tunnel stopped forwarding");
    assert_ne!(fresh.fd, severed.live.fd);
}
