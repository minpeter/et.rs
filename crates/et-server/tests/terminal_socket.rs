#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! EternalTerminal #934 (3317436): on Linux, etserver asks a terminal that
//! advertised `supports_socket_connect` to open forwarded Unix destinations
//! from its SSH login session, and relays the socket it hands back.

mod runtime_support;
mod support;

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::proto::{
    ConnectStatus, PortForwardData, PortForwardDestinationRequest, PortForwardDestinationResponse,
    SocketEndpoint, TerminalPacketType,
};
use et_net::connection::Connection;
use et_net::local_packet::{
    read_local_packet, status_packet, write_local_packet, RouterStreamDecoder, STARTUP_STATUS,
};
use et_net::terminal_socket::SocketOpener;
use prost::Message;
use runtime_support::{
    default_payload, initialize, TerminalKind, TestRuntime, ID_A, KEY_A, TIMEOUT,
};

const RESPONSE: u8 = TerminalPacketType::PortForwardDestinationResponse as u8;
const DATA: u8 = TerminalPacketType::PortForwardData as u8;
const SOCKET_CONNECT: u8 = TerminalPacketType::TerminalSocketConnect as u8;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let path = std::env::temp_dir().join(format!("et-tsock-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    Dir(path)
}

/// A fake `etterminal` that serves socket requests like the real one and
/// counts them.
fn serve_terminal(
    mut terminal: UnixStream,
    kind: TerminalKind,
    served: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
        let init = read_local_packet(&mut terminal).unwrap();
        assert_eq!(init.header(), TerminalPacketType::TerminalInit as u8);
        if kind.startup_ack() {
            write_local_packet(&mut terminal, &status_packet(STARTUP_STATUS, Ok(()))).unwrap();
        }
        terminal
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut decoder = RouterStreamDecoder::new(kind.framing());
        let mut opener = SocketOpener::new();
        while !stop.load(Ordering::Acquire) {
            match decoder.read_from_socket(&terminal) {
                Ok(Some(packet)) if packet.header() == SOCKET_CONNECT => {
                    if let Some(request) = decoder.take_socket_request() {
                        served.fetch_add(1, Ordering::AcqRel);
                        opener.submit(request);
                    }
                }
                Ok(_) => {}
                Err(et_net::local_packet::LocalPacketError::Io(error))
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => {
                    eprintln!("fake terminal: {error:?}");
                    return;
                }
            }
        }
    });
}

fn unix(path: &Path) -> SocketEndpoint {
    SocketEndpoint {
        name: Some(path.to_string_lossy().into_owned()),
        port: None,
    }
}

fn next(client: &mut Connection, header: u8) -> et_core::packet::Packet {
    let deadline = Instant::now() + TIMEOUT * 3;
    while Instant::now() < deadline {
        match client.try_read_packet().unwrap() {
            Some(packet) if packet.header() == header => return packet,
            Some(_) => {}
            None => thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("no packet {header}");
}

struct Session {
    _server: TestRuntime,
    client: Connection,
    served: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn session(kind: TerminalKind, socket_connect: bool) -> Session {
    let server = TestRuntime::start();
    let terminal = server.register_with(ID_A, KEY_A, kind, socket_connect);
    let served = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    serve_terminal(terminal, kind, served.clone(), stop.clone());
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let (client, initial) = initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    Session {
        _server: server,
        client,
        served,
        stop,
    }
}

fn request(client: &mut Connection, fd: i32, path: &Path) -> PortForwardDestinationResponse {
    let request = PortForwardDestinationRequest {
        destination: Some(unix(path)),
        fd: Some(fd),
        window: None,
    };
    client
        .write_packet(
            TerminalPacketType::PortForwardDestinationRequest as u8,
            &request.encode_to_vec(),
        )
        .unwrap();
    PortForwardDestinationResponse::decode(next(client, RESPONSE).payload()).unwrap()
}

/// Data relays both ways over the socket the destination accepted.
fn relays(client: &mut Connection, socket_id: i32, accepted: &mut UnixStream) {
    let data = PortForwardData {
        sourcetodestination: Some(true),
        socketid: Some(socket_id),
        buffer: Some(b"ping".to_vec()),
        ..Default::default()
    };
    client.write_packet(DATA, &data.encode_to_vec()).unwrap();
    accepted.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buffer = [0u8; 4];
    accepted.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"ping");
    accepted.write_all(b"pong").unwrap();
    let reply = PortForwardData::decode(next(client, DATA).payload()).unwrap();
    assert_eq!(reply.socketid, Some(socket_id));
    assert_eq!(reply.buffer.as_deref(), Some(&b"pong"[..]));
}

#[test]
fn terminals_that_ask_open_unix_destinations() {
    // ET C++ and et.rs terminals both read the upstream router stream.
    for kind in [TerminalKind::Upstream, TerminalKind::Etrs] {
        let directory = dir(&format!("open-{kind:?}"));
        let path = directory.0.join("dest.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut session = session(kind, true);
        let response = request(&mut session.client, 42, &path);
        assert_eq!(response.clientfd, Some(42), "{kind:?}");
        assert_eq!(response.error, None, "{kind:?}");
        assert_eq!(session.served.load(Ordering::Acquire), 1, "{kind:?}");
        let (mut accepted, _) = listener.accept().unwrap();
        relays(
            &mut session.client,
            response.socketid.unwrap(),
            &mut accepted,
        );
    }
}

#[test]
fn terminal_errors_reach_the_client() {
    let directory = dir("missing");
    let mut session = session(TerminalKind::Etrs, true);
    let response = request(&mut session.client, 7, &directory.0.join("missing.sock"));
    assert_eq!(response.clientfd, Some(7));
    let error = response.error.expect("a missing socket must fail");
    assert!(error.contains("No such file or directory"), "{error}");
    assert_eq!(session.served.load(Ordering::Acquire), 1);
}

/// Old terminals (and non-Linux ones) never see the command: etserver
/// connects as before.
#[test]
fn terminals_that_do_not_ask_are_never_sent_requests() {
    for kind in [
        TerminalKind::Upstream,
        TerminalKind::Etrs,
        TerminalKind::LegacyEtrs,
    ] {
        let directory = dir(&format!("direct-{kind:?}"));
        let path = directory.0.join("dest.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // A legacy terminal's flag is ignored: its stream is length-prefixed.
        let mut session = session(kind, kind == TerminalKind::LegacyEtrs);
        let response = request(&mut session.client, 9, &path);
        assert_eq!(response.error, None, "{kind:?}");
        let (mut accepted, _) = listener.accept().unwrap();
        relays(
            &mut session.client,
            response.socketid.unwrap(),
            &mut accepted,
        );
        assert_eq!(session.served.load(Ordering::Acquire), 0, "{kind:?}");
    }
}
