#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use et_core::packet::Packet;
use et_core::proto::{
    PortForwardData, PortForwardDestinationRequest, PortForwardDestinationResponse, SocketEndpoint,
    TerminalPacketType,
};
use et_net::forward::Forwarder;
use et_net::x11_forward::{
    X11Forward, X11_AUTH_PROTOCOL, X11_COOKIE_SIZE, X11_FORWARD_PREFIX, X11_FORWARD_TOKEN_SIZE,
};
use prost::Message;

const TIMEOUT: Duration = Duration::from_secs(5);

fn build_x11_setup(cookie: &[u8; X11_COOKIE_SIZE], little: bool) -> Vec<u8> {
    let mut setup = vec![0u8; 12];
    setup[0] = if little { b'l' } else { b'B' };
    let write16 = |buf: &mut [u8], offset: usize, value: u16| {
        let bytes = if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        buf[offset..offset + 2].copy_from_slice(&bytes);
    };
    write16(&mut setup, 2, 11);
    write16(&mut setup, 6, X11_AUTH_PROTOCOL.len() as u16);
    write16(&mut setup, 8, X11_COOKIE_SIZE as u16);
    setup.extend_from_slice(X11_AUTH_PROTOCOL.as_bytes());
    setup.extend_from_slice(&[0, 0]);
    setup.extend_from_slice(cookie);
    setup
}

fn dest_request_packet(fd: i32, destination: &str) -> Packet {
    Packet::new(
        TerminalPacketType::PortForwardDestinationRequest as u8,
        PortForwardDestinationRequest {
            destination: Some(SocketEndpoint {
                name: Some(destination.to_owned()),
                port: None,
            }),
            fd: Some(fd),
            window: None,
        }
        .encode_to_vec(),
    )
}

fn data_packet(socket_id: i32, buffer: Vec<u8>) -> Packet {
    Packet::new(
        TerminalPacketType::PortForwardData as u8,
        PortForwardData {
            sourcetodestination: Some(true),
            socketid: Some(socket_id),
            buffer: Some(buffer),
            error: None,
            closed: None,
            half_close: None,
            window: None,
        }
        .encode_to_vec(),
    )
}

#[test]
fn rejects_x11_destination_when_unconfigured_mismatched_or_expired() {
    let token = format!("{X11_FORWARD_PREFIX}{}", "a".repeat(X11_FORWARD_TOKEN_SIZE));
    let forwarder = Forwarder::start(Vec::new()).unwrap();

    // Unconfigured
    forwarder.receive(dest_request_packet(5, &token)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    assert_eq!(
        pkt.header(),
        TerminalPacketType::PortForwardDestinationResponse as u8
    );
    let resp = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert_eq!(resp.clientfd, Some(5));
    assert_eq!(
        resp.error.as_deref(),
        Some("X11 forwarding is unavailable for this connection")
    );

    // Configured with token, request wrong token
    let mut x11 = X11Forward {
        endpoint: SocketEndpoint {
            name: Some("127.0.0.1".to_owned()),
            port: Some(6010),
        },
        destination: token.clone(),
        local_cookie: [b'l'; X11_COOKIE_SIZE],
        proxy_cookie: [b'p'; X11_COOKIE_SIZE],
        screen: 0,
        expires: None,
    };
    forwarder.set_x11_forward(Some(x11.clone())).unwrap();

    let wrong = format!("{X11_FORWARD_PREFIX}{}", "b".repeat(X11_FORWARD_TOKEN_SIZE));
    forwarder.receive(dest_request_packet(6, &wrong)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let resp = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert_eq!(resp.clientfd, Some(6));
    assert!(resp.error.is_some());

    // Expired X11 forward
    x11.expires = Some(Instant::now() - Duration::from_secs(1));
    forwarder.set_x11_forward(Some(x11)).unwrap();
    forwarder.receive(dest_request_packet(7, &token)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let resp = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert_eq!(resp.clientfd, Some(7));
    assert!(resp.error.is_some());

    forwarder.shutdown().unwrap();
}

#[test]
fn routes_tcp_x11_destination_rewrites_cookie_and_closes_on_bad_setup() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let token = format!("{X11_FORWARD_PREFIX}{}", "a".repeat(X11_FORWARD_TOKEN_SIZE));
    let x11 = X11Forward {
        endpoint: SocketEndpoint {
            name: Some("127.0.0.1".to_owned()),
            port: Some(i32::from(port)),
        },
        destination: token.clone(),
        local_cookie: [b'l'; X11_COOKIE_SIZE],
        proxy_cookie: [b'p'; X11_COOKIE_SIZE],
        screen: 0,
        expires: None,
    };

    let forwarder = Forwarder::start(Vec::new()).unwrap();
    forwarder.set_x11_forward(Some(x11.clone())).unwrap();

    // Connection 1: valid split setup + post-setup payload + subsequent reply
    forwarder.receive(dest_request_packet(10, &token)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let resp1 = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert!(resp1.error.is_none());
    let socket1 = resp1.socketid.unwrap();
    let (mut server_conn1, _) = listener.accept().unwrap();
    server_conn1.set_read_timeout(Some(TIMEOUT)).unwrap();

    let mut proxy_setup = build_x11_setup(&x11.proxy_cookie, true);
    proxy_setup.extend_from_slice(b"ping1");
    forwarder
        .receive(data_packet(socket1, proxy_setup[..10].to_vec()))
        .unwrap();
    forwarder
        .receive(data_packet(socket1, proxy_setup[10..].to_vec()))
        .unwrap();

    let mut expected_local = build_x11_setup(&x11.local_cookie, true);
    expected_local.extend_from_slice(b"ping1");
    let mut received = vec![0u8; expected_local.len()];
    server_conn1.read_exact(&mut received).unwrap();
    assert_eq!(received, expected_local);

    // Reply flows back from mock X11 server (accumulate across arbitrary TCP reads)
    server_conn1.write_all(b"pong1").unwrap();
    let mut reply_bytes = Vec::new();
    while reply_bytes.len() < b"pong1".len() {
        let reply_pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
        let reply = PortForwardData::decode(reply_pkt.payload()).unwrap();
        assert_eq!(reply.socketid, Some(socket1));
        assert_eq!(reply.sourcetodestination, Some(false));
        reply_bytes.extend_from_slice(reply.buffer.as_deref().unwrap_or_default());
    }
    assert_eq!(reply_bytes, b"pong1");

    // Connection 2: bad cookie closes destination without writing and notifies peer
    forwarder.receive(dest_request_packet(11, &token)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let resp2 = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert!(resp2.error.is_none());
    let socket2 = resp2.socketid.unwrap();
    let (mut server_conn2, _) = listener.accept().unwrap();
    server_conn2.set_read_timeout(Some(TIMEOUT)).unwrap();

    let bad_setup = build_x11_setup(&[b'x'; X11_COOKIE_SIZE], true);
    forwarder.receive(data_packet(socket2, bad_setup)).unwrap();

    let close_pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let closed = PortForwardData::decode(close_pkt.payload()).unwrap();
    assert_eq!(closed.socketid, Some(socket2));
    assert_eq!(closed.sourcetodestination, Some(false));
    assert_eq!(closed.closed, Some(true));

    // Mock X11 server must observe EOF with zero bytes written
    let mut probe = [0u8; 16];
    let n = server_conn2.read(&mut probe).unwrap();
    assert_eq!(n, 0);

    drop(server_conn1);
    drop(server_conn2);
    forwarder.shutdown().unwrap();
}

#[cfg(unix)]
#[test]
fn routes_unix_x11_destination_without_ssh_agent_session_bind() {
    use std::os::unix::net::UnixListener;

    let dir = std::env::temp_dir().join(format!("et-x11-unix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let sock_path = dir.join("X0");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let token = format!("{X11_FORWARD_PREFIX}{}", "c".repeat(X11_FORWARD_TOKEN_SIZE));
    let x11 = X11Forward {
        endpoint: SocketEndpoint {
            name: Some(sock_path.to_string_lossy().into_owned()),
            port: None,
        },
        destination: token.clone(),
        local_cookie: [b'l'; X11_COOKIE_SIZE],
        proxy_cookie: [b'p'; X11_COOKIE_SIZE],
        screen: 0,
        expires: None,
    };

    let forwarder = Forwarder::start(Vec::new()).unwrap();
    forwarder.set_x11_forward(Some(x11.clone())).unwrap();
    forwarder
        .set_ssh_agent_session_binds(
            sock_path.to_string_lossy().into_owned(),
            vec![b"dummy-bind".to_vec()],
        )
        .unwrap();

    forwarder.receive(dest_request_packet(12, &token)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    let resp = PortForwardDestinationResponse::decode(pkt.payload()).unwrap();
    assert!(resp.error.is_none());
    let socket_id = resp.socketid.unwrap();
    let (mut conn, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(TIMEOUT)).unwrap();

    // Send valid X11 setup and verify NO ssh-agent session-bind bytes preceded it.
    let proxy_setup = build_x11_setup(&x11.proxy_cookie, false);
    forwarder
        .receive(data_packet(socket_id, proxy_setup))
        .unwrap();
    let expected = build_x11_setup(&x11.local_cookie, false);
    let mut got = vec![0u8; expected.len()];
    conn.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);

    drop(conn);
    forwarder.shutdown().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn create_x11_source_allocates_distinct_loopback_displays() {
    use std::net::TcpStream;

    let mut forwarder = Forwarder::start(Vec::new()).unwrap();
    let token1 = format!("{X11_FORWARD_PREFIX}{}", "1".repeat(X11_FORWARD_TOKEN_SIZE));
    let token2 = format!("{X11_FORWARD_PREFIX}{}", "2".repeat(X11_FORWARD_TOKEN_SIZE));
    let display1 = forwarder.create_x11_source(token1.clone()).unwrap();
    let display2 = forwarder.create_x11_source(token2).unwrap();
    assert_ne!(display1, display2);

    let _client = TcpStream::connect(("127.0.0.1", 6000 + display1)).unwrap();
    let pkt = forwarder.wait_outbound(TIMEOUT).unwrap();
    assert_eq!(
        pkt.header(),
        TerminalPacketType::PortForwardDestinationRequest as u8
    );
    let req = PortForwardDestinationRequest::decode(pkt.payload()).unwrap();
    let dest = req.destination.unwrap();
    assert_eq!(dest.name.as_deref(), Some(token1.as_str()));
    assert_eq!(dest.port, None);

    forwarder.shutdown().unwrap();
}
