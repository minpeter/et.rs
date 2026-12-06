#![forbid(unsafe_code)]
#![cfg(unix)]

mod runtime_support;
mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::proto::{
    ConnectStatus, InitialPayload, SocketEndpoint, TermInit, TerminalPacketType, X11ForwardRequest,
};
use et_net::connection::{Connection, RecoveryExchange};
use et_net::forward::{is_forward_packet, Forwarder};
use et_net::local_packet::read_local_packet;
use et_net::x11_forward::{
    encode_xauthority_entry, X11Forward, X11_AUTH_PROTOCOL, X11_COOKIE_SIZE, X11_FORWARD_PREFIX,
    X11_FORWARD_TOKEN_SIZE,
};
use prost::Message;
use runtime_support::{bound, default_payload, initialize, TestRuntime, ID_A, KEY_A, TIMEOUT};

fn build_x11_setup(cookie: &[u8; X11_COOKIE_SIZE]) -> Vec<u8> {
    let mut setup = vec![0u8; 12];
    setup[0] = b'l';
    setup[2] = 11;
    setup[6] = X11_AUTH_PROTOCOL.len() as u8;
    setup[8] = X11_COOKIE_SIZE as u8;
    setup.extend_from_slice(X11_AUTH_PROTOCOL.as_bytes());
    setup.extend_from_slice(&[0, 0]);
    setup.extend_from_slice(cookie);
    setup
}

fn valid_x11_request() -> X11ForwardRequest {
    X11ForwardRequest {
        destination: Some(format!(
            "{X11_FORWARD_PREFIX}{}",
            "a".repeat(X11_FORWARD_TOKEN_SIZE)
        )),
        cookie: Some(b"PROXYCOOKIE67890".to_vec()),
        screen: Some(2),
    }
}

fn pump_step(conn: &mut Connection, forwarder: &Forwarder) {
    while let Ok(Some(pkt)) = conn.try_read_packet() {
        if is_forward_packet(pkt.header()) {
            let _ = forwarder.receive(pkt);
        }
    }
    while let Ok(Some(pkt)) = forwarder.try_outbound() {
        let _ = conn.write_packet_live(pkt.header(), pkt.payload());
    }
}

#[test]
fn x11_forwarding_rewrites_cookies_and_survives_reconnect() {
    let mut runtime = TestRuntime::start();
    let mut terminal = runtime.register(ID_A, KEY_A);
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();

    let (stream, connect_resp) = runtime.handshake(ID_A);
    assert_eq!(connect_resp.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();

    let x11_req = valid_x11_request();
    let payload = InitialPayload {
        x11: Some(x11_req.clone()),
        ..default_payload()
    };
    let (mut connection, init_resp) = initialize(stream, &key, payload);
    assert_eq!(init_resp.error, None);
    assert_eq!(init_resp.x11_ready, Some(true));

    // Verify TermInit contains DISPLAY, XAUTHORITY, and hadreversetunnels = true.
    let init_pkt = read_local_packet(&mut terminal).unwrap();
    assert_eq!(init_pkt.header(), TerminalPacketType::TerminalInit as u8);
    let term_init = TermInit::decode(init_pkt.payload()).unwrap();
    assert_eq!(term_init.hadreversetunnels, Some(true));
    let env: std::collections::HashMap<_, _> = term_init
        .environmentnames
        .into_iter()
        .zip(term_init.environmentvalues)
        .collect();
    let display_str = env.get("DISPLAY").expect("DISPLAY missing");
    let xauth_path = env.get("XAUTHORITY").expect("XAUTHORITY missing").clone();
    let rest = display_str
        .strip_prefix("127.0.0.1:")
        .expect("DISPLAY should start with 127.0.0.1:");
    let (display_num_str, screen_str) = rest.split_once('.').expect("DISPLAY missing screen");
    let display_num: u16 = display_num_str.parse().unwrap();
    assert_eq!(screen_str, "2");

    // Verify XAUTHORITY permissions and wire format.
    let xauth_file = Path::new(&xauth_path);
    let xauth_dir = xauth_file.parent().unwrap().to_path_buf();
    let file_meta = std::fs::symlink_metadata(xauth_file).unwrap();
    assert_eq!(file_meta.mode() & 0o777, 0o400);
    let dir_meta = std::fs::symlink_metadata(&xauth_dir).unwrap();
    assert_eq!(dir_meta.mode() & 0o777, 0o711);
    let auth_bytes = std::fs::read(xauth_file).unwrap();
    assert_eq!(
        auth_bytes,
        encode_xauthority_entry(display_num_str, b"PROXYCOOKIE67890")
    );

    // Local mock X11 server listening on a Unix domain socket.
    let local_x11_path = runtime.dir.path().join("X0");
    let local_x11_listener = UnixListener::bind(&local_x11_path).unwrap();
    local_x11_listener.set_nonblocking(true).unwrap();

    let forwarder = Forwarder::start(Vec::new()).unwrap();
    let local_cookie = *b"LOCALCOOKIE12345";
    let proxy_cookie = *b"PROXYCOOKIE67890";
    forwarder
        .set_x11_forward(Some(X11Forward {
            endpoint: SocketEndpoint {
                name: Some(local_x11_path.to_string_lossy().into_owned()),
                port: None,
            },
            destination: x11_req.destination.unwrap(),
            local_cookie,
            proxy_cookie,
            screen: 2,
            expires: None,
        }))
        .unwrap();

    // Connect remote X11 app to 127.0.0.1:(6000 + display_num).
    let mut remote_app = TcpStream::connect(("127.0.0.1", 6000 + display_num)).unwrap();
    bound(&remote_app);
    let mut setup_with_proxy = build_x11_setup(&proxy_cookie);
    setup_with_proxy.extend_from_slice(b"ping1");
    remote_app.write_all(&setup_with_proxy).unwrap();

    // Pump client connection + forwarder until local mock X11 accepts.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut local_accepted = None;
    while local_accepted.is_none() && Instant::now() < deadline {
        pump_step(&mut connection, &forwarder);
        match local_x11_listener.accept() {
            Ok((stream, _)) => local_accepted = Some(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("local X11 accept failed: {e}"),
        }
    }
    let mut local_conn = local_accepted.expect("local X11 did not accept");
    local_conn.set_nonblocking(true).unwrap();

    let mut expected_local = build_x11_setup(&local_cookie);
    expected_local.extend_from_slice(b"ping1");
    let mut received = Vec::new();
    while received.len() < expected_local.len() && Instant::now() < deadline {
        pump_step(&mut connection, &forwarder);
        let mut buf = [0u8; 256];
        match local_conn.read(&mut buf) {
            Ok(n) if n > 0 => received.extend_from_slice(&buf[..n]),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(received, expected_local);

    // Reply from local X11 server -> remote X11 app.
    local_conn.write_all(b"pong1").unwrap();
    remote_app.set_nonblocking(true).unwrap();
    let mut reply = Vec::new();
    while reply.len() < 5 && Instant::now() < deadline {
        pump_step(&mut connection, &forwarder);
        let mut buf = [0u8; 64];
        match remote_app.read(&mut buf) {
            Ok(n) if n > 0 => reply.extend_from_slice(&buf[..n]),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(reply, b"pong1");

    // Force an ET transport reconnect!
    forwarder.set_peer_connected(false);
    let _ = connection.shutdown();
    let (new_stream, reconn_resp) = runtime.handshake(ID_A);
    assert_eq!(
        reconn_resp.status,
        Some(ConnectStatus::ReturningClient as i32)
    );
    connection
        .recover_with_exchange(new_stream, TIMEOUT, RecoveryExchange::client(None))
        .unwrap();
    connection
        .write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();
    forwarder.set_peer_connected(true);

    // Verify the SAME X11 connection survives reconnect in both directions!
    let after_deadline = Instant::now() + Duration::from_secs(5);
    remote_app.write_all(b"ping-after-reconnect").unwrap();
    let mut after_received = Vec::new();
    while after_received.len() < b"ping-after-reconnect".len() && Instant::now() < after_deadline {
        pump_step(&mut connection, &forwarder);
        let mut buf = [0u8; 256];
        match local_conn.read(&mut buf) {
            Ok(n) if n > 0 => after_received.extend_from_slice(&buf[..n]),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(after_received, b"ping-after-reconnect");

    local_conn.write_all(b"pong-after-reconnect").unwrap();
    let mut after_reply = Vec::new();
    while after_reply.len() < b"pong-after-reconnect".len() && Instant::now() < after_deadline {
        pump_step(&mut connection, &forwarder);
        let mut buf = [0u8; 256];
        match remote_app.read(&mut buf) {
            Ok(n) if n > 0 => after_reply.extend_from_slice(&buf[..n]),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert_eq!(after_reply, b"pong-after-reconnect");

    // Second remote X11 app sends WRONG cookie -> must close.
    let mut bad_app = TcpStream::connect(("127.0.0.1", 6000 + display_num)).unwrap();
    bound(&bad_app);
    let bad_setup = build_x11_setup(&[b'Z'; X11_COOKIE_SIZE]);
    bad_app.write_all(&bad_setup).unwrap();
    bad_app.set_nonblocking(true).unwrap();

    let bad_deadline = Instant::now() + Duration::from_secs(5);
    let closed = Arc::new(AtomicBool::new(false));
    while !closed.load(Ordering::Relaxed) && Instant::now() < bad_deadline {
        pump_step(&mut connection, &forwarder);
        let mut buf = [0u8; 1];
        match bad_app.read(&mut buf) {
            Ok(0) => closed.store(true, Ordering::Relaxed),
            Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => {
                closed.store(true, Ordering::Relaxed);
            }
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    assert!(
        closed.load(Ordering::Relaxed),
        "bad-cookie X11 connection was not closed"
    );

    drop(bad_app);
    drop(remote_app);
    drop(local_conn);
    forwarder.shutdown().unwrap();
    drop(connection);
    drop(terminal);

    // Server tears down session and X11Authority cleans up its directory.
    let cleanup_deadline = Instant::now() + Duration::from_secs(5);
    while xauth_dir.exists() && Instant::now() < cleanup_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !xauth_dir.exists(),
        "X11Authority directory was not cleaned up"
    );
    runtime.runtime.shutdown().unwrap();
}

#[test]
fn server_rejects_invalid_x11_forwarding_requests() {
    let mut runtime = TestRuntime::start();
    let key = passkey_to_key(KEY_A).unwrap();

    let cases: Vec<(bool, X11ForwardRequest)> = vec![
        // no_shell with X11
        (true, valid_x11_request()),
        // wrong cookie size
        (
            false,
            X11ForwardRequest {
                cookie: Some(b"short".to_vec()),
                ..valid_x11_request()
            },
        ),
        // negative screen
        (
            false,
            X11ForwardRequest {
                screen: Some(-1),
                ..valid_x11_request()
            },
        ),
        // out of range screen
        (
            false,
            X11ForwardRequest {
                screen: Some(70000),
                ..valid_x11_request()
            },
        ),
        // bad destination prefix
        (
            false,
            X11ForwardRequest {
                destination: Some(format!("badpfx:{}", "a".repeat(32))),
                ..valid_x11_request()
            },
        ),
        // non-alphanumeric destination token
        (
            false,
            X11ForwardRequest {
                destination: Some(format!("{X11_FORWARD_PREFIX}{}!", "a".repeat(31))),
                ..valid_x11_request()
            },
        ),
    ];

    for (index, (no_shell, x11_req)) in cases.into_iter().enumerate() {
        let id = format!("x11badcase{index:06}");
        let _terminal = runtime.register(&id, KEY_A);
        let (stream, resp) = runtime.handshake(&id);
        assert_eq!(resp.status, Some(ConnectStatus::NewClient as i32));
        let payload = InitialPayload {
            no_shell: no_shell.then_some(true),
            x11: Some(x11_req),
            ..default_payload()
        };
        let (_conn, init_resp) = initialize(stream, &key, payload);
        assert_eq!(
            init_resp.error.as_deref(),
            Some("Invalid X11 forwarding request")
        );
        assert_eq!(init_resp.x11_ready, None);
    }

    runtime.runtime.shutdown().unwrap();
}
