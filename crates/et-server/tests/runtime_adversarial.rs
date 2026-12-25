#![forbid(unsafe_code)]

mod runtime_support;
mod support;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::packet::Packet;
use et_core::proto::{
    ConnectRequest, ConnectResponse, ConnectStatus, FlowControlMode, InitialPayload,
    InitialResponse, PortForwardSourceRequest, SocketEndpoint, TerminalBuffer, TerminalPacketType,
};
use et_net::connection::Connection;
use et_net::framing_io::{read_proto_limited, write_proto};
use et_net::handshake::client_request;
use et_net::local_packet::{read_local_packet, status_packet, write_local_packet, STARTUP_STATUS};
use et_server::SessionState;
use prost::Message;
use runtime_support::{bound, default_payload, TestRuntime, ID_A, KEY_A, TIMEOUT};

#[test]
fn bad_encrypted_initial_messages_reset_the_slot() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let good_key = passkey_to_key(KEY_A).unwrap();

    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let mut wrong = Connection::new_client(stream, &[7; 32]);
    wrong
        .write_packet(253, &default_payload().encode_to_vec())
        .unwrap();
    assert!(wrong.read_packet().is_err());
    assert_eq!(server.handle.session_state(ID_A).unwrap(), None);

    for (header, bytes) in [(1, default_payload().encode_to_vec()), (253, vec![0xff])] {
        let (stream, response) = server.handshake(ID_A);
        assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
        let mut client = Connection::new_client(stream, &good_key);
        client.write_packet(header, &bytes).unwrap();
        let packet = client.read_packet().unwrap();
        let response = InitialResponse::decode(packet.payload()).unwrap();
        assert!(response.error.is_some());
        assert_eq!(server.handle.session_state(ID_A).unwrap(), None);
    }
    server.runtime.shutdown().unwrap();
}

#[test]
fn incomplete_initial_payload_expires_and_resets_the_slot() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let (mut stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    stream.write_all(&[0_u8; 1]).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(9)))
        .unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(std::io::Read::read(&mut stream, &mut byte).unwrap_or(0), 0);
    assert_eq!(server.handle.session_state(ID_A).unwrap(), None);
    server.runtime.shutdown().unwrap();
}

struct DelayedResolver {
    address: SocketAddr,
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
    finished: mpsc::SyncSender<()>,
}

impl et_net::forward::ForwardResolver for DelayedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        let _ = self.entered.send(());
        let _ = self.release.lock().unwrap().recv();
        let _ = self.finished.send(());
        Ok(vec![self.address])
    }
}

#[test]
fn delayed_valid_reverse_forward_times_out_rolls_back_and_resets_slot() {
    let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (finished_tx, finished_rx) = mpsc::sync_channel(1);
    let mut server = TestRuntime::start_with_forward_resolver(Arc::new(DelayedResolver {
        address,
        entered: entered_tx,
        release: Mutex::new(release_rx),
        finished: finished_tx,
    }));
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![PortForwardSourceRequest {
            source: Some(SocketEndpoint {
                name: Some("delayed.valid.test".to_owned()),
                port: Some(i32::from(address.port())),
            }),
            destination: Some(SocketEndpoint {
                name: Some("localhost".to_owned()),
                port: Some(1),
            }),
            environmentvariable: None,
        }],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let started = Instant::now();
    let (initial_tx, initial_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let (_, initial) = runtime_support::initialize(stream, &key, payload);
        let _ = initial_tx.send(initial);
    });
    entered_rx.recv_timeout(TIMEOUT).unwrap();
    let initial = initial_rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "forwarding timeout missed the server initialization deadline"
    );
    let encoded = initial.error.as_deref().expect("typed forwarding timeout");
    assert!(et_net::forward::decode_forward_timeout(encoded).is_some());
    server
        .handle
        .wait_for_state(ID_A, SessionState::Registered, TIMEOUT)
        .unwrap();
    // Runtime shutdown must not own or join a resolver currently blocked in
    // the process-wide bounded executor.
    server.runtime.shutdown().unwrap();
    release_tx.send(()).unwrap();
    finished_rx.recv_timeout(TIMEOUT).unwrap();
    TcpListener::bind(address).expect("cancelled forwarding setup left a listener behind");
}

struct StalledTcpHelperResolver {
    address: SocketAddr,
    helper: PathBuf,
}

impl et_net::forward::ForwardResolver for StalledTcpHelperResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.address])
    }

    fn listen_tcp_as_user(
        &self,
        address: SocketAddr,
        uid: u32,
        gid: u32,
        deadline: Instant,
    ) -> std::io::Result<TcpListener> {
        et_net::user_socket_ops::listen_tcp_as_user_deadline_with_helper(
            address,
            uid,
            gid,
            deadline,
            &self.helper,
        )
    }
}

#[test]
fn stalled_privileged_tcp_helper_honors_initialization_deadline_and_resets_slot() {
    let probe = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let helper_dir = support::TestDir::new();
    let event = helper_dir.path().join("tcp-helper.event");
    assert!(std::process::Command::new("mkfifo")
        .arg(&event)
        .status()
        .unwrap()
        .success());
    let event_control = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&event)
        .unwrap();
    let pid_path = helper_dir.path().join("tcp-helper.pid");
    let helper = helper_dir.path().join("tcp-helper.py");
    fs::write(
        &helper,
        format!(
            "#!/usr/bin/python3\nimport os, socket\nhost, port = os.environ['ET_RS_USER_SOCKET_PATH'].rsplit(':', 1)\ns = socket.socket(socket.AF_INET)\ns.bind((host, int(port)))\ns.listen(1)\nopen(r'{}', 'w').write(str(os.getpid()))\nopen(r'{}', 'wb').write(b'x')\nos.read(0, 1)\n",
            pid_path.display(),
            event.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut server = TestRuntime::start_with_forward_resolver(Arc::new(StalledTcpHelperResolver {
        address,
        helper: helper.clone(),
    }));
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![PortForwardSourceRequest {
            source: Some(SocketEndpoint {
                name: Some("stalled.helper.test".to_owned()),
                port: Some(i32::from(address.port())),
            }),
            destination: Some(SocketEndpoint {
                name: Some("localhost".to_owned()),
                port: Some(1),
            }),
            environmentvariable: None,
        }],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let started = Instant::now();
    let (initial_tx, initial_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let (_, initial) = runtime_support::initialize(stream, &key, payload);
        let _ = initial_tx.send(initial);
    });
    let (event_tx, event_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut event_control = event_control;
        let mut byte = [0];
        let result = event_control.read_exact(&mut byte);
        let _ = event_tx.send(result);
    });
    event_rx
        .recv_timeout(TIMEOUT)
        .expect("privileged TCP helper did not bind and enter no-reply")
        .unwrap();
    let initial = initial_rx
        .recv_timeout(Duration::from_secs(8))
        .expect("privileged TCP helper exceeded initialization deadline");
    assert!(started.elapsed() < Duration::from_secs(8));
    assert!(
        initial
            .error
            .as_deref()
            .and_then(et_net::forward::decode_forward_timeout)
            .is_some(),
        "unexpected stalled-helper response: {:?}",
        initial.error
    );
    server
        .handle
        .wait_for_state(ID_A, SessionState::Registered, TIMEOUT)
        .unwrap();
    let pid = fs::read_to_string(pid_path)
        .unwrap()
        .trim()
        .parse()
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .unwrap();
    assert_eq!(
        rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::NOHANG).unwrap_err(),
        rustix::io::Errno::CHILD,
        "timed-out privileged helper was not killed and reaped"
    );
    TcpListener::bind(address).expect("timed-out privileged helper left a listener behind");
    server.runtime.shutdown().unwrap();
}

#[test]
fn unbindable_reverse_tunnel_reports_an_error_and_resets_the_slot() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    // An empty reverse-tunnel request has no usable source endpoint, so the
    // server answers INITIAL_RESPONSE with an error like upstream does when
    // `createSource` fails.
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![Default::default()],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (_, initial) = runtime_support::initialize(stream, &key, payload);
    // EternalTerminal #924: upstream aborted the shared etserver here. It
    // must be a reported, per-session error instead.
    assert!(
        initial.error.as_deref().is_some_and(
            |error| error.ends_with("A forward needs a source or an environment variable")
        ),
        "{:?}",
        initial.error
    );
    server
        .handle
        .wait_for_state(ID_A, SessionState::Registered, TIMEOUT)
        .unwrap();
    // The daemon keeps serving: the same client can start a valid session.
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (_, initial) = runtime_support::initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server.runtime.shutdown().unwrap();
}

#[test]
fn occupied_reverse_row_is_fatal_and_rolls_back_sibling() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let occupied_path = server.dir.path().join("reported-occupied.sock");
    let usable_path = server.dir.path().join("reported-usable.sock");
    let _occupied = std::os::unix::net::UnixListener::bind(&occupied_path).unwrap();
    let request = |path: &std::path::Path| et_core::proto::PortForwardSourceRequest {
        source: Some(et_core::proto::SocketEndpoint {
            name: Some(path.to_string_lossy().into_owned()),
            port: None,
        }),
        destination: Some(et_core::proto::SocketEndpoint {
            name: Some("/tmp/destination.sock".to_owned()),
            port: None,
        }),
        environmentvariable: None,
    };
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![request(&occupied_path), request(&usable_path)],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };

    let (stream, _) = server.handshake(ID_A);
    let (client, initial) = runtime_support::initialize(stream, &key, payload);
    assert!(initial.error.is_some());
    drop(client);
    server
        .handle
        .wait_for_state(ID_A, SessionState::Registered, TIMEOUT)
        .unwrap();
    assert!(!usable_path.exists());
    server.runtime.shutdown().unwrap();
}

#[test]
fn client_close_before_initial_payload_rolls_back_the_session_claim() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    drop(stream);

    assert_eq!(server.handle.session_state(ID_A).unwrap(), None);

    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (_client, initial) = runtime_support::initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();
    server.runtime.shutdown().unwrap();
}

#[test]
fn client_close_before_any_handshake_bytes_keeps_serving() {
    // Upstream #903 / #908: a connect-and-close probe (`nc -z`) crashed Linux
    // etserver while it unwound the failed handshake read.
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    for _ in 0..2 {
        drop(TcpStream::connect(server.address).unwrap());
    }

    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (_client, initial) = runtime_support::initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();
    // Shutdown joins every handler, so a panic in a probe's handler fails here.
    server.runtime.shutdown().unwrap();
}

#[test]
fn reverse_bind_failure_never_activates_the_session() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let occupied_path = server.dir.path().join("unacked-occupied.sock");
    let sibling_path = server.dir.path().join("unacked-sibling.sock");
    let _occupied = std::os::unix::net::UnixListener::bind(&occupied_path).unwrap();
    let request = |path: &std::path::Path| et_core::proto::PortForwardSourceRequest {
        source: Some(et_core::proto::SocketEndpoint {
            name: Some(path.to_string_lossy().into_owned()),
            port: None,
        }),
        destination: Some(et_core::proto::SocketEndpoint {
            name: Some("/tmp/destination.sock".to_owned()),
            port: None,
        }),
        environmentvariable: None,
    };
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![request(&occupied_path), request(&sibling_path)],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };

    let (stream, _) = server.handshake(ID_A);
    let (client, initial) = runtime_support::initialize(stream, &key, payload);
    assert!(initial.error.is_some());
    drop(client);

    server
        .handle
        .wait_for_state(ID_A, SessionState::Registered, TIMEOUT)
        .unwrap();
    assert!(!sibling_path.exists());
    server.runtime.shutdown().unwrap();
}

#[test]
fn reverse_failures_are_plain_fatal_errors() {
    let cases = [
        vec![Default::default()],
        vec![et_core::proto::PortForwardSourceRequest {
            source: Some(et_core::proto::SocketEndpoint {
                name: Some("a".repeat(256)),
                port: Some(1),
            }),
            destination: Some(et_core::proto::SocketEndpoint {
                name: Some("127.0.0.1".to_owned()),
                port: Some(1),
            }),
            environmentvariable: None,
        }],
    ];
    for requests in cases {
        let mut server = TestRuntime::start();
        let _terminal = server.register(ID_A, KEY_A);
        let key = passkey_to_key(KEY_A).unwrap();
        let payload = InitialPayload {
            jumphost: Some(false),
            reversetunnels: requests,
            environmentvariables: HashMap::new(),
            flowcontrol: None,

            no_pty: None,
            command: None,

            supports_exit_status: None,
            no_shell: None,
            disconnect_timeout_seconds: None,
            x11: None,
        };

        let (stream, _) = server.handshake(ID_A);
        let (_, initial) = runtime_support::initialize(stream, &key, payload);

        let error = initial.error.unwrap();
        assert!(!error.starts_with("ETRS-RF-SKIP"));
        server.runtime.shutdown().unwrap();
    }
}

#[test]
fn reverse_listener_cap_is_prebind_transactional_on_server() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let paths: Vec<_> = (0..33)
        .map(|index| server.dir.path().join(format!("cap-{index}.sock")))
        .collect();
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: paths
            .iter()
            .map(|path| et_core::proto::PortForwardSourceRequest {
                source: Some(et_core::proto::SocketEndpoint {
                    name: Some(path.to_string_lossy().into_owned()),
                    port: None,
                }),
                destination: Some(et_core::proto::SocketEndpoint {
                    name: Some("/tmp/destination.sock".to_owned()),
                    port: None,
                }),
                environmentvariable: None,
            })
            .collect(),
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };

    let (stream, _) = server.handshake(ID_A);
    let (_, initial) = runtime_support::initialize(stream, &key, payload);

    assert!(initial
        .error
        .is_some_and(|error| error.contains("listener limit")));
    assert!(paths.iter().all(|path| !path.exists()));
    server.runtime.shutdown().unwrap();
}

#[test]
fn obsolete_origin_marker_has_no_privileged_meaning() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let key = passkey_to_key(KEY_A).unwrap();
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: vec![et_core::proto::PortForwardSourceRequest {
            source: Some(et_core::proto::SocketEndpoint {
                name: Some(
                    server
                        .dir
                        .path()
                        .join("hostile-origin.sock")
                        .to_string_lossy()
                        .into(),
                ),
                port: None,
            }),
            destination: Some(et_core::proto::SocketEndpoint {
                name: Some("/tmp/destination.sock".to_owned()),
                port: None,
            }),
            environmentvariable: Some("ET_RS_SSH_CONFIG_REMOTE_FORWARD".to_owned()),
        }],
        environmentvariables: HashMap::new(),
        flowcontrol: None,

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };

    let (stream, _) = server.handshake(ID_A);
    let (_, initial) = runtime_support::initialize(stream, &key, payload);
    assert!(initial
        .error
        .is_some_and(|error| error.contains("Do not set a source")));
    server.runtime.shutdown().unwrap();
}

#[test]
fn jumphost_payload_is_relayed_to_the_registered_terminal() {
    let mut server = TestRuntime::start();
    // An et.rs jump terminal reports startup, then its destination's answer.
    let mut terminal = server.register_with_capability(ID_A, KEY_A, true);
    let key = passkey_to_key(KEY_A).unwrap();
    let payload = InitialPayload {
        jumphost: Some(true),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: Some(FlowControlMode::Discard as i32),

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (client_received_tx, client_received_rx) = std::sync::mpsc::sync_channel(0);
    let terminal_handshake = std::thread::spawn(move || {
        let packet = read_local_packet(&mut terminal).unwrap();
        assert_eq!(packet.header(), TerminalPacketType::JumphostInit as u8);
        let relayed = InitialPayload::decode(packet.payload()).unwrap();
        write_local_packet(&mut terminal, &status_packet(STARTUP_STATUS, Ok(()))).unwrap();
        write_local_packet(
            &mut terminal,
            &Packet::new(
                TerminalPacketType::JumphostInit as u8,
                InitialResponse {
                    error: None,
                    x11_ready: None,
                }
                .encode_to_vec(),
            ),
        )
        .unwrap();
        client_received_rx.recv_timeout(TIMEOUT).unwrap();
        relayed
    });
    let (_client, initial) = runtime_support::initialize(stream, &key, payload);
    assert!(initial.error.is_none(), "{:?}", initial.error);
    client_received_tx.send(()).unwrap();
    let relayed = terminal_handshake.join().unwrap();
    assert_eq!(relayed.jumphost, Some(true));
    assert_eq!(relayed.flowcontrol, Some(FlowControlMode::Discard as i32));
    server.runtime.shutdown().unwrap();
}

#[test]
fn upstream_jump_terminal_is_answered_like_upstream_run_jump_host() {
    // Given: an ET C++ `etterminal --jump`, which registers without the fd
    // sentinel and never answers JUMPHOST_INIT.
    let mut server = TestRuntime::start();
    let mut terminal = server.register(ID_A, KEY_A);
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
    let key = passkey_to_key(KEY_A).unwrap();
    let mut payload = default_payload();
    payload.jumphost = Some(true);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));

    // When: the client initializes while the jump terminal stays silent.
    let (mut client, initial) = runtime_support::initialize(stream, &key, payload);

    // Then: the server answered the client itself, as `runJumpHost` does,
    // and the jump terminal reads JUMPHOST_INIT as a packet.
    assert_eq!(initial.error, None);
    let init = read_local_packet(&mut terminal).unwrap();
    assert_eq!(init.header(), TerminalPacketType::JumphostInit as u8);
    assert_eq!(
        InitialPayload::decode(init.payload()).unwrap().jumphost,
        Some(true)
    );

    // And: packets relay verbatim, length-prefixed, both ways.
    let input = TerminalBuffer {
        buffer: Some(b"to-destination".to_vec()),
        is_stderr: None,
    }
    .encode_to_vec();
    client
        .write_packet(TerminalPacketType::TerminalBuffer as u8, &input)
        .unwrap();
    let relayed = read_local_packet(&mut terminal).unwrap();
    assert!(!relayed.is_encrypted());
    assert_eq!(relayed.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(relayed.payload(), input.as_slice());
    let output = TerminalBuffer {
        buffer: Some(b"from-destination".to_vec()),
        is_stderr: None,
    }
    .encode_to_vec();
    write_local_packet(
        &mut terminal,
        &Packet::new(TerminalPacketType::TerminalBuffer as u8, output.clone()),
    )
    .unwrap();
    let received = client.read_packet().unwrap();
    assert_eq!(received.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(received.payload(), output.as_slice());
    server.runtime.shutdown().unwrap();
}

#[test]
fn capped_malformed_unknown_and_mismatched_handshakes_are_typed() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);

    let cases = [
        (
            (et_net::handshake::MAX_HANDSHAKE_PROTO_LEN + 1)
                .to_le_bytes()
                .to_vec(),
            ConnectStatus::InvalidKey,
        ),
        (
            {
                let mut wire = (2i64).to_le_bytes().to_vec();
                wire.extend_from_slice(&[0xff, 0xff]);
                wire
            },
            ConnectStatus::InvalidKey,
        ),
    ];
    for (wire, status) in cases {
        let mut stream = TcpStream::connect(server.address).unwrap();
        bound(&stream);
        stream.write_all(&wire).unwrap();
        let response: ConnectResponse = read_proto_limited(&mut stream, 64 * 1024).unwrap();
        assert_eq!(response.status, Some(status as i32));
    }

    for id in ["short", "aaaaaaaaaaaaaaa!", "aaaaaaaaaaaaaaaaa"] {
        let mut malformed = TcpStream::connect(server.address).unwrap();
        bound(&malformed);
        write_proto(&mut malformed, &client_request(id)).unwrap();
        let response: ConnectResponse = read_proto_limited(&mut malformed, 64 * 1024).unwrap();
        assert_eq!(response.status, Some(ConnectStatus::InvalidKey as i32));
    }

    let mut unknown = TcpStream::connect(server.address).unwrap();
    bound(&unknown);
    write_proto(&mut unknown, &client_request("unknownunknown00")).unwrap();
    let response: ConnectResponse = read_proto_limited(&mut unknown, 64 * 1024).unwrap();
    assert_eq!(response.status, Some(ConnectStatus::InvalidKey as i32));

    let mut mismatch = TcpStream::connect(server.address).unwrap();
    bound(&mismatch);
    write_proto(
        &mut mismatch,
        &ConnectRequest {
            client_id: Some(ID_A.to_owned()),
            version: Some(5),
            reset_intent: None,
            supports_challenge: None,
            client_software: None,
        },
    )
    .unwrap();
    let response: ConnectResponse = read_proto_limited(&mut mismatch, 64 * 1024).unwrap();
    assert_eq!(
        response.status,
        Some(ConnectStatus::MismatchedProtocol as i32)
    );
    server.runtime.shutdown().unwrap();
}

/// EternalTerminal #936: every ConnectResponse names this server build, for
/// both peers that send `clientSoftware` and pre-#936 peers that do not, and
/// an absurd identifier is only logged, never rejected.
#[test]
fn connect_responses_carry_server_software_for_old_and_new_clients() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);

    let mut legacy = TcpStream::connect(server.address).unwrap();
    bound(&legacy);
    write_proto(&mut legacy, &client_request("unknownunknown00")).unwrap();
    let response: ConnectResponse = read_proto_limited(&mut legacy, 64 * 1024).unwrap();
    assert_eq!(response.status, Some(ConnectStatus::InvalidKey as i32));
    assert_eq!(
        response.server_software.as_deref(),
        Some(et_net::handshake::SOFTWARE.as_bytes())
    );

    let mut current = TcpStream::connect(server.address).unwrap();
    bound(&current);
    let mut request = et_net::handshake::client_request_challenge(ID_A, false);
    // Not even UTF-8: upstream's parser accepts it, so must this one.
    let mut software = b"et/\xff\x1b[2J".to_vec();
    software.extend(std::iter::repeat_n(b'x', 4000));
    request.client_software = Some(software);
    write_proto(&mut current, &request).unwrap();
    let challenge: ConnectResponse = read_proto_limited(&mut current, 64 * 1024).unwrap();
    assert!(challenge.auth_challenge.is_some());
    assert_eq!(
        challenge.server_software.as_deref(),
        Some(et_net::handshake::SOFTWARE.as_bytes())
    );
    server.runtime.shutdown().unwrap();
}

/// EternalTerminal #918: clients that reset before or right after accept()
/// must not stop the listener; a real client still gets through afterwards.
#[test]
fn clients_that_reset_before_accept_do_not_stop_the_listener() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    for _ in 0..32 {
        let stream = TcpStream::connect(server.address).unwrap();
        rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO)).unwrap();
        drop(stream);
    }
    let (_stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    server.runtime.shutdown().unwrap();
}

/// EternalTerminal #944: `et -T -J` (`jumphost: true`, `no_pty: true`) must
/// keep binary stdout intact even when binary stdin carries `0x03`, `0x1a`, or
/// `0x1c` while more than 64 KiB of output is queued in the jump server.
#[test]
fn jumphost_no_pty_preserves_binary_output_across_interrupt_bytes_over_backlog() {
    use et_net::local_packet::{encode_local_packet, LocalPacketDecoder};
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::net::{connect, socket, sockopt, AddressFamily, SocketType};

    const CHUNK_SIZE: usize = 16 * 1024;
    const CHUNK_COUNT: usize = 32; // 512 KiB total, well over the 64 KiB flush threshold.

    let mut server = TestRuntime::start();
    let mut terminal = server.register(ID_A, KEY_A);
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
    let _ = sockopt::set_socket_send_buffer_size(&terminal, 16 * 1024);

    // Fix the client receive window small from the SYN so unread terminal
    // output builds a >64 KiB backlog inside the server's OutputQueue.
    let client_sock = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    sockopt::set_socket_recv_buffer_size(&client_sock, 4 * 1024).unwrap();
    connect(&client_sock, &server.address).unwrap();
    let mut stream = TcpStream::from(client_sock);
    bound(&stream);
    write_proto(&mut stream, &client_request(ID_A)).unwrap();
    let response: ConnectResponse = read_proto_limited(&mut stream, 64 * 1024).unwrap();
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));

    let key = passkey_to_key(KEY_A).unwrap();
    let mut payload = default_payload();
    payload.jumphost = Some(true);
    payload.no_pty = Some(true);
    payload.command = Some("cat".to_owned());
    let (mut client, initial) = runtime_support::initialize(stream, &key, payload);
    assert_eq!(initial.error, None);
    let init = read_local_packet(&mut terminal).unwrap();
    assert_eq!(init.header(), TerminalPacketType::JumphostInit as u8);
    terminal.set_nonblocking(true).unwrap();

    // Build 512 KiB of deterministic binary output (including control bytes and
    // newlines that an interrupt filter would otherwise discard).
    let expected: Vec<u8> = (0..(CHUNK_SIZE * CHUNK_COUNT))
        .map(|index| ((index.wrapping_mul(31) ^ (index >> 8)) & 0xff) as u8)
        .collect();
    let expected_chunks: Vec<Vec<u8>> = expected.chunks(CHUNK_SIZE).map(<[u8]>::to_vec).collect();

    let interrupt_inputs: Vec<Vec<u8>> = vec![
        vec![0x03],
        vec![0x1a],
        vec![0x1c],
        vec![0x00, 0x03, 0x1a, 0x1c, 0xff],
    ];
    let expected_input_count = interrupt_inputs.len();

    let mut terminal_reader = terminal.try_clone().unwrap();
    let (interrupts_tx, interrupts_rx) = mpsc::sync_channel(1);
    let reader_thread = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut received = Vec::with_capacity(expected_input_count);
        let mut decoder = LocalPacketDecoder::new();
        while received.len() < expected_input_count {
            match decoder.read_from(&mut terminal_reader).unwrap() {
                Some(packet) => {
                    decoder = LocalPacketDecoder::new();
                    if packet.header() == TerminalPacketType::TerminalBuffer as u8 {
                        let decoded = TerminalBuffer::decode(packet.payload()).unwrap();
                        received.push(decoded.buffer.unwrap_or_default());
                    }
                }
                None => {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .expect("timed out reading binary interrupt inputs from jump terminal");
                    let wait = rustix::time::Timespec::try_from(remaining).unwrap();
                    let mut fds = [PollFd::new(&terminal_reader, PollFlags::IN)];
                    let _ = poll(&mut fds, Some(&wait));
                }
            }
        }
        interrupts_tx.send(received).unwrap();
    });

    let (backlog_ready_tx, backlog_ready_rx) = mpsc::sync_channel(1);
    let writer_thread = std::thread::spawn(move || {
        let mut signaled = false;
        let wait_50ms = rustix::time::Timespec::try_from(Duration::from_millis(50)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        for (index, chunk) in expected_chunks.into_iter().enumerate() {
            let frame = encode_local_packet(&Packet::new(
                TerminalPacketType::TerminalBuffer as u8,
                TerminalBuffer {
                    buffer: Some(chunk),
                    is_stderr: None,
                }
                .encode_to_vec(),
            ))
            .unwrap();
            let mut offset = 0usize;
            while offset < frame.len() {
                assert!(
                    Instant::now() < deadline,
                    "timed out writing binary jumphost output chunk {index}"
                );
                match terminal.write(&frame[offset..]) {
                    Ok(0) => panic!("jump terminal socket returned write zero"),
                    Ok(count) => offset += count,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        let mut fds = [PollFd::new(&terminal, PollFlags::OUT)];
                        let ready = match poll(&mut fds, Some(&wait_50ms)) {
                            Ok(ready) => ready,
                            Err(rustix::io::Errno::INTR) => continue,
                            Err(error) => panic!("jump terminal poll failed: {error}"),
                        };
                        if !signaled && ready == 0 && index >= 5 {
                            let _ = backlog_ready_tx.send(());
                            signaled = true;
                        }
                    }
                    Err(error) => panic!("jump terminal write failed: {error}"),
                }
            }
            if !signaled && index >= 20 {
                let _ = backlog_ready_tx.send(());
                signaled = true;
            }
        }
        if !signaled {
            let _ = backlog_ready_tx.send(());
        }
    });

    // Wait until a >64 KiB output backlog is staged inside the jumphost server,
    // then send 0x03 / 0x1a / 0x1c binary stdin and verify the jump terminal
    // receives every packet BEFORE the client drains output.
    backlog_ready_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("output backlog did not build");
    for input in &interrupt_inputs {
        let body = TerminalBuffer {
            buffer: Some(input.clone()),
            is_stderr: None,
        }
        .encode_to_vec();
        client
            .write_packet(TerminalPacketType::TerminalBuffer as u8, &body)
            .unwrap();
    }
    let received_inputs = interrupts_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("jump terminal did not receive binary interrupt inputs");
    assert_eq!(received_inputs, interrupt_inputs);
    reader_thread.join().unwrap();

    // Now drain the entire binary stdout stream and assert zero bytes were lost.
    client
        .set_io_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut received = Vec::with_capacity(expected.len());
    loop {
        match client.read_packet() {
            Ok(packet) if packet.header() == TerminalPacketType::TerminalBuffer as u8 => {
                let decoded = TerminalBuffer::decode(packet.payload()).unwrap();
                received.extend_from_slice(&decoded.buffer.unwrap_or_default());
            }
            Ok(packet) => assert_eq!(packet.header(), TerminalPacketType::KeepAlive as u8),
            Err(_) => break,
        }
    }
    writer_thread.join().unwrap();
    assert_eq!(
        received.len(),
        expected.len(),
        "binary jumphost stdout lost {} bytes across interrupt bytes",
        expected.len().saturating_sub(received.len())
    );
    assert_eq!(received, expected);

    drop(client);
    server.runtime.shutdown().unwrap();
}
