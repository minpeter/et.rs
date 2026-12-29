use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::packet::Packet;
use et_core::proto::{
    ConnectResponse, ConnectStatus, FlowControlMode, InitialPayload, InitialResponse,
    TerminalBuffer, TerminalPacketType, TerminalUserInfo,
};
use et_net::connection::Connection;
use et_net::framing_io::{read_proto_limited, write_proto};
use et_net::handshake::client_request;
use et_net::local_packet::{
    read_local_packet, write_local_packet, RouterFraming, RouterStreamDecoder,
};
use prost::Message;

use super::Runtime;
use crate::path::select_router_path_for;

/// Hang guard for session activation: returns as soon as the session is
/// Active, and is generous so a loaded parallel run does not flake.
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);
const ID: &str = "flowpause0000001";
const KEY: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
const TIMEOUT: Duration = Duration::from_secs(3);
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
/// The returning-status hook is process-global; tests that install it run
/// one at a time even under a parallel test harness.
static RETURNING_STATUS_HOOK_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn returning_status_hook_guard() -> std::sync::MutexGuard<'static, ()> {
    RETURNING_STATUS_HOOK_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let serial = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "et-rs-recovery-pause-test-{}-{serial}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("router.sock")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn terminal_hup_after_returning_status_delivers_final_output_only_to_recovered_connection() {
    let _hook = returning_status_hook_guard();
    // Given: an active flow-controlled session and a recovery handler blocked
    // immediately after exposing ReturningClient but before permit completion.
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
    let handle = runtime.handle();
    let address = runtime.tcp_addresses()[0];
    let mut terminal = register(&directory.socket(), &handle);
    let (stream, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let mut client = Connection::new_client(stream, &passkey_to_key(KEY).unwrap());
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: Some(FlowControlMode::Backpressure as i32),

        no_pty: None,
        command: None,

        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    client.write_packet(253, &payload.encode_to_vec()).unwrap();
    let initial = client.read_packet().unwrap();
    assert_eq!(
        InitialResponse::decode(initial.payload()).unwrap().error,
        None
    );
    assert_eq!(
        read_local_packet(&mut terminal).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );
    let mut old_stream = client.try_clone_stream().unwrap();
    old_stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    // The initial response can precede the session's activation; a returning
    // handshake before it is (correctly) a new client.
    handle
        .wait_for_state(ID, crate::SessionState::Active, ACTIVATION_TIMEOUT)
        .unwrap();
    let (status_tx, status_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    crate::runtime_handler::install_returning_status_hook(ID, status_tx, release_rx);
    let (returning, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    status_rx
        .recv_timeout(TIMEOUT)
        .expect("recovery handler did not reach the post-status barrier");
    let (client_tx, client_rx) = mpsc::sync_channel(1);
    let recovering = std::thread::spawn(move || {
        client.recover(returning).unwrap();
        client
            .write_packet(TerminalPacketType::KeepAlive as u8, &[])
            .unwrap();
        client_tx.send(client).unwrap();
    });

    // When: the terminal queues its final output while permit completion
    // remains blocked at that exact barrier, then the real terminal socket
    // reaches HUP and lifecycle scans the returning raw socket.
    let (queued_tx, queued_rx) = mpsc::sync_channel(1);
    runtime
        .core
        .sessions
        .active(ID)
        .unwrap()
        .unwrap()
        .install_flow_enqueue_hook(queued_tx);
    let final_output = TerminalBuffer {
        buffer: Some(b"final-after-returning-status".to_vec()),

        is_stderr: None,
    };
    write_local_packet(
        &mut terminal,
        &Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            final_output.encode_to_vec(),
        ),
    )
    .unwrap();
    queued_rx
        .recv_timeout(TIMEOUT)
        .expect("terminal output was not admitted to the flow queue");
    let (scan_tx, scan_rx) = mpsc::sync_channel(1);
    let identity = runtime.core.registry.get(ID).unwrap().unwrap().identity();
    crate::runtime_lifecycle::install_raw_scan_hook(identity, scan_tx);
    drop(terminal);
    scan_rx
        .recv_timeout(TIMEOUT)
        .expect("terminal lifecycle did not complete its raw-socket scan");

    // Then: releasing recovery installs the protected candidate, delivers the
    // packet exactly once there, and retires the old stream without bytes.
    release_tx.send(()).unwrap();
    let mut client = client_rx
        .recv_timeout(TIMEOUT)
        .expect("client recovery did not complete after terminal HUP");
    recovering.join().unwrap();
    let mut byte = [0u8; 1];
    let old_read = old_stream.read(&mut byte);
    assert!(
        match &old_read {
            Ok(0) => true,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                true
            }
            Ok(_) | Err(_) => false,
        },
        "final output reached the old connection after terminal HUP: {old_read:?}"
    );
    assert_eq!(
        client.read_packet().unwrap().header(),
        TerminalPacketType::KeepAlive as u8
    );
    let delivered = client.read_packet().unwrap();
    assert_eq!(delivered.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(
        TerminalBuffer::decode(delivered.payload()).unwrap(),
        final_output
    );
    if let Ok(packet) = client.read_packet() {
        assert_eq!(
            packet.header(),
            TerminalPacketType::KeepAlive as u8,
            "final terminal output was duplicated before EOF"
        );
        assert!(
            client.read_packet().is_err(),
            "terminal EOF must follow the recovery keepalive"
        );
    }
    runtime.shutdown().unwrap();
}

fn register(
    path: &Path,
    handle: &crate::runtime_handle::RuntimeHandle,
) -> et_net::local::LocalStream {
    register_resume(path, handle, false, None)
}

fn register_resume(
    path: &Path,
    handle: &crate::runtime_handle::RuntimeHandle,
    resumed: bool,
    timeout: Option<i32>,
) -> et_net::local::LocalStream {
    let mut stream = et_net::local::connect(path).unwrap();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        TerminalUserInfo {
            id: Some(ID.to_owned()),
            passkey: Some(KEY.to_owned()),
            uid: Some(i64::from(rustix::process::getuid().as_raw())),
            gid: Some(i64::from(rustix::process::getgid().as_raw())),
            fd: None,
            ptyactive: resumed.then_some(true),
            hadreversetunnels: None,
            disconnect_timeout_seconds: timeout,
            upstream_router_stream: None,
            supports_socket_connect: None,
        }
        .encode_to_vec(),
    );
    write_local_packet(&mut stream, &packet).unwrap();
    handle.wait_registered(ID, TIMEOUT).unwrap();
    stream
}

/// One message of the upstream raw stream a terminal registered without the
/// startup sentinel reads once its pty runs.
fn read_upstream(terminal: &mut et_net::local::LocalStream) -> Packet {
    RouterStreamDecoder::new(RouterFraming::Upstream)
        .read_from(terminal)
        .unwrap()
        .expect("router message before the read timeout")
}

fn handshake(address: SocketAddr) -> (TcpStream, ConnectResponse) {
    handshake_on(TcpStream::connect(address).unwrap())
}

fn handshake_on(mut stream: TcpStream) -> (TcpStream, ConnectResponse) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    write_proto(&mut stream, &client_request(ID)).unwrap();
    let response = read_proto_limited(&mut stream, 64 * 1024).unwrap();
    (stream, response)
}

/// A client socket whose receive window is fixed at `bytes` from the SYN, so
/// output beyond it stays in the server's send queue until the client reads.
fn connect_with_receive_buffer(address: SocketAddr, bytes: usize) -> TcpStream {
    use rustix::net::{connect, socket, sockopt, AddressFamily, SocketType};
    let socket = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    sockopt::set_socket_recv_buffer_size(&socket, bytes).unwrap();
    connect(&socket, &address).unwrap();
    TcpStream::from(socket)
}

#[test]
fn unclaimed_resumes_obey_grace_override_and_exact_expiry_boundary() {
    for (global, session, expires_after) in [
        (1, None, Some(60)),
        (90, None, Some(90)),
        (90, Some(1), Some(60)),
        (1, Some(120), Some(120)),
        (1, Some(0), None),
        (0, None, None),
        (0, Some(1), Some(60)),
    ] {
        let directory = TestDirectory::new();
        let router_path = select_router_path_for(
            rustix::process::getuid().as_raw(),
            Some(&directory.socket()),
            None,
            None,
        )
        .unwrap();
        let mut runtime = Runtime::start_with_settings(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            router_path,
            128,
            global,
        )
        .unwrap();
        let mut terminal = register_resume(&directory.socket(), &runtime.handle(), true, session);
        terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
        let (registration, registered_at) = runtime.core.registry.resumed().unwrap().pop().unwrap();
        let before = registered_at + Duration::from_secs(expires_after.unwrap_or(1000))
            - Duration::from_nanos(1);
        crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, before).unwrap();
        assert!(runtime
            .core
            .registry
            .contains(&registration.identity())
            .unwrap());
        crate::runtime_lifecycle::expire_unclaimed_resumes(
            &runtime.core,
            before + Duration::from_nanos(1),
        )
        .unwrap();
        assert_eq!(
            runtime
                .core
                .registry
                .contains(&registration.identity())
                .unwrap(),
            expires_after.is_none()
        );
        if expires_after.is_some() {
            assert!(runtime.core.registry.was_removed(ID).unwrap());
            assert_eq!(
                read_upstream(&mut terminal).header(),
                TerminalPacketType::TerminalClose as u8
            );
        }
        runtime.shutdown().unwrap();
    }
}

#[test]
fn authenticated_reconnect_blocks_expiry_only_while_claim_is_pending() {
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime =
        Runtime::start_with_settings(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path, 128, 1)
            .unwrap();
    let mut terminal = register_resume(&directory.socket(), &runtime.handle(), true, None);
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
    let registration = runtime.core.registry.get(ID).unwrap().unwrap();

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (stream, _) = listener.accept().unwrap();
    let mut reconnect = runtime.core.raw_sockets.track(&stream).unwrap();
    reconnect.assign(registration.identity()).unwrap();
    reconnect.authenticate().unwrap();

    let expired = Instant::now() + et_core::RECOVERY_GRACE + Duration::from_secs(1);
    crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, expired).unwrap();
    assert!(runtime
        .core
        .registry
        .contains(&registration.identity())
        .unwrap());

    drop(reconnect);
    crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, expired).unwrap();
    assert!(!runtime
        .core
        .registry
        .contains(&registration.identity())
        .unwrap());
    assert_eq!(
        read_upstream(&mut terminal).header(),
        TerminalPacketType::TerminalClose as u8
    );
    drop(peer);
    runtime.shutdown().unwrap();
}

#[test]
fn unclaimed_sweep_does_not_close_starting_active_or_fresh_terminals() {
    for activate in [false, true] {
        let directory = TestDirectory::new();
        let router_path = select_router_path_for(
            rustix::process::getuid().as_raw(),
            Some(&directory.socket()),
            None,
            None,
        )
        .unwrap();
        let mut runtime =
            Runtime::start_with_settings(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path, 128, 1)
                .unwrap();
        let mut terminal = register_resume(&directory.socket(), &runtime.handle(), true, None);
        terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
        let registration = runtime.core.registry.get(ID).unwrap().unwrap();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let crate::session_table::SessionClaim::New { start, .. } = runtime
            .core
            .sessions
            .claim(registration.clone(), &stream, &runtime.core.registry)
            .unwrap()
        else {
            panic!("new claim expected")
        };
        let later = std::time::Instant::now() + Duration::from_secs(1000);
        crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, later).unwrap();
        assert!(runtime
            .core
            .registry
            .contains(&registration.identity())
            .unwrap());
        if activate {
            let router = runtime.core.registry.clone_stream(&registration).unwrap();
            let active = crate::session::ActiveSession::new(
                Connection::new_server(stream, &registration.key),
                &router,
                None,
            )
            .unwrap();
            start.activate(std::sync::Arc::new(active)).unwrap();
            crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, later).unwrap();
            assert!(runtime
                .core
                .registry
                .contains(&registration.identity())
                .unwrap());
        } else {
            drop(start); // Failed initialization rolls back to Registered.
            crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, later).unwrap();
            assert!(!runtime
                .core
                .registry
                .contains(&registration.identity())
                .unwrap());
            assert_eq!(
                read_upstream(&mut terminal).header(),
                TerminalPacketType::TerminalClose as u8
            );
            assert!(matches!(
                runtime
                    .core
                    .sessions
                    .claim(registration, &stream, &runtime.core.registry),
                Err(crate::session_table::SessionTableError::ObsoleteRegistration)
            ));
            drop(terminal);
            let _fresh_terminal = register(&directory.socket(), &runtime.handle());
            crate::runtime_lifecycle::expire_unclaimed_resumes(&runtime.core, later).unwrap();
            assert!(runtime.core.registry.get(ID).unwrap().is_some());
        }
        drop(peer);
        runtime.shutdown().unwrap();
    }
}

#[test]
fn terminal_hup_releases_session_whose_held_output_no_client_can_recover() {
    // A full output queue, and an exit status held behind queued output, are
    // both retained only for a client that recovers. Once the terminal hangs
    // up the router drops the slot, so no client can.
    for exit_status in [false, true] {
        // Given: an active session whose client transport is gone.
        let directory = TestDirectory::new();
        let router_path = select_router_path_for(
            rustix::process::getuid().as_raw(),
            Some(&directory.socket()),
            None,
            None,
        )
        .unwrap();
        let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
        let address = runtime.tcp_addresses()[0];
        let mut terminal = register(&directory.socket(), &runtime.handle());
        let (stream, response) = handshake(address);
        assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
        let mut client = Connection::new_client(stream, &passkey_to_key(KEY).unwrap());
        let payload = InitialPayload {
            jumphost: Some(false),
            reversetunnels: Vec::new(),
            environmentvariables: HashMap::new(),
            flowcontrol: None,
            no_pty: None,
            command: None,
            supports_exit_status: Some(true),
            no_shell: None,
            disconnect_timeout_seconds: None,
            x11: None,
        };
        client.write_packet(253, &payload.encode_to_vec()).unwrap();
        client.read_packet().unwrap();
        read_local_packet(&mut terminal).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        let session = loop {
            if let Some(session) = runtime.core.sessions.active(ID).unwrap() {
                break session;
            }
            assert!(Instant::now() < deadline, "session never became active");
            std::thread::sleep(Duration::from_millis(5));
        };
        drop(client);
        while session.connection_state().unwrap().0 {
            assert!(Instant::now() < deadline, "client drop was not noticed");
            std::thread::sleep(Duration::from_millis(5));
        }

        // When: the terminal produces output nobody drains, then hangs up.
        let hangup = terminal.try_clone().unwrap();
        let output = Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            TerminalBuffer {
                buffer: Some(vec![b'x'; 4096]),
                is_stderr: None,
            }
            .encode_to_vec(),
        );
        let writer = std::thread::spawn(move || {
            if exit_status {
                write_local_packet(&mut terminal, &output).unwrap();
                let status = et_core::proto::TerminalExitStatus { exitcode: Some(0) };
                let status = Packet::new(
                    TerminalPacketType::TerminalExitStatus as u8,
                    status.encode_to_vec(),
                );
                write_local_packet(&mut terminal, &status).unwrap();
            } else {
                // Blocks once the bridge stops reading; HUP ends it.
                while write_local_packet(&mut terminal, &output).is_ok() {}
            }
        });
        if exit_status {
            writer.join().unwrap();
            hangup.shutdown(std::net::Shutdown::Both).unwrap();
        } else {
            // Filling the 64 MiB default disconnected queue in 4 KiB packets
            // can exceed 3 s in debug builds under heavy parallel test load.
            let fill_deadline = Instant::now() + ACTIVATION_TIMEOUT;
            while session.can_buffer_write(64 * 1024).unwrap() {
                assert!(
                    Instant::now() < fill_deadline,
                    "terminal output never filled"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            hangup.shutdown(std::net::Shutdown::Both).unwrap();
            writer.join().unwrap();
        }

        // Then: the bridge ends and releases the session.
        let released = std::sync::Arc::downgrade(&session);
        drop(session);
        let deadline = Instant::now() + TIMEOUT;
        while released.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "bridge kept an unrecoverable session (exit_status={exit_status})"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        runtime.shutdown().unwrap();
    }
}

#[test]
fn ended_terminal_keeps_the_transport_open_until_the_client_reads_its_last_output() {
    // Given: an `et -T` session whose client window is smaller than the
    // command's last output, so most of it waits in etserver's send queue.
    // What waits unsent stays below the 32 KiB unsent-data low-water mark,
    // so the bridge can still queue the exit status after it and end.
    const OUTPUT: usize = 36 * 1024;
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
    let address = runtime.tcp_addresses()[0];
    let mut terminal = register(&directory.socket(), &runtime.handle());
    let (stream, response) = handshake_on(connect_with_receive_buffer(address, 4 * 1024));
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let mut client = Connection::new_client(stream, &passkey_to_key(KEY).unwrap());
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: None,
        no_pty: Some(true),
        command: Some(format!("head -c {OUTPUT} /dev/zero")),
        supports_exit_status: Some(true),
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    client.write_packet(253, &payload.encode_to_vec()).unwrap();
    let initial = client.read_packet().unwrap();
    assert_eq!(
        InitialResponse::decode(initial.payload()).unwrap().error,
        None
    );
    assert_eq!(
        read_local_packet(&mut terminal).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );
    let deadline = Instant::now() + TIMEOUT;
    let session = loop {
        if let Some(session) = runtime.core.sessions.active(ID).unwrap() {
            break std::sync::Arc::downgrade(&session);
        }
        assert!(Instant::now() < deadline, "session never became active");
        std::thread::sleep(Duration::from_millis(5));
    };

    // When: the command writes that output and exits, and after the bridge
    // has ended the client sends the keep-alive `et` sends per 512 KiB read.
    let output = TerminalBuffer {
        buffer: Some(vec![b'x'; OUTPUT]),
        is_stderr: None,
    };
    write_local_packet(
        &mut terminal,
        &Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            output.encode_to_vec(),
        ),
    )
    .unwrap();
    let status = et_core::proto::TerminalExitStatus { exitcode: Some(3) };
    write_local_packet(
        &mut terminal,
        &Packet::new(
            TerminalPacketType::TerminalExitStatus as u8,
            status.encode_to_vec(),
        ),
    )
    .unwrap();
    drop(terminal);
    while session
        .upgrade()
        .is_some_and(|session| !session.is_shutting_down())
    {
        assert!(Instant::now() < deadline, "the terminal bridge never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
    client
        .write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();

    // Then: the client still reads all of the output, the exit status, and
    // EOF, instead of a connection reset that discarded the queued tail.
    let mut received = 0;
    let exitcode = loop {
        let packet = client.read_packet().unwrap_or_else(|error| {
            panic!("lost the session tail after {received} bytes: {error:?}")
        });
        match packet.header() {
            header if header == TerminalPacketType::TerminalBuffer as u8 => {
                received += et_core::packet::decode_terminal_buffer(packet.payload())
                    .map(|(bytes, _)| bytes.len())
                    .unwrap_or_else(|| {
                        TerminalBuffer::decode(packet.payload())
                            .unwrap()
                            .buffer
                            .unwrap_or_default()
                            .len()
                    });
            }
            header if header == TerminalPacketType::TerminalExitStatus as u8 => {
                break et_core::proto::TerminalExitStatus::decode(packet.payload())
                    .unwrap()
                    .exitcode;
            }
            header => assert_eq!(header, TerminalPacketType::KeepAlive as u8),
        }
    };
    assert_eq!(received, OUTPUT);
    assert_eq!(exitcode, Some(3));
    assert!(
        client.read_packet().is_err(),
        "EOF must follow the exit status"
    );
    drop(client);
    runtime.shutdown().unwrap();
}

/// EternalTerminal #924 (reconnect half): upstream's failed `recoverClient`
/// restored the old socket with `revive()`, dropping a half-read client packet
/// (the next read started mid-frame) and any packet the server buffered while
/// the writer was detached. et.rs never detaches the live transport for a
/// recovery candidate; this pins that a failed legacy reconnect, which needs
/// only the client id, leaves both directions of the old connection intact.
#[test]
fn failed_reconnect_keeps_a_half_read_packet_and_output_sent_meanwhile() {
    let _hook = returning_status_hook_guard();
    use std::io::Write;

    // Given: an active legacy session whose client bytes pass through a relay
    // the test controls, so a packet can stop half way.
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
    let address = runtime.tcp_addresses()[0];
    let mut terminal = register(&directory.socket(), &runtime.handle());
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
    let (mut upstream, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let relay = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_side = TcpStream::connect(relay.local_addr().unwrap()).unwrap();
    let (mut relay_side, _) = relay.accept().unwrap();
    {
        let mut from_server = upstream.try_clone().unwrap();
        from_server.set_read_timeout(None).unwrap();
        let mut to_client = relay_side.try_clone().unwrap();
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from_server, &mut to_client);
        });
    }
    // Everything the client has written so far, as raw wire bytes.
    let take_written = |relay_side: &mut TcpStream| {
        relay_side
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut wire = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match relay_side.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => wire.extend_from_slice(&buffer[..read]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(error) => panic!("relay read failed: {error}"),
            }
        }
        assert!(!wire.is_empty(), "client wrote nothing");
        wire
    };
    let mut client = Connection::new_client(client_side, &passkey_to_key(KEY).unwrap());
    client.set_io_timeout(Some(TIMEOUT)).unwrap();
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: None,
        no_pty: None,
        command: None,
        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    client.write_packet(253, &payload.encode_to_vec()).unwrap();
    upstream.write_all(&take_written(&mut relay_side)).unwrap();
    let initial = client.read_packet().unwrap();
    assert_eq!(
        InitialResponse::decode(initial.payload()).unwrap().error,
        None
    );
    assert_eq!(
        read_local_packet(&mut terminal).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );

    // When: half of a client keystroke packet has reached etserver ...
    let keystrokes = TerminalBuffer {
        buffer: Some(b"typed-before-a-failed-reconnect".to_vec()),
        is_stderr: None,
    };
    client
        .write_packet(
            TerminalPacketType::TerminalBuffer as u8,
            &keystrokes.encode_to_vec(),
        )
        .unwrap();
    let frame = take_written(&mut relay_side);
    let (first_half, second_half) = frame.split_at(frame.len() / 2);
    upstream.write_all(first_half).unwrap();
    // ... and a reconnect that only knows the client id gets RETURNING_CLIENT,
    // holds there while the terminal writes output, then fails.
    // The initial response can precede the session's activation; a returning
    // handshake before it is (correctly) a new client.
    runtime
        .handle()
        .wait_for_state(ID, crate::SessionState::Active, ACTIVATION_TIMEOUT)
        .unwrap();
    let (status_tx, status_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    crate::runtime_handler::install_returning_status_hook(ID, status_tx, release_rx);
    let (returning, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    status_rx
        .recv_timeout(TIMEOUT)
        .expect("recovery handler did not reach the post-status barrier");
    let output = TerminalBuffer {
        buffer: Some(b"output-during-the-failed-reconnect".to_vec()),
        is_stderr: None,
    };
    write_local_packet(
        &mut terminal,
        &Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            output.encode_to_vec(),
        ),
    )
    .unwrap();
    drop(returning);
    release_tx.send(()).unwrap();

    // Then: the output written meanwhile reaches the old connection and
    // decrypts in order (the recovery failed and its hold was flushed) ...
    let delivered = loop {
        let packet = client.read_packet().unwrap();
        if packet.header() != TerminalPacketType::KeepAlive as u8 {
            break packet;
        }
    };
    assert_eq!(delivered.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(TerminalBuffer::decode(delivered.payload()).unwrap(), output);
    // ... and the rest of the keystroke packet completes the frame there.
    upstream.write_all(second_half).unwrap();
    let forwarded = read_upstream(&mut terminal);
    assert_eq!(forwarded.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(
        TerminalBuffer::decode(forwarded.payload()).unwrap(),
        keystrokes
    );
    // The old connection is still in sync both ways.
    let more = TerminalBuffer {
        buffer: Some(b"still-connected".to_vec()),
        is_stderr: None,
    };
    client
        .write_packet(
            TerminalPacketType::TerminalBuffer as u8,
            &more.encode_to_vec(),
        )
        .unwrap();
    upstream.write_all(&take_written(&mut relay_side)).unwrap();
    let forwarded = read_upstream(&mut terminal);
    assert_eq!(TerminalBuffer::decode(forwarded.payload()).unwrap(), more);
    runtime.shutdown().unwrap();
}

#[test]
fn finished_session_handler_is_reaped_on_idle_runtime() {
    // Upstream #946: an exited TCP session handler must be joined by the
    // control loop without waiting for a new TCP connection or a terminal
    // disconnect event.
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
    let address = runtime.tcp_addresses()[0];

    let stream = TcpStream::connect(address).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while runtime.core.handlers.len() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(runtime.core.handlers.len(), 1);
    drop(stream);

    let deadline = Instant::now() + TIMEOUT;
    while runtime.core.handlers.len() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(runtime.core.handlers.len(), 0);
    runtime.shutdown().unwrap();
}

#[test]
fn pipe_mode_jumphost_preserves_output_on_binary_interrupt_bytes() {
    // Upstream #944: in -T/-W pipe mode (`no_pty = true`), `run_jumphost`
    // must wire `ActiveSession::new_with_pipe(..., true)` so binary stdin
    // containing 0x03/0x1a/0x1c never flushes queued output through
    // `BridgeMode::Jumphost`.
    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime = Runtime::start(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path).unwrap();
    let address = runtime.tcp_addresses()[0];
    let mut terminal = register(&directory.socket(), &runtime.handle());
    terminal.set_read_timeout(Some(TIMEOUT)).unwrap();
    let (stream, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let mut client = Connection::new_client(stream, &passkey_to_key(KEY).unwrap());
    client.set_io_timeout(Some(TIMEOUT)).unwrap();

    let payload = InitialPayload {
        jumphost: Some(true),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: None,
        no_pty: Some(true),
        command: None,
        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    client.write_packet(253, &payload.encode_to_vec()).unwrap();
    let initial = client.read_packet().unwrap();
    assert_eq!(
        InitialResponse::decode(initial.payload()).unwrap().error,
        None
    );
    let init = read_local_packet(&mut terminal).unwrap();
    assert_eq!(init.header(), TerminalPacketType::JumphostInit as u8);
    assert_eq!(
        InitialPayload::decode(init.payload()).unwrap().no_pty,
        Some(true)
    );

    let deadline = Instant::now() + ACTIVATION_TIMEOUT;
    let session = loop {
        if let Some(session) = runtime.core.sessions.active(ID).unwrap() {
            break session;
        }
        assert!(
            Instant::now() < deadline,
            "jumphost session never became active"
        );
        std::thread::sleep(Duration::from_millis(5));
    };

    // Hold output deterministically via recovery admission so the jumphost
    // bridge queues > 64 KiB (FLUSH_THRESHOLD) before binary interrupt bytes
    // arrive from the client.
    let permit = session.try_begin_recover().unwrap();
    let payload_bytes = vec![b'B'; 128 * 1024];
    for chunk in payload_bytes.chunks(16 * 1024) {
        let packet = Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            TerminalBuffer {
                buffer: Some(chunk.to_vec()),
                is_stderr: None,
            }
            .encode_to_vec(),
        );
        write_local_packet(&mut terminal, &packet).unwrap();
    }
    let fill_deadline = Instant::now() + TIMEOUT;
    while session.can_buffer_write(160 * 1024).unwrap() {
        assert!(
            Instant::now() < fill_deadline,
            "jumphost bridge never queued output above FLUSH_THRESHOLD"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let binary_stdin = Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        TerminalBuffer {
            buffer: Some(b"\x03\x1a\x1c".to_vec()),
            is_stderr: None,
        }
        .encode_to_vec(),
    );
    client
        .write_packet(binary_stdin.header(), binary_stdin.payload())
        .unwrap();
    let relayed_stdin = read_local_packet(&mut terminal).unwrap();
    assert_eq!(relayed_stdin, binary_stdin);

    let trailer = Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        TerminalBuffer {
            buffer: Some(b"END_BINARY".to_vec()),
            is_stderr: None,
        }
        .encode_to_vec(),
    );
    write_local_packet(&mut terminal, &trailer).unwrap();
    drop(permit);

    let mut received = Vec::new();
    while !received.ends_with(b"END_BINARY") {
        let packet = client.read_packet().unwrap();
        assert_eq!(packet.header(), TerminalPacketType::TerminalBuffer as u8);
        let decoded = TerminalBuffer::decode(packet.payload())
            .unwrap()
            .buffer
            .unwrap();
        received.extend_from_slice(&decoded);
    }

    let mut expected = payload_bytes;
    expected.extend_from_slice(b"END_BINARY");
    assert_eq!(received, expected);
    drop(terminal);
    runtime.shutdown().unwrap();
}

/// EternalTerminal #942 (`runtime_handler.rs:301` race): if a superseding
/// registration replaces a dead registration in the registry before
/// `TerminalDisconnected(G1)` clears `SessionTable`, a client connecting for
/// the new generation sees `SessionState::Active` and hits
/// `SessionClaim::New { replaced: Some(S1), .. }`. That path must shut down
/// `S1` so its backpressured bridge exits immediately instead of leaking.
#[test]
fn superseded_session_replaced_during_claim_shuts_down_old_bridge() {
    use et_net::local_packet::encode_local_packet;
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let directory = TestDirectory::new();
    let router_path = select_router_path_for(
        rustix::process::getuid().as_raw(),
        Some(&directory.socket()),
        None,
        None,
    )
    .unwrap();
    let mut runtime =
        Runtime::start_with_settings(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, router_path, 128, 3600)
            .unwrap();
    let address = runtime.tcp_addresses()[0];
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let make_user_info = || TerminalUserInfo {
        id: Some(ID.to_owned()),
        passkey: Some(KEY.to_owned()),
        uid: Some(i64::from(uid)),
        gid: Some(i64::from(gid)),
        fd: None,
        ptyactive: None,
        hadreversetunnels: None,
        disconnect_timeout_seconds: None,
        upstream_router_stream: None,
        supports_socket_connect: None,
    };

    // Register G1 directly in the registry (bypassing RouterPoll's watcher list)
    // so dropping peer1 cannot race against the router loop removing G1 before
    // G2 supersedes it in the registry.
    let (server1, mut peer1) = UnixStream::pair().unwrap();
    let registered1 = runtime
        .core
        .registry
        .register(
            make_user_info(),
            server1,
            crate::registry_validation::PeerIdentity::Unix { uid, gid },
        )
        .unwrap();
    assert!(registered1.superseded.is_none());

    let (stream, response) = handshake(address);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let mut client = Connection::new_client(stream, &passkey_to_key(KEY).unwrap());
    let payload = InitialPayload {
        jumphost: Some(false),
        reversetunnels: Vec::new(),
        environmentvariables: HashMap::new(),
        flowcontrol: Some(FlowControlMode::Backpressure as i32),
        no_pty: None,
        command: None,
        supports_exit_status: None,
        no_shell: None,
        disconnect_timeout_seconds: None,
        x11: None,
    };
    client.write_packet(253, &payload.encode_to_vec()).unwrap();
    assert_eq!(
        InitialResponse::decode(client.read_packet().unwrap().payload())
            .unwrap()
            .error,
        None
    );
    peer1.set_read_timeout(Some(TIMEOUT)).unwrap();
    assert_eq!(
        read_local_packet(&mut peer1).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );

    let deadline = Instant::now() + TIMEOUT;
    let session = loop {
        if let Some(session) = runtime.core.sessions.active(ID).unwrap() {
            break session;
        }
        assert!(Instant::now() < deadline, "session never became active");
        std::thread::sleep(Duration::from_millis(5));
    };

    // Disconnect the client, prime OutputQueue (64 KiB limit) with 60 KiB so
    // accept_output turns false, then stage >= 1 complete 5 KiB packet in the
    // socket buffer so even on terminal HUP the bridge hits QueuePushError::Full
    // and remains parked waiting on wake (3600 s timeout).
    drop(client);
    while session.connection_state().unwrap().0 {
        assert!(Instant::now() < deadline, "client drop was not noticed");
        std::thread::sleep(Duration::from_millis(5));
    }
    let prime_frame = encode_local_packet(&Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        TerminalBuffer {
            buffer: Some(vec![b'p'; 60 * 1024]),
            is_stderr: None,
        }
        .encode_to_vec(),
    ))
    .unwrap();
    let flood_frame = encode_local_packet(&Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        TerminalBuffer {
            buffer: Some(vec![b'z'; 5 * 1024]),
            is_stderr: None,
        }
        .encode_to_vec(),
    ))
    .unwrap();
    peer1.set_nonblocking(true).unwrap();
    let mut offset = 0usize;
    while offset < prime_frame.len() {
        assert!(Instant::now() < deadline, "timed out priming output queue");
        match peer1.write(&prime_frame[offset..]) {
            Ok(0) => panic!("peer1 returned write zero"),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("unexpected peer1 prime write error: {error}"),
        }
    }
    while session.can_buffer_write(32 * 1024).unwrap() {
        assert!(Instant::now() < deadline, "flow queue never filled");
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut offset = 0usize;
    let mut frames_written = 0usize;
    let mut stalled_polls = 0usize;
    loop {
        assert!(Instant::now() < deadline, "peer1 never hit backpressure");
        match peer1.write(&flood_frame[offset..]) {
            Ok(0) => panic!("peer1 returned write zero"),
            Ok(count) => {
                stalled_polls = 0;
                offset += count;
                if offset == flood_frame.len() {
                    offset = 0;
                    frames_written += 1;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if frames_written >= 1 {
                    stalled_polls += 1;
                    if stalled_polls >= 3 {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("unexpected peer1 flood write error: {error}"),
        }
    }

    let weak_old = std::sync::Arc::downgrade(&session);
    drop(session);

    // Close G1 and supersede it with G2 in the registry without delivering
    // LifecycleEvent::TerminalDisconnected(G1), leaving G1's Active slot in
    // SessionTable while S1 remains parked in backpressure.
    peer1.shutdown(Shutdown::Both).unwrap();
    drop(peer1);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        weak_old.upgrade().is_some(),
        "S1 unexpectedly exited on HUP before supersession claim"
    );

    let (server2, mut peer2) = UnixStream::pair().unwrap();
    let registered2 = runtime
        .core
        .registry
        .register(
            make_user_info(),
            server2,
            crate::registry_validation::PeerIdentity::Unix { uid, gid },
        )
        .unwrap();
    assert!(registered2.superseded.is_some());
    assert!(weak_old.upgrade().is_some());

    // A client arriving during this window hits SessionClaim::New { replaced: Some(S1) }
    // in runtime_handler::handle and rolls back, shutting down S1 immediately.
    let mut raced = TcpStream::connect(address).unwrap();
    raced.set_read_timeout(Some(TIMEOUT)).unwrap();
    raced.set_write_timeout(Some(TIMEOUT)).unwrap();
    write_proto(&mut raced, &client_request(ID)).unwrap();
    let mut byte = [0u8; 1];
    let _ = raced.read(&mut byte);

    let deadline = Instant::now() + TIMEOUT;
    while weak_old.upgrade().is_some() {
        assert!(
            Instant::now() < deadline,
            "replaced session S1 leaked instead of shutting down on SessionClaim::New"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // The subsequent fresh client connects cleanly to G2.
    let (stream2, response2) = handshake(address);
    assert_eq!(response2.status, Some(ConnectStatus::NewClient as i32));
    let mut client2 = Connection::new_client(stream2, &passkey_to_key(KEY).unwrap());
    client2.write_packet(253, &payload.encode_to_vec()).unwrap();
    assert_eq!(
        InitialResponse::decode(client2.read_packet().unwrap().payload())
            .unwrap()
            .error,
        None
    );
    peer2.set_read_timeout(Some(TIMEOUT)).unwrap();
    assert_eq!(
        read_local_packet(&mut peer2).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );
    drop(client2);
    drop(peer2);
    runtime.shutdown().unwrap();
}
