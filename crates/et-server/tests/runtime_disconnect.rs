#![forbid(unsafe_code)]

mod runtime_support;
mod support;

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use et_core::keys::passkey_to_key;
use et_core::packet::Packet;
use et_core::proto::{ConnectStatus, FlowControlMode, TerminalBuffer, TerminalPacketType};
use et_net::local_packet::{
    encode_local_packet, read_local_packet, status_packet, write_local_packet, STARTUP_STATUS,
};
use et_server::SessionState;
use prost::Message;
use runtime_support::{
    default_payload, initialize, read_upstream, TestRuntime, ID_A, KEY_A, TIMEOUT,
};

fn assert_prompt_eof_or_reset(stream: &mut std::net::TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            panic!("terminal disconnect left initialization socket open: {error}")
        }
        Ok(read) => panic!("received {read} unexpected bytes after terminal disconnect"),
        Err(error) => panic!("unexpected read error after terminal disconnect: {error}"),
    }
}

#[test]
fn terminal_eof_removes_active_session_and_allows_fresh_registration() {
    let mut server = TestRuntime::start();
    let terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let (mut active_client, initial) = initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();

    drop(terminal);
    server.handle.wait_disconnected(ID_A, TIMEOUT).unwrap();
    assert_eq!(server.handle.session_state(ID_A).unwrap(), None);
    assert!(active_client.read_packet().is_err());

    let (_stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::InvalidKey as i32));

    let _fresh_terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let (_fresh_client, initial) = initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server.runtime.shutdown().unwrap();
}

#[test]
fn terminal_eof_preserves_returning_recovery_after_permit_acquisition() {
    let mut server = TestRuntime::start();
    let terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let (mut active_client, initial) = initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();

    let (returning, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    drop(terminal);
    server.handle.wait_disconnected(ID_A, TIMEOUT).unwrap();
    active_client.recover(returning).unwrap();
    server.runtime.shutdown().unwrap();
}

#[test]
fn terminal_eof_interrupts_an_unauthenticated_initialization() {
    let server = TestRuntime::start();
    let terminal = server.register(ID_A, KEY_A);
    let (mut starting_client, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    assert_eq!(server.handle.session_state(ID_A).unwrap(), None);

    drop(terminal);
    server.handle.wait_disconnected(ID_A, TIMEOUT).unwrap();
    assert_prompt_eof_or_reset(&mut starting_client);

    let mut runtime = server.runtime;
    let (shutdown_tx, shutdown_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = shutdown_tx.send(runtime.shutdown());
    });
    shutdown_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("pre-auth handler and permit were not released promptly")
        .unwrap();
}

#[test]
fn superseded_registration_under_output_backpressure_exits_old_bridge_and_accepts_new_client() {
    // EternalTerminal #942: when a terminal with a full output queue and
    // disconnected client dies and is superseded by a new registration for the
    // same id and credentials, the old bridge must exit promptly (not wait for
    // the 1-hour disconnect timeout) and the new registration must serve cleanly.
    let mut server = TestRuntime::start_with_disconnect_timeout(3600);
    let mut terminal_old = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let mut payload = default_payload();
    payload.flowcontrol = Some(FlowControlMode::Backpressure as i32);
    let (active_client, initial) = initialize(stream, &key, payload.clone());
    assert_eq!(initial.error, None);
    assert_eq!(
        read_local_packet(&mut terminal_old).unwrap().header(),
        TerminalPacketType::TerminalInit as u8
    );
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();

    // Disconnect the client and let the bridge observe EOF so subsequent
    // terminal output stages in OutputQueue rather than the TCP send buffer.
    drop(active_client);
    std::thread::sleep(Duration::from_millis(50));
    terminal_old.set_nonblocking(true).unwrap();

    // First write a 60 KiB packet so OutputQueue (64 KiB limit) has < 5 KiB
    // remaining and accept_output drops to false. Then flood 5 KiB packets
    // until sustained WouldBlock so unread complete packets remain buffered in
    // the local socket on both Linux and macOS.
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
            buffer: Some(vec![b'a'; 5 * 1024]),
            is_stderr: None,
        }
        .encode_to_vec(),
    ))
    .unwrap();
    let fill_deadline = Instant::now() + TIMEOUT;
    let mut offset = 0usize;
    while offset < prime_frame.len() {
        assert!(
            Instant::now() < fill_deadline,
            "timed out priming old terminal output queue"
        );
        match terminal_old.write(&prime_frame[offset..]) {
            Ok(0) => panic!("old terminal socket returned write zero"),
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("unexpected terminal prime write error: {error}"),
        }
    }
    let mut offset = 0usize;
    let mut frames_written = 0usize;
    let mut stalled_polls = 0usize;
    loop {
        assert!(
            Instant::now() < fill_deadline,
            "old terminal never hit backpressure"
        );
        match terminal_old.write(&flood_frame[offset..]) {
            Ok(0) => panic!("old terminal socket returned write zero"),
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
                std::thread::sleep(Duration::from_millis(30));
            }
            Err(error) => panic!("unexpected terminal flood write error: {error}"),
        }
    }

    // Drop the dead terminal and immediately re-register the same id and key.
    // Request REGISTRATION_STATUS (startup_ack = true) so register_with_capability
    // returns only after the router has installed the superseding registration.
    drop(terminal_old);
    let mut terminal_new = server.register_with_capability(ID_A, KEY_A, true);
    terminal_new.set_read_timeout(Some(TIMEOUT)).unwrap();

    // The superseded bridge must exit and its handler thread must be reaped
    // promptly without waiting on the 3600 s timeout or any new TCP accept.
    let deadline = Instant::now() + TIMEOUT;
    while server.handle.handler_thread_count().unwrap() != 0 {
        assert!(
            Instant::now() < deadline,
            "superseded backpressured bridge did not exit promptly (handlers={})",
            server.handle.handler_thread_count().unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // A new client connects to the superseding terminal and exchanges traffic.
    let (stream2, response2) = server.handshake(ID_A);
    assert_eq!(response2.status, Some(ConnectStatus::NewClient as i32));
    let ack_thread = std::thread::spawn(move || {
        assert_eq!(
            read_local_packet(&mut terminal_new).unwrap().header(),
            TerminalPacketType::TerminalInit as u8
        );
        write_local_packet(&mut terminal_new, &status_packet(STARTUP_STATUS, Ok(()))).unwrap();
        terminal_new
    });
    let (mut client2, initial2) = initialize(stream2, &key, payload);
    assert_eq!(initial2.error, None);
    let mut terminal_new = ack_thread.join().unwrap();

    let to_term = TerminalBuffer {
        buffer: Some(b"hello-superseded".to_vec()),
        is_stderr: None,
    };
    client2
        .write_packet(
            TerminalPacketType::TerminalBuffer as u8,
            &to_term.encode_to_vec(),
        )
        .unwrap();
    let relayed = read_upstream(&mut terminal_new).unwrap();
    assert_eq!(relayed.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(TerminalBuffer::decode(relayed.payload()).unwrap(), to_term);

    let from_term = TerminalBuffer {
        buffer: Some(b"reply-from-new".to_vec()),
        is_stderr: None,
    };
    write_local_packet(
        &mut terminal_new,
        &Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            from_term.encode_to_vec(),
        ),
    )
    .unwrap();
    let received = client2.read_packet().unwrap();
    assert_eq!(received.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(
        TerminalBuffer::decode(received.payload()).unwrap(),
        from_term
    );

    drop(client2);
    drop(terminal_new);
    server.runtime.shutdown().unwrap();
}

#[test]
fn idle_handler_threads_are_reaped_on_terminal_disconnect() {
    // EternalTerminal #946: finished session handler threads must be joined on
    // disconnect / exit while the server stays idle, without waiting for the
    // next TCP accept.
    let mut server = TestRuntime::start();
    let mut terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let (mut client, initial) = initialize(stream, &key, default_payload());
    assert_eq!(initial.error, None);
    read_local_packet(&mut terminal).unwrap();
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, TIMEOUT)
        .unwrap();

    // Perform a returning reconnect and a rejected probe so multiple handler
    // threads are spawned before disconnect.
    let (returning, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    client.recover(returning).unwrap();
    let (_rejected, response) = server.handshake("unknownclient001");
    assert_eq!(response.status, Some(ConnectStatus::InvalidKey as i32));
    assert!(server.handle.handler_thread_count().unwrap() >= 1);

    // End the session without accepting any further TCP connections.
    drop(client);
    drop(terminal);
    server.handle.wait_disconnected(ID_A, TIMEOUT).unwrap();

    let deadline = Instant::now() + TIMEOUT;
    while server.handle.handler_thread_count().unwrap() != 0 {
        assert!(
            Instant::now() < deadline,
            "idle server leaked {} handler thread(s) after terminal disconnect",
            server.handle.handler_thread_count().unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    server.runtime.shutdown().unwrap();
}
