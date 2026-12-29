#![cfg(test)]

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use et_core::proto::FlowControlMode;
use et_net::connection::{ConnError, Connection, WritePacketError};
use prost::Message;

#[cfg(unix)]
use super::OutputPump;
use super::{
    session_flow::{FlowControl, FlowWriteResult},
    ActiveSession, SessionError, SessionWriteError,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(3);

#[test]
fn stalled_live_writer_releases_connection_lock_but_retains_write_serialization() {
    use et_core::packet::Packet;
    use std::time::Instant;

    let (mut server, mut client) = connection_pair();
    server.minimize_output_buffering().unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(ActiveSession::new(server, &terminal, None).unwrap());
    let packet = Packet::new(46, vec![0x93; 4 * 1024 * 1024]);
    let (reached_tx, reached_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    *session.prepared_write_hook.lock().unwrap() = Some((reached_tx, release_rx));
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let writing = Arc::clone(&session);
    let expected = packet.clone();
    let worker = thread::spawn(move || {
        let result = super::session_flow::writer::write_packet(
            &writing,
            &FlowControl::new_default(),
            &packet,
        );
        done_tx.send(result).unwrap();
    });
    // Encryption is setup, not the live-write wait measured below.
    reached_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    release_tx.send(()).unwrap();

    // The peer never drains the large frame until its reverse-direction
    // packet is read. Holding connection during send deadlocks this exchange.
    client.write_packet(47, b"read-before-drain").unwrap();
    let started = Instant::now();
    let incoming = loop {
        if let Some(packet) = session.try_read_packet().unwrap() {
            break packet;
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(incoming, Packet::new(47, b"read-before-drain"));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(done_rx.try_recv().is_err());
    // Recovery installation and later writers use this same guard; they
    // cannot replace the transport under a still-running prepared write.
    assert!(session.write_serial.try_lock().is_err());
    assert_eq!(session.connection.lock().unwrap().writer_sequence(), 1);

    assert_eq!(client.read_packet().unwrap(), expected);
    assert!(matches!(
        done_rx.recv_timeout(TEST_TIMEOUT).unwrap(),
        (FlowWriteResult::Delivered, true)
    ));
    worker.join().unwrap();
    session.send_packet(48, b"after-drain").unwrap();
    assert_eq!(
        client.read_packet().unwrap(),
        Packet::new(48, b"after-drain")
    );
    assert_eq!(client.reader_sequence(), 2);
}

#[test]
fn exit_status_waits_for_queued_and_in_flight_output() {
    use et_core::packet::Packet;
    use et_core::proto::{TerminalBuffer, TerminalExitStatus, TerminalPacketType};

    for flow in [
        FlowControl::new_default(),
        FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure),
        FlowControl::new(et_core::flow_control::FlowControlMode::Discard),
    ] {
        let output = |bytes: &[u8]| {
            Packet::new(
                TerminalPacketType::TerminalBuffer as u8,
                TerminalBuffer {
                    buffer: Some(bytes.to_vec()),
                    is_stderr: None,
                }
                .encode_to_vec(),
            )
        };
        let first = output(b"first\n");
        let last = output(b"last\n");
        let status = Packet::new(
            TerminalPacketType::TerminalExitStatus as u8,
            TerminalExitStatus { exitcode: Some(0) }.encode_to_vec(),
        );
        // `last` is queued while `first` is in flight, so the two are not
        // merged into one terminal packet.
        flow.enqueue(first.clone()).unwrap();
        let in_flight = flow.next_packet().unwrap();
        assert_eq!(in_flight, first);
        flow.enqueue(last.clone()).unwrap();
        let mut taken = Some(in_flight);
        for expected in [first, last] {
            assert!(matches!(
                flow.enqueue(status.clone()),
                Err(SessionError::Connection(ConnError::Backpressure))
            ));
            let packet = match taken.take() {
                Some(packet) => packet,
                None => flow.next_packet().unwrap(),
            };
            assert_eq!(packet, expected);
            // Even with an empty queue, the in-flight final frame still
            // precedes status; an early status would truncate client output.
            assert!(matches!(
                flow.enqueue(status.clone()),
                Err(SessionError::Connection(ConnError::Backpressure))
            ));
            assert!(flow.complete(packet, &FlowWriteResult::Delivered, true));
        }
        flow.enqueue(status.clone()).unwrap();
        assert_eq!(flow.next_packet().unwrap(), status);
    }
}

#[cfg(unix)]
#[test]
fn final_in_flight_completion_wakes_bridge_after_control_capacity_reopens() {
    // Given: a bounded control lane whose only packet is still partly on the
    // wire. It owns its capacity, so the bridge's next packet is refused.
    let (server, client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(
            server,
            &terminal,
            Some(FlowControlMode::Backpressure as i32),
        )
        .unwrap(),
    );
    session
        .connection
        .lock()
        .unwrap()
        .shrink_transport_window_for_tests(4 * 1024)
        .unwrap();
    session.start_output();
    let mut output = OutputPump::new(&session);
    session.send_packet_owned(7, &vec![3; 60 * 1024]).unwrap();
    assert!(
        output.run(true).deadline.is_some(),
        "the frame must wait for transport room"
    );
    assert!(matches!(
        session.send_packet_owned(7, &vec![4; 16 * 1024]),
        Err(SessionWriteError::BeforeReplay(SessionError::Connection(
            ConnError::Backpressure
        )))
    ));

    // When: that final frame completes; no later queue pop or inbound
    // network traffic follows to wake the session loop.
    let (stream, _) = session.try_clone_stream().unwrap();
    let reader = thread::spawn(move || {
        let mut client = client;
        client.read_packet().unwrap()
    });
    let outcome = output.run_until_idle(&stream);

    // Then: the loop learns the refused lane reopened from its own write.
    assert!(
        outcome.wake,
        "final control completion stranded the bridge's retained packet"
    );
    assert_eq!(reader.join().unwrap().payload(), vec![3; 60 * 1024]);
}

#[cfg(unix)]
#[test]
fn terminal_output_waits_for_a_client_that_acknowledges_by_volume() {
    use et_core::keepalive::{ACK_INTERVAL_BYTES, ACK_PAYLOAD_LEN};
    use et_core::output_window::MIN_PIPE_BYTES;
    use et_core::packet::{encode_terminal_buffer, Packet};
    use et_core::proto::TerminalPacketType;

    let window = ACK_INTERVAL_BYTES as u64 + MIN_PIPE_BYTES;
    let keepalive = TerminalPacketType::KeepAlive as u8;
    let (server, mut client) = bounded_connection_pair();
    client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = ActiveSession::new(server, &terminal, None).unwrap();
    session.start_output();
    let mut output = OutputPump::new(&session);
    let flood = Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        encode_terminal_buffer(
            &[b"y".repeat(63), b"\n".to_vec()].concat().repeat(128),
            false,
        ),
    );

    // Given: a client that announced it acknowledges, read the server's
    // acknowledgement, then read two windows of output while acknowledging
    // only the first packet, as a volume-acknowledging client does when its
    // console falls behind.
    let echo = session.keepalive_echo(Some(0)).unwrap();
    assert_eq!(echo.len(), ACK_PAYLOAD_LEN);
    session.send_packet(keepalive, &echo).unwrap();
    output.run(true);
    assert_eq!(client.read_packet().unwrap().header(), keepalive);
    let first_read = client.reader_sequence();
    for round in 0.. {
        assert!(round < 1000, "the transport must take two windows");
        if unacknowledged(&session) >= 2 * window {
            break;
        }
        flood_until_held(&session, &mut output, &flood);
        drain(&mut client);
    }
    session.acknowledge_delivery(first_read).unwrap();
    // A frame the loop above had already started may still finish: smaller
    // socket buffers (macOS) leave its tail in the server's send queue. Let
    // whatever is in flight land before measuring what the window holds.
    for settle in 0.. {
        assert!(settle < 16, "output never settled behind the window");
        flood_until_held(&session, &mut output, &flood);
        if drain(&mut client) == 0 {
            break;
        }
    }

    // When: the terminal keeps producing and the client keeps reading
    // without acknowledging more.
    let held = unacknowledged(&session);
    for _ in 0..8 {
        flood_until_held(&session, &mut output, &flood);
        // Then: no more terminal output reaches the client.
        assert_eq!(drain(&mut client), 0);
    }
    assert_eq!(unacknowledged(&session), held);
    // Control packets (keep-alive echoes, forwarding) still go out.
    session.send_packet(keepalive, &[]).unwrap();
    output.run(true);
    assert_eq!(client.read_packet().unwrap().header(), keepalive);

    // When: the client acknowledges everything it read, then keeps reading
    // without acknowledging.
    session
        .acknowledge_delivery(client.reader_sequence())
        .unwrap();
    let mut released = 0;
    for _ in 0..64 {
        flood_until_held(&session, &mut output, &flood);
        released += drain(&mut client);
    }
    // Then: output resumes and stops again one window later.
    assert!(released > 0);
    let outstanding = unacknowledged(&session);
    // Queued output merges into packets of up to 16 KiB.
    let packet = 17 * 1024;
    assert!(
        (window..window + packet).contains(&outstanding),
        "{outstanding} bytes unacknowledged"
    );

    // And: output the window holds back is still queued, so an interrupt
    // drops it.
    client
        .write_packet(
            TerminalPacketType::TerminalBuffer as u8,
            &encode_terminal_buffer(b"\x03", false),
        )
        .unwrap();
    let deadline = std::time::Instant::now() + TEST_TIMEOUT;
    while session.try_read_packet().unwrap().is_none() {
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    assert!(session.take_interrupt_drain().unwrap());
}

/// Payload bytes the session wrote that its client has not acknowledged.
#[cfg(unix)]
fn unacknowledged(session: &ActiveSession) -> u64 {
    let connection = session.connection.lock().unwrap();
    let (acknowledged, wire) = connection.delivery_backlog().unwrap();
    et_core::output_window::unacknowledged_payload(acknowledged, wire, connection.writer_sequence())
}

/// Queue `flood` and pump until output waits for transport room or for an
/// acknowledgement.
#[cfg(unix)]
fn flood_until_held(
    session: &ActiveSession,
    output: &mut OutputPump<'_>,
    flood: &et_core::packet::Packet,
) {
    for _ in 0..256 {
        if session
            .can_buffer_write(flood.payload().len() as i64)
            .unwrap()
        {
            session
                .send_packet(flood.header(), flood.payload())
                .unwrap();
        }
        let outcome = output.run(true);
        if outcome.deadline.is_some() || outcome.window_release.is_some() {
            return;
        }
    }
    panic!("output never waited");
}

/// Read every packet the client has received; how many there were.
#[cfg(unix)]
fn drain(client: &mut Connection) -> usize {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};

    let stream = client.try_clone_stream().unwrap();
    let mut packets = 0;
    loop {
        while client.try_read_packet().unwrap().is_some() {
            packets += 1;
        }
        let mut descriptors = [PollFd::new(&stream, PollFlags::IN)];
        let timeout = Timespec::try_from(Duration::from_millis(20)).unwrap();
        if poll(&mut descriptors, Some(&timeout)).unwrap() == 0 {
            return packets;
        }
    }
}

/// [`connection_pair`] with fixed 64 KiB socket buffers on the output path.
/// Loopback autotuning otherwise grows them to megabytes on a loaded host,
/// so "pump until the transport is full" could take more floods than a
/// helper allows, and the transport stopped being the bound under test.
/// The client side is the accepted socket so its receive buffer is fixed
/// before the window is negotiated.
#[cfg(unix)]
fn bounded_connection_pair() -> (Connection, Connection) {
    use rustix::net::sockopt::{set_socket_recv_buffer_size, set_socket_send_buffer_size};

    const BUFFER: usize = 64 * 1024;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    set_socket_recv_buffer_size(&listener, BUFFER).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || TcpStream::connect(address).unwrap());
    let (client, _) = listener.accept().unwrap();
    let server = server.join().unwrap();
    set_socket_send_buffer_size(&server, BUFFER).unwrap();
    let key = [7u8; 32];
    (
        Connection::new_server(server, &key),
        Connection::new_client(client, &key),
    )
}

fn connection_pair() -> (Connection, Connection) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let client = thread::spawn(move || TcpStream::connect(address).unwrap());
    let (server, _) = listener.accept().unwrap();
    let client = client.join().unwrap();
    let key = [7u8; 32];
    (
        Connection::new_server(server, &key),
        Connection::new_client(client, &key),
    )
}

#[test]
fn default_none_preserves_write_ownership_for_exact_once_retry() {
    let (server, mut client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = ActiveSession::new(server, &terminal, None).unwrap();
    let mut writes = 0;

    let error = session
        .send_packet_owned_with(46, b"exactly-once", |_, _, _| {
            writes += 1;
            Err(WritePacketError::BeforeReplay(ConnError::Io(
                std::io::Error::other("injected clone failure"),
            )))
        })
        .unwrap_err();
    assert!(matches!(error, SessionWriteError::BeforeReplay(_)));
    assert_eq!(writes, 1);

    session.send_packet_owned(46, b"exactly-once").unwrap();
    let packet = client.read_packet().unwrap();
    assert_eq!(
        (packet.header(), packet.payload()),
        (46, b"exactly-once".as_slice())
    );

    let error = session
        .send_packet_owned_with(47, b"replay-owned", |_, _, _| {
            writes += 1;
            Err(WritePacketError::ReplayOwned(ConnError::Io(
                std::io::Error::other("injected post-admission failure"),
            )))
        })
        .unwrap_err();
    assert!(matches!(error, SessionWriteError::ReplayOwned(_)));
    assert_eq!(writes, 2);
}

#[test]
fn graceful_hup_drains_and_joins_a_deliberately_blocked_writer() {
    for mode in [FlowControlMode::Backpressure, FlowControlMode::Discard] {
        // Given: the final packet is queued while its writer is
        // deterministically blocked before taking the connection lock.
        let (server, mut client) = connection_pair();
        let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
        let session = Arc::new(ActiveSession::new(server, &terminal, Some(mode as i32)).unwrap());
        session.start_output();
        let connection = session.connection.lock().unwrap();
        session.send_packet(47, b"final-packet").unwrap();
        let flow = session.flow_control.as_ref().unwrap();
        #[cfg(windows)]
        flow.wait_in_flight();

        // When: terminal HUP requests graceful completion while the write is blocked.
        let (finished_tx, finished_rx) = mpsc::sync_channel(0);
        let finishing = Arc::clone(&session);
        let worker = thread::spawn(move || finished_tx.send(finishing.finish_terminal()).unwrap());
        flow.wait_for_stop(true);
        drop(connection);

        // Then: the retained packet arrives before the joined writer permits half-close.
        assert!(finished_rx.recv_timeout(TEST_TIMEOUT).unwrap().is_ok());
        worker.join().unwrap();
        let packet = client.read_packet().unwrap();
        assert_eq!(
            (packet.header(), packet.payload()),
            (47, b"final-packet".as_slice())
        );
    }
}

// Windows only: there a writer thread owns output and `finish_terminal` joins it.
#[cfg(windows)]
#[test]
fn terminal_finish_fails_and_joins_after_unrecoverable_before_replay() {
    let (server, mut client) = connection_pair();
    client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(
            server,
            &terminal,
            Some(FlowControlMode::Backpressure as i32),
        )
        .unwrap(),
    );
    let flow = Arc::clone(session.flow_control.as_ref().unwrap());
    flow.enqueue(et_core::packet::Packet::new(55, b"retained".as_slice()))
        .unwrap();
    let (attempt_tx, attempt_rx) = mpsc::sync_channel(0);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let worker_session = Arc::clone(&session);
    let worker_flow = Arc::clone(&flow);
    let handle = thread::spawn(move || {
        while let Some(packet) = worker_flow.next_packet() {
            attempt_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            let (result, connected) = super::session_flow::writer::write_packet_with(
                &worker_session,
                &worker_flow,
                &packet,
                |connection, packet| {
                    connection.prepare_write_packet_with(packet.header(), packet.payload(), |_| {
                        Err(std::io::Error::other("injected clone failure"))
                    })
                },
            );
            if !worker_flow.complete(packet, &result, connected) {
                break;
            }
        }
    });
    *session.flow_writer.lock().unwrap() = Some(handle);
    attempt_rx.recv().unwrap();

    let (finished_tx, finished_rx) = mpsc::sync_channel(0);
    let finishing = Arc::clone(&session);
    let finisher = thread::spawn(move || finished_tx.send(finishing.finish_terminal()).unwrap());
    flow.wait_for_stop(true);
    release_tx.send(()).unwrap();

    let error = finished_rx.recv_timeout(TEST_TIMEOUT).unwrap().unwrap_err();
    assert!(matches!(error, SessionError::Connection(ConnError::Io(_))));
    finisher.join().unwrap();
    assert!(attempt_rx.try_recv().is_err());
    assert!(session.flow_writer.lock().unwrap().is_none());
    assert!(client.read_packet().is_err());
}

#[cfg(unix)]
#[test]
fn graceful_finish_fails_when_final_output_only_reaches_replay() {
    // Given: the final packet is queued and its transport has dropped, but
    // the flow queue has not observed the disconnect yet.
    let (server, mut client) = connection_pair();
    client
        .set_io_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(
            server,
            &terminal,
            Some(FlowControlMode::Backpressure as i32),
        )
        .unwrap(),
    );
    session.start_output();
    session.send_packet(58, b"replay-only").unwrap();
    session.connection.lock().unwrap().disconnect();

    // When: terminal EOF drains the queue on the finishing thread.
    let error = session.finish_terminal().unwrap_err();

    // Then: the frame only reached replay, so completion is a typed failure
    // and the client sees no output.
    assert!(matches!(error, SessionError::Connection(ConnError::Io(_))));
    assert!(client.read_packet().is_err());
}

// Windows only: there a writer thread owns output and `shutdown` joins it.
#[cfg(windows)]
#[test]
fn hard_shutdown_wakes_and_joins_a_deliberately_blocked_writer() {
    // Given: a writer blocked after taking ownership of a queued packet.
    let (server, _client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(server, &terminal, Some(FlowControlMode::Discard as i32)).unwrap(),
    );
    session.start_output();
    let connection = session.connection.lock().unwrap();
    session.send_packet(48, b"discardable").unwrap();
    let flow = session.flow_control.as_ref().unwrap();
    flow.wait_in_flight();

    // When: hard shutdown is requested and wakes the worker.
    let (finished_tx, finished_rx) = mpsc::sync_channel(0);
    let stopping = Arc::clone(&session);
    let worker = thread::spawn(move || finished_tx.send(stopping.shutdown()).unwrap());
    flow.wait_for_stop(false);
    drop(connection);

    // Then: shutdown returns only after the writer has joined.
    assert!(finished_rx.recv_timeout(TEST_TIMEOUT).unwrap().is_ok());
    worker.join().unwrap();
}

#[test]
fn before_replay_failure_waits_for_resume_then_delivers_once() {
    // Given: the flow writer owns one packet and socket cloning fails before replay admission.
    let (server, _client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = ActiveSession::new(
        server,
        &terminal,
        Some(FlowControlMode::Backpressure as i32),
    )
    .unwrap();
    let flow = session.flow_control.as_ref().unwrap();
    flow.enqueue(et_core::packet::Packet::new(40, b"clone-retry".as_slice()))
        .unwrap();
    let packet = flow.next_packet().unwrap();

    // When: preparation injects a clone failure, then normal preparation retries it.
    let (failed, connected) = super::session_flow::writer::write_packet_with(
        &session,
        flow,
        &packet,
        |connection, packet| {
            connection.prepare_write_packet_with(packet.header(), packet.payload(), |_| {
                Err(std::io::Error::other("injected clone failure"))
            })
        },
    );
    assert!(matches!(failed, FlowWriteResult::BeforeReplay(_)));
    assert!(!connected);
    assert!(!session.connection.lock().unwrap().connected());
    assert!(flow.complete(packet, &failed, connected));
    let (restored_tx, restored_rx) = mpsc::sync_channel(0);
    let flow_waiter = Arc::clone(session.flow_control.as_ref().unwrap());
    let waiting = thread::spawn(move || restored_tx.send(flow_waiter.next_packet()).unwrap());
    assert!(restored_rx.try_recv().is_err());
    let (recovered_server, mut recovered_client) = connection_pair();
    recovered_client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    *session.connection.lock().unwrap() = recovered_server;
    flow.resume(true);
    let restored = restored_rx.recv_timeout(TEST_TIMEOUT).unwrap().unwrap();
    waiting.join().unwrap();
    let (delivered, connected) =
        super::session_flow::writer::write_packet(&session, flow, &restored);
    assert!(flow.complete(restored, &delivered, connected));

    // Then: the restored plaintext is encrypted under one sequence and delivered once.
    let received = recovered_client.read_packet().unwrap();
    assert_eq!(
        (received.header(), received.payload()),
        (40, b"clone-retry".as_slice())
    );
    recovered_client
        .set_io_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(recovered_client.read_packet().is_err());
}

#[test]
fn non_transport_before_replay_is_fatal_instead_of_pausing_as_disconnected() {
    let (server, _client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = ActiveSession::new(
        server,
        &terminal,
        Some(FlowControlMode::Backpressure as i32),
    )
    .unwrap();
    let flow = session.flow_control.as_ref().unwrap();
    flow.enqueue(et_core::packet::Packet::new(
        53,
        b"semantic-failure".as_slice(),
    ))
    .unwrap();
    let packet = flow.next_packet().unwrap();
    let (result, connected) =
        super::session_flow::writer::write_packet_with(&session, flow, &packet, |_, _| {
            Err(WritePacketError::BeforeReplay(ConnError::Backpressure))
        });

    assert!(matches!(result, FlowWriteResult::Fatal(_)));
    assert!(connected);
    assert!(!flow.complete(packet, &result, connected));
}

#[test]
fn before_replay_waits_for_explicit_resume_while_session_is_recoverable() {
    let (server, _client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(
            server,
            &terminal,
            Some(FlowControlMode::Backpressure as i32),
        )
        .unwrap(),
    );
    let flow = Arc::clone(session.flow_control.as_ref().unwrap());
    flow.enqueue(et_core::packet::Packet::new(
        54,
        b"graceful-retry".as_slice(),
    ))
    .unwrap();
    let (attempt_tx, attempt_rx) = mpsc::sync_channel(0);
    let (result_tx, result_rx) = mpsc::sync_channel(0);
    let (completed_tx, completed_rx) = mpsc::sync_channel(0);
    let (done_tx, done_rx) = mpsc::sync_channel(0);
    let worker_session = Arc::clone(&session);
    let worker_flow = Arc::clone(&flow);
    let worker = thread::spawn(move || {
        let mut attempt = 0;
        while let Some(packet) = worker_flow.next_packet() {
            attempt += 1;
            attempt_tx.send(attempt).unwrap();
            let fail = result_rx.recv().unwrap();
            let (result, connected) = match (attempt, fail) {
                (1, true) => super::session_flow::writer::write_packet_with(
                    &worker_session,
                    &worker_flow,
                    &packet,
                    |connection, packet| {
                        connection.prepare_write_packet_with(
                            packet.header(),
                            packet.payload(),
                            |_| Err(std::io::Error::other("persistent clone failure")),
                        )
                    },
                ),
                (_, true) => (
                    FlowWriteResult::BeforeReplay(SessionError::Connection(ConnError::Io(
                        std::io::Error::other("persistent clone failure"),
                    ))),
                    false,
                ),
                (_, false) => (FlowWriteResult::Delivered, true),
            };
            if !worker_flow.complete(packet, &result, connected) {
                break;
            }
            completed_tx.send(attempt).unwrap();
        }
        done_tx.send(()).unwrap();
    });

    assert_eq!(attempt_rx.recv().unwrap(), 1);
    result_tx.send(true).unwrap();
    assert_eq!(completed_rx.recv().unwrap(), 1);
    assert!(!session.connection.lock().unwrap().connected());
    assert!(attempt_rx.try_recv().is_err());
    assert!(done_rx.try_recv().is_err());

    flow.resume(true);
    assert_eq!(attempt_rx.recv().unwrap(), 2);
    result_tx.send(true).unwrap();
    assert_eq!(completed_rx.recv().unwrap(), 2);
    assert!(attempt_rx.try_recv().is_err());
    assert!(done_rx.try_recv().is_err());

    // Installing/authorizing a usable transport and resuming permits exactly
    // one final delivery, after which graceful join can complete.
    flow.resume(true);
    assert_eq!(attempt_rx.recv().unwrap(), 3);
    result_tx.send(false).unwrap();
    assert_eq!(completed_rx.recv().unwrap(), 3);
    flow.stop_gracefully();
    done_rx.recv().unwrap();
    worker.join().unwrap();
}

#[test]
fn disconnected_recovery_pause_transfers_graceful_output_to_candidate() {
    // Given: the old transport is disconnected before recovery pauses the writer.
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    flow.disconnected();
    flow.pause().unwrap();
    flow.enqueue(et_core::packet::Packet::new(55, b"candidate".as_slice()))
        .unwrap();

    // When: terminal EOF requests graceful completion and recovery installs a candidate.
    flow.stop_gracefully();
    flow.resume(true);

    // Then: the candidate owns and drains the final packet exactly once.
    let packet = flow.next_packet().unwrap();
    assert_eq!(
        (packet.header(), packet.payload()),
        (55, b"candidate".as_slice())
    );
    assert!(flow.complete(packet, &FlowWriteResult::Delivered, true));
    assert!(flow.next_packet().is_none());
    assert!(!flow.unrecoverable());
}

#[test]
fn buffered_only_admission_cannot_complete_graceful_session() {
    // Given: graceful completion owns one final packet.
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    flow.enqueue(et_core::packet::Packet::new(
        57,
        b"buffered-only".as_slice(),
    ))
    .unwrap();
    flow.stop_gracefully();
    let packet = flow.next_packet().unwrap();

    // When: replay admits it but no live transport receives it.
    assert!(!flow.complete(packet, &FlowWriteResult::Delivered, false));

    // Then: removing the session is a typed failure, not false delivery.
    assert!(flow.unrecoverable());
}

#[test]
fn disconnected_recovery_pause_fails_gracefully_when_candidate_fails() {
    // Given: graceful EOF is waiting on a candidate for a disconnected transport.
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    flow.disconnected();
    flow.pause().unwrap();
    flow.enqueue(et_core::packet::Packet::new(56, b"undelivered".as_slice()))
        .unwrap();
    flow.stop_gracefully();

    // When: candidate recovery fails and resumes without a live transport.
    flow.resume(false);

    // Then: completion is bounded and reported as unrecoverable.
    assert!(flow.next_packet().is_none());
    assert!(flow.unrecoverable());
}

#[test]
fn live_send_reset_disconnects_without_requeueing_replay_owned_packet() {
    // Given: one in-flight packet followed by queued output.
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    flow.enqueue(et_core::packet::Packet::new(41, b"in-flight".as_slice()))
        .unwrap();
    flow.enqueue(et_core::packet::Packet::new(42, b"queued".as_slice()))
        .unwrap();
    let in_flight = flow.next_packet().unwrap();

    // When: the live socket resets after replay accepted the packet.
    let error = FlowWriteResult::ReplayOwned(SessionError::Connection(
        et_net::connection::ConnError::Io(std::io::ErrorKind::ConnectionReset.into()),
    ));
    assert!(flow.complete(in_flight, &error, false));
    flow.resume(true);

    // Then: recovery sends only the still-queued packet; replay owns the first.
    let queued = flow.next_packet().unwrap();
    assert_eq!(
        (queued.header(), queued.payload()),
        (42, b"queued".as_slice())
    );
}

#[test]
fn live_send_reset_recovers_replay_then_sends_queued_and_subsequent_once() {
    // Given: replay has accepted one packet when its live socket resets, with
    // another packet still reserved in the flow queue.
    let (mut sender, mut receiver) = connection_pair();
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    flow.enqueue(et_core::packet::Packet::new(51, b"replay".as_slice()))
        .unwrap();
    flow.enqueue(et_core::packet::Packet::new(52, b"queued".as_slice()))
        .unwrap();
    let replay = flow.next_packet().unwrap();
    let prepared = sender
        .prepare_write_packet(replay.header(), replay.payload())
        .unwrap();
    drop(prepared);
    sender.disconnect();
    let reset = FlowWriteResult::ReplayOwned(SessionError::Connection(
        et_net::connection::ConnError::Io(std::io::ErrorKind::ConnectionReset.into()),
    ));
    assert!(flow.complete(replay, &reset, false));

    // When: both peers recover on a replacement socket.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let connector = thread::spawn(move || TcpStream::connect(address).unwrap());
    let (new_sender, _) = listener.accept().unwrap();
    let new_receiver = connector.join().unwrap();
    let (receiver_tx, receiver_rx) = mpsc::sync_channel(0);
    let recovering_receiver = thread::spawn(move || {
        receiver.recover(new_receiver).unwrap();
        receiver_tx.send(receiver).unwrap();
    });
    sender.recover(new_sender).unwrap();
    let mut receiver = receiver_rx.recv_timeout(TEST_TIMEOUT).unwrap();
    recovering_receiver.join().unwrap();
    flow.resume(true);

    // Then: replay delivers the failed live packet, while the still-queued
    // packet and output produced after recovery each follow exactly once.
    for (header, payload) in [(52, b"queued".as_slice()), (53, b"subsequent".as_slice())] {
        if header == 53 {
            flow.enqueue(et_core::packet::Packet::new(header, payload))
                .unwrap();
        }
        let packet = flow.next_packet().unwrap();
        sender
            .write_packet(packet.header(), packet.payload())
            .unwrap();
        assert!(flow.complete(packet, &FlowWriteResult::Delivered, sender.connected()));
    }
    for expected in [
        (51, b"replay".as_slice()),
        (52, b"queued".as_slice()),
        (53, b"subsequent".as_slice()),
    ] {
        let packet = receiver.read_packet().unwrap();
        assert_eq!((packet.header(), packet.payload()), expected);
    }
    receiver
        .set_io_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(
        receiver.read_packet().is_err(),
        "recovered output was duplicated"
    );
}

#[test]
fn recover_hold_post_admission_failure_replays_without_plaintext_duplicate() {
    // Given: post-install held plaintext is accepted by replay, then live send fails.
    let (server, mut client) = connection_pair();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = ActiveSession::new(server, &terminal, None).unwrap();
    session
        .recover_hold
        .lock()
        .unwrap()
        .push((54, b"held-once".to_vec()));
    let result = session.flush_recover_hold_with(|connection, header, payload| {
        let prepared = connection.prepare_write_packet(header, payload)?;
        drop(prepared);
        connection.disconnect();
        Err(et_net::connection::WritePacketError::ReplayOwned(
            et_net::connection::ConnError::Io(std::io::ErrorKind::ConnectionReset.into()),
        ))
    });
    assert!(result.is_err());
    assert!(session.recover_hold.lock().unwrap().is_empty());

    // When: the installed connection recovers again.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let connector = thread::spawn(move || TcpStream::connect(address).unwrap());
    let (new_server, _) = listener.accept().unwrap();
    let new_client = connector.join().unwrap();
    let (client_tx, client_rx) = mpsc::sync_channel(0);
    let recovering_client = thread::spawn(move || {
        client.recover(new_client).unwrap();
        client_tx.send(client).unwrap();
    });
    session
        .connection
        .lock()
        .unwrap()
        .recover(new_server)
        .unwrap();
    let mut client = client_rx.recv_timeout(TEST_TIMEOUT).unwrap();
    recovering_client.join().unwrap();

    // Then: replay supplies the packet exactly once; no plaintext duplicate was retained.
    let packet = client.read_packet().unwrap();
    assert_eq!(
        (packet.header(), packet.payload()),
        (54, b"held-once".as_slice())
    );
    client
        .set_io_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(client.read_packet().is_err());
}

#[test]
fn full_control_lane_rejects_nonblocking_while_discard_terminal_and_recovery_progress() {
    // Given: discard mode's lossless control lane is full.
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Discard);
    let control = et_core::packet::Packet::new(61, vec![1; 1024]);
    loop {
        match flow.enqueue(control.clone()) {
            Ok(()) => {}
            Err(SessionError::Connection(et_net::connection::ConnError::Backpressure)) => break,
            Err(error) => panic!("unexpected control admission: {error}"),
        }
    }

    // When: terminal output arrives and a recovery pause/resume completes.
    let terminal = et_core::packet::Packet::new(
        et_core::proto::TerminalPacketType::TerminalBuffer as u8,
        et_core::proto::TerminalBuffer {
            buffer: Some(b"newest".to_vec()),
            is_stderr: None,
        }
        .encode_to_vec(),
    );
    flow.enqueue(terminal).unwrap();
    flow.pause().unwrap();
    flow.resume(true);

    // Then: the bridge-facing full result was immediate and terminal remains serviceable.
    let next = flow.next_packet().unwrap();
    assert_eq!(
        next.header(),
        et_core::proto::TerminalPacketType::TerminalBuffer as u8
    );
}

#[test]
fn oversized_control_fails_permanently_without_waiting() {
    let flow = FlowControl::new(et_core::flow_control::FlowControlMode::Backpressure);
    let oversized = et_core::packet::Packet::new(62, vec![0; 64 * 1024]);

    assert!(matches!(
        flow.enqueue(oversized),
        Err(SessionError::Connection(
            et_net::connection::ConnError::PacketTooLarge
        ))
    ));
}

#[test]
fn concurrent_hard_stop_cannot_be_downgraded_to_graceful_drain() {
    // Given: a packet removed from the queue while transport preparation is blocked.
    let (server, mut client) = connection_pair();
    client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(
        ActiveSession::new(
            server,
            &terminal,
            Some(FlowControlMode::Backpressure as i32),
        )
        .unwrap(),
    );
    session.start_output();
    let connection = session.connection.lock().unwrap();
    session.send_packet(49, b"must-not-drain").unwrap();
    let flow = session.flow_control.as_ref().unwrap();
    #[cfg(windows)]
    flow.wait_in_flight();

    // When: hard shutdown wins before a concurrent terminal HUP asks for graceful stop.
    flow.stop_hard();
    flow.stop_gracefully();
    drop(connection);
    session.stop_output(true).unwrap();

    // Then: the hard-stopped writer does not drain the packet after transport unblocks.
    assert!(client.read_packet().is_err());
}

fn terminal_output(len: usize) -> et_core::packet::Packet {
    et_core::packet::Packet::new(
        et_core::proto::TerminalPacketType::TerminalBuffer as u8,
        et_core::proto::TerminalBuffer {
            buffer: Some(vec![b'x'; len]),
            is_stderr: None,
        }
        .encode_to_vec(),
    )
}

fn forwarding_data(len: usize) -> et_core::packet::Packet {
    et_core::packet::Packet::new(
        et_core::proto::TerminalPacketType::PortForwardData as u8,
        vec![7; len],
    )
}

/// Enqueues `packet` until its lane refuses it; returns how many were admitted.
fn fill_lane(flow: &FlowControl, packet: &et_core::packet::Packet) -> usize {
    let mut admitted = 0;
    loop {
        match flow.enqueue(packet.clone()) {
            Ok(()) => admitted += 1,
            Err(SessionError::Connection(ConnError::Backpressure)) => return admitted,
            Err(error) => panic!("unexpected admission: {error}"),
        }
    }
}

#[test]
fn control_lane_refusal_resumes_on_control_capacity_while_terminal_stays_full() {
    // Given: connected default buffering where both lanes refused the bridge.
    // Terminal output uses small packets and forwarding large ones, so the
    // writer's alternating completions free half the control lane long
    // before half the terminal lane.
    let flow = FlowControl::new_default();
    let terminal_admitted = fill_lane(&flow, &terminal_output(16 * 1024));
    let control_admitted = fill_lane(&flow, &forwarding_data(60 * 1024));

    // When: the writer delivers packets until it signals the bridge.
    let mut terminal_completed = 0;
    let mut control_completed = 0;
    loop {
        let packet = flow.next_packet().unwrap();
        let is_terminal =
            packet.header() == et_core::proto::TerminalPacketType::TerminalBuffer as u8;
        let (running, signal) =
            flow.complete_with_signal(packet, &FlowWriteResult::Delivered, true);
        assert!(running);
        if is_terminal {
            terminal_completed += 1;
        } else {
            control_completed += 1;
        }
        if signal {
            assert!(!is_terminal, "terminal completion signalled first");
            break;
        }
    }

    // Then: control capacity alone woke the bridge while the terminal lane
    // stayed above its resume threshold, and control resumed in a batch
    // rather than after its first freed packet.
    assert!(terminal_completed * 2 < terminal_admitted);
    assert!(control_completed * 2 >= control_admitted);
}

#[test]
fn connected_default_output_bounds_both_lanes_by_one_total() {
    // Given: connected default buffering.
    let flow = FlowControl::new_default();
    let terminal = terminal_output(16 * 1024);
    let forwarding = forwarding_data(60 * 1024);
    // The queue also charges each packet its u32 length frame.
    let cost = |packet: &et_core::packet::Packet| packet.wire_len() + std::mem::size_of::<u32>();

    // When: both lanes are filled until they refuse.
    let terminal_staged = fill_lane(&flow, &terminal) * cost(&terminal);
    let control_staged = fill_lane(&flow, &forwarding) * cost(&forwarding);

    // Then: both lanes staged output, and together stay within the total.
    assert!(terminal_staged > 0 && control_staged > 0);
    assert!(terminal_staged + control_staged <= super::session_flow::CONNECTED_OUTPUT_BYTES);
}

#[test]
fn connected_default_output_stops_terminal_reads_long_before_the_lane_is_full() {
    // Given: connected default buffering, fed the way the bridge reads the
    // terminal: only while the flow accepts another 32 KiB read.
    let flow = FlowControl::new_default();
    let chunk = terminal_output(16 * 1024);
    let cost = chunk.wire_len() + std::mem::size_of::<u32>();
    let mut staged = 0;
    while flow.can_accept_terminal(32 * 1024).unwrap() {
        flow.enqueue(chunk.clone()).unwrap();
        staged += cost;
    }

    // Then: a keystroke echo queues behind well under half the terminal lane.
    assert!(staged > 0);
    assert!(staged * 4 <= super::session_flow::CONNECTED_OUTPUT_BYTES);

    // And: the bridge is woken only once delivery drained the read-ahead to
    // half, so it refills in a batch rather than per packet.
    let mut completed = 0;
    loop {
        let packet = flow.next_packet().unwrap();
        let (running, signal) =
            flow.complete_with_signal(packet, &FlowWriteResult::Delivered, true);
        assert!(running);
        completed += 1;
        if signal {
            break;
        }
    }
    assert!(completed * cost * 2 >= staged);
    assert!(flow.can_accept_terminal(32 * 1024).unwrap());

    // And: a single packet larger than the read-ahead is still admitted.
    flow.enqueue(terminal_output(512 * 1024)).unwrap();
}

#[cfg(unix)]
#[test]
fn output_pump_batches_non_interruptible_packets_and_hands_back_partial_batch_on_drop() {
    let (server, mut client) = bounded_connection_pair();
    client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(ActiveSession::new(server, &terminal, None).unwrap());
    session
        .connection
        .lock()
        .unwrap()
        .shrink_transport_window_for_tests(4 * 1024)
        .unwrap();
    session.start_output();

    // Enqueue 8 forwarding frames (~320 KiB total > 64 KiB bounded TCP window)
    // through the bridge path so OutputPump coalesces them into a vectored batch.
    let packets: Vec<et_core::packet::Packet> = (0u8..8)
        .map(|idx| {
            et_core::packet::Packet::new(
                et_core::proto::TerminalPacketType::PortForwardData as u8,
                vec![idx + 1; 40 * 1024],
            )
        })
        .collect();
    for packet in &packets {
        session.send_bridge_packet_owned(packet.clone()).unwrap();
    }

    let mut output = OutputPump::new(&session);
    assert!(
        output.run(true).deadline.is_some(),
        "batched forwarding frames must wait under bounded TCP window"
    );
    // Multiple frames were sequenced together in one batch (more than 1).
    assert!(session.connection.lock().unwrap().writer_sequence() > 1);

    // Dropping the pump hands the partial batch back to graceful drain.
    drop(output);
    let expected = packets.clone();
    let reader = thread::spawn(move || {
        let mut received = Vec::with_capacity(expected.len());
        for _ in 0..expected.len() {
            received.push(client.read_packet().unwrap());
        }
        received
    });
    session.stop_output(true).unwrap();
    assert_eq!(reader.join().unwrap(), packets);
}

#[cfg(unix)]
#[test]
fn output_pump_direct_slice_delivers_falls_back_when_queued_and_finishes_pending_on_drop() {
    use super::DirectSendOutcome;

    let (server, mut client) = bounded_connection_pair();
    client.set_io_timeout(Some(TEST_TIMEOUT)).unwrap();
    let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
    let session = Arc::new(ActiveSession::new(server, &terminal, None).unwrap());
    session.start_output();
    let mut output = OutputPump::new(&session);

    // 1. Direct delivery when the queue is empty.
    let header = et_core::proto::TerminalPacketType::PortForwardData as u8;
    assert!(matches!(
        output
            .try_send_direct_slice(header, b"direct-fast")
            .unwrap(),
        DirectSendOutcome::Sent {
            disconnected: false
        }
    ));
    assert_eq!(
        client.read_packet().unwrap(),
        et_core::packet::Packet::new(header, b"direct-fast".to_vec())
    );

    // 2. Falls back while the OutputQueue is non-empty so order is preserved.
    session
        .send_bridge_packet_owned(et_core::packet::Packet::new(
            header,
            b"queued-first".to_vec(),
        ))
        .unwrap();
    assert!(matches!(
        output
            .try_send_direct_slice(header, b"must-fallback")
            .unwrap(),
        DirectSendOutcome::Fallback {
            disconnected: false
        }
    ));
    let (stream, _) = session.try_clone_stream().unwrap();
    output.run_until_idle(&stream);
    assert_eq!(
        client.read_packet().unwrap(),
        et_core::packet::Packet::new(header, b"queued-first".to_vec())
    );

    // 3. Under a bounded window, a large direct slice stays pending in-flight,
    // blocks subsequent direct slices, and finishes cleanly on Drop + drain.
    session
        .connection
        .lock()
        .unwrap()
        .shrink_transport_window_for_tests(4 * 1024)
        .unwrap();
    let large = vec![0x5Au8; 256 * 1024];
    assert!(matches!(
        output.try_send_direct_slice(header, &large).unwrap(),
        DirectSendOutcome::Sent {
            disconnected: false
        }
    ));
    assert!(
        session.connection.lock().unwrap().write_pending(),
        "256 KiB direct slice must remain pending under bounded window"
    );
    assert!(matches!(
        output
            .try_send_direct_slice(header, b"while-pending")
            .unwrap(),
        DirectSendOutcome::Fallback {
            disconnected: false
        }
    ));
    drop(output);
    let expected = large.clone();
    let reader = thread::spawn(move || client.read_packet().unwrap());
    session.stop_output(true).unwrap();
    let received = reader.join().unwrap();
    assert_eq!(received.header(), header);
    assert_eq!(received.payload(), expected.as_slice());
}

#[test]
fn exit_status_waits_for_pending_live_output() {
    use et_core::packet::Packet;
    use et_core::proto::{TerminalBuffer, TerminalExitStatus, TerminalPacketType};

    let flow = FlowControl::new_default();
    let payload = Packet::new(
        TerminalPacketType::TerminalBuffer as u8,
        TerminalBuffer {
            buffer: Some(b"pending-live\n".to_vec()),
            is_stderr: None,
        }
        .encode_to_vec(),
    );
    let status = Packet::new(
        TerminalPacketType::TerminalExitStatus as u8,
        TerminalExitStatus { exitcode: Some(0) }.encode_to_vec(),
    );
    flow.enqueue(payload.clone()).unwrap();
    let taken = flow.next_packet().unwrap();
    assert_eq!(taken, payload);
    // Hand back as pending live so queue is empty and in_flight is false,
    // while the partial frame still has not completed.
    #[cfg(unix)]
    flow.hand_back_live_batch(vec![taken]);
    #[cfg(windows)]
    {
        flow.complete(taken, &FlowWriteResult::Delivered, true);
        // Re-enqueue a packet to verify normal in_flight ordering on Windows.
        flow.enqueue(payload.clone()).unwrap();
        let taken = flow.next_packet().unwrap();
        assert!(matches!(
            flow.enqueue(status.clone()),
            Err(SessionError::Connection(ConnError::Backpressure))
        ));
        assert!(flow.complete(taken, &FlowWriteResult::Delivered, true));
        flow.enqueue(status.clone()).unwrap();
        assert_eq!(flow.next_packet().unwrap(), status);
        return;
    }
    #[cfg(unix)]
    {
        assert!(matches!(
            flow.enqueue(status.clone()),
            Err(SessionError::Connection(ConnError::Backpressure))
        ));
        let pending = flow.next_packet().unwrap();
        assert_eq!(pending, payload);
        assert!(flow.complete(pending, &FlowWriteResult::Delivered, true));
        flow.enqueue(status.clone()).unwrap();
        assert_eq!(flow.next_packet().unwrap(), status);
    }
}

#[cfg(windows)]
#[test]
fn windows_pending_live_flush_and_pause_do_not_deadlock() {
    let flow = FlowControl::new_default();
    flow.enqueue(et_core::packet::Packet::new(46, b"queued".to_vec()))
        .unwrap();
    flow.flush_bridge_wake();
    // Must return immediately without deadlocking on a speculative in_flight flag.
    flow.pause().unwrap();
    flow.resume(true);
    let packet = flow.next_packet().unwrap();
    assert_eq!(packet.payload(), b"queued");
    assert!(flow.complete(packet, &FlowWriteResult::Delivered, true));
}
