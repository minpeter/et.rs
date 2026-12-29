use super::*;
use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::Duration;

use et_core::packet::Packet;
use et_core::proto::TerminalPacketType;

fn streams() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    (client, listener.accept().unwrap().0)
}

fn pair() -> (Connection, Connection) {
    let (client, server) = streams();
    let sender = Connection::new_client(client, &[19; 32]);
    sender.shrink_transport_window_for_tests(4096).unwrap();
    sender.set_io_timeout(Some(Duration::from_secs(3))).unwrap();
    let peer = Connection::new_server(server, &[19; 32]);
    peer.set_io_timeout(Some(Duration::from_secs(3))).unwrap();
    (sender, peer)
}

fn drain(sender: &mut Connection) {
    let stream = sender.try_clone_stream().unwrap();
    while sender.write_pending() {
        crate::connection_nonblocking::wait_writable(
            &stream,
            sender.pending_write_deadline().unwrap(),
        )
        .unwrap();
        sender.advance_write().unwrap();
    }
}

#[cfg(target_vendor = "apple")]
#[test]
fn pending_send_enables_socket_sigpipe_suppression_on_apple() {
    let (mut sender, _peer) = pair();
    let stream = sender.try_clone_stream().unwrap();
    // TcpStream may already suppress SIGPIPE; clear it to prove that our
    // raw send path establishes its own per-socket protection.
    rustix::net::sockopt::set_socket_nosigpipe(&stream, false).unwrap();
    sender.start_write_packet_owned(7, b"first").unwrap();
    assert!(rustix::net::sockopt::socket_nosigpipe(&stream).unwrap());
    assert!(rustix::fs::fcntl_getfl(&stream)
        .unwrap()
        .contains(rustix::fs::OFlags::NONBLOCK));
}

#[test]
fn synchronous_read_after_live_write_waits_for_delayed_response() {
    let (mut sender, mut peer) = pair();
    sender.start_write_packet_owned(7, b"request").unwrap();
    drain(&mut sender);
    let receiver = thread::spawn(move || {
        assert_eq!(peer.read_packet().unwrap().payload(), b"request");
        thread::sleep(Duration::from_millis(50));
        peer.write_packet(8, b"response").unwrap();
    });
    assert_eq!(sender.read_packet().unwrap(), Packet::new(8, b"response"));
    receiver.join().unwrap();
    assert!(sender.connected());
}

#[test]
fn synchronous_read_after_live_write_honors_deadline() {
    let (mut sender, _peer) = pair();
    sender.start_write_packet_owned(7, b"request").unwrap();
    drain(&mut sender);
    let started = Instant::now();
    let error = sender
        .read_packet_deadline(started + Duration::from_millis(50))
        .unwrap_err();
    assert!(matches!(error, ConnError::Io(ref error)
        if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)));
    assert!(started.elapsed() >= Duration::from_millis(40));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn synchronous_write_after_live_write_waits_until_deadline() {
    let (mut sender, _peer) = pair();
    sender.start_write_packet_owned(7, b"request").unwrap();
    drain(&mut sender);
    let started = Instant::now();
    let error = sender
        .write_packet_live_until(
            8,
            &vec![42; 1024 * 1024],
            started + Duration::from_millis(100),
        )
        .unwrap_err();
    assert!(matches!(error, ConnError::Io(ref error)
        if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)));
    assert!(started.elapsed() >= Duration::from_millis(80));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!sender.connected());
}

#[test]
fn partial_frame_services_reads_and_serializes_competing_writes() {
    // Given: one encrypted forwarding frame larger than the socket capacity.
    let (mut sender, mut peer) = pair();
    let packet = Packet::new(
        TerminalPacketType::PortForwardData as u8,
        vec![3; 1024 * 1024],
    );
    sender
        .start_write_packet_owned(packet.header(), packet.payload())
        .unwrap();
    assert!(sender.write_pending());
    let original_deadline = sender.pending_write_deadline();

    // When: an unrelated writer competes and inbound traffic arrives before
    // the peer starts draining this frame.
    assert!(matches!(
        sender.write_packet_owned(0, b"next"),
        Err(WritePacketError::BeforeReplay(ConnError::Backpressure))
    ));
    peer.write_packet(0, b"input-before-drain").unwrap();
    assert_eq!(
        sender
            .read_packet_deadline(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .payload(),
        b"input-before-drain"
    );
    assert!(sender.connected());
    assert_eq!(sender.writer_sequence(), 1);
    assert_eq!(sender.pending_write_deadline(), original_deadline);
    let receiver = thread::spawn(move || {
        let first = peer.read_packet().unwrap();
        let second = peer.read_packet().unwrap();
        (first, second, peer.reader_sequence())
    });
    drain(&mut sender);
    sender.start_write_packet_owned(0, b"next").unwrap();
    drain(&mut sender);

    // Then: exact encrypted records arrive once, in nonce/sequence order.
    let (first, second, sequence) = receiver.join().unwrap();
    assert_eq!(first, packet);
    assert_eq!(second, Packet::new(0, b"next"));
    assert_eq!(sequence, 2);
    assert_eq!(sender.writer_sequence(), 2);
}

#[test]
fn bidirectional_partial_frames_complete_before_transport_eof() {
    let (client, server) = streams();
    let mut client = Connection::new_client(client, &[19; 32]);
    let mut server = Connection::new_server(server, &[19; 32]);
    // Bound the send queues, but retain normally negotiated receive windows:
    // this exercises duplex scheduling rather than zero-window probe timers.
    client.minimize_output_buffering().unwrap();
    server.minimize_output_buffering().unwrap();
    let upload = Packet::new(7, vec![0x53; 2 * 1024 * 1024]);
    let download = Packet::new(8, vec![0xa7; 3 * 1024 * 1024]);
    client
        .start_write_packet_owned(upload.header(), upload.payload())
        .unwrap();
    server
        .start_write_packet_owned(download.header(), download.payload())
        .unwrap();
    assert!(client.write_pending() && server.write_pending());
    let deadlines = (
        client.pending_write_deadline(),
        server.pending_write_deadline(),
    );
    assert_eq!(client.live_write_timeout, Duration::from_secs(5));

    // Neither side can finish a whole write before servicing the other
    // direction. Both share the same nonblocking socket mode with their reader.
    let started = Instant::now();
    let (mut received_upload, mut received_download) = (None, None);
    while received_upload.is_none()
        || received_download.is_none()
        || client.write_pending()
        || server.write_pending()
    {
        assert!(started.elapsed() < Duration::from_secs(5));
        if received_upload.is_none() {
            received_upload = server.try_read_packet().unwrap();
        }
        if received_download.is_none() {
            received_download = client.try_read_packet().unwrap();
        }
        client.advance_write().unwrap();
        server.advance_write().unwrap();
        if client.write_pending() {
            assert_eq!(client.pending_write_deadline(), deadlines.0);
        }
        if server.write_pending() {
            assert_eq!(server.pending_write_deadline(), deadlines.1);
        }
    }
    assert_eq!(received_upload.unwrap(), upload);
    assert_eq!(received_download.unwrap(), download);
    assert_eq!((client.reader_sequence(), server.reader_sequence()), (1, 1));
    assert!(client.connected() && server.connected());

    server.stream.shutdown(Shutdown::Write).unwrap();
    assert!(
        matches!(client.read_packet_deadline(Instant::now() + Duration::from_secs(1)),
        Err(ConnError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
    );
    assert!(!client.connected());
    assert_eq!(client.reader_sequence(), 1);
}

#[test]
fn recovery_replays_partial_frame_once_before_later_live_traffic() {
    // Given: a partially sent frame, including bytes already in the peer's
    // decoder but not yet delivered as an authenticated packet.
    let (mut sender, mut peer) = pair();
    let packet = Packet::new(
        TerminalPacketType::PortForwardData as u8,
        vec![5; 1024 * 1024],
    );
    sender
        .start_write_packet_owned(packet.header(), packet.payload())
        .unwrap();
    assert!(sender.write_pending());
    assert!(peer.try_read_packet().unwrap().is_none());
    assert_eq!(peer.reader_sequence(), 0);
    peer.disconnect();
    let (replacement, peer_replacement) = streams();

    // When: recovery replaces the old transport with its replay-owned frame
    // still pending. No plaintext is resubmitted to the backed writer.
    let receiver = thread::spawn(move || {
        peer.recover(peer_replacement).unwrap();
        let first = peer.read_packet().unwrap();
        let second = peer
            .read_packet_deadline(Instant::now() + Duration::from_secs(3))
            .unwrap();
        (first, second, peer.reader_sequence())
    });
    sender.recover(replacement).unwrap();
    assert!(!sender.write_pending());
    assert_eq!(sender.writer_sequence(), 1);
    sender.write_packet(0, b"after-recovery").unwrap();

    // Then: replay reconstructs precisely one frame ahead of new live bytes.
    let (first, second, sequence) = receiver.join().unwrap();
    assert_eq!(first, packet);
    assert_eq!(second, Packet::new(0, b"after-recovery"));
    assert_eq!(sequence, 2);
    assert!(sender.connected());
}

#[test]
fn finish_pending_write_lets_a_final_close_follow_the_partial_frame() {
    // Given: a retained partial frame that refuses any competing writer.
    let (mut sender, mut peer) = pair();
    let packet = Packet::new(
        TerminalPacketType::PortForwardData as u8,
        vec![9; 1024 * 1024],
    );
    sender
        .start_write_packet_owned(packet.header(), packet.payload())
        .unwrap();
    assert!(sender.write_pending());
    let receiver = thread::spawn(move || {
        let first = peer.read_packet().unwrap();
        let second = peer.read_packet().unwrap();
        (first, second, peer.reader_sequence())
    });

    // When: a terminal path (hangup / stdio-forward close) must send one
    // final synchronous packet, so it completes the retained frame first.
    sender.finish_pending_write().unwrap();
    assert!(!sender.write_pending());
    sender
        .write_packet(TerminalPacketType::TerminalClose as u8, &[])
        .unwrap();

    // Then: the close is not refused and follows the frame in sequence order.
    let (first, second, sequence) = receiver.join().unwrap();
    assert_eq!(first, packet);
    assert_eq!(
        second,
        Packet::new(TerminalPacketType::TerminalClose as u8, Vec::new())
    );
    assert_eq!(sequence, 2);
    assert!(sender.connected());
}

#[test]
fn expired_partial_write_retains_replay_and_the_original_timeout() {
    // Given: a replay-owned partial write whose absolute deadline expires.
    let (mut sender, _peer) = pair();
    sender
        .start_write_packet_owned(7, &vec![3; 1024 * 1024])
        .unwrap();
    assert!(sender.write_pending());
    assert_eq!(
        sender.live_write_timeout,
        super::super::DEFAULT_LIVE_WRITE_TIMEOUT
    );
    sender.pending_live.as_mut().unwrap().deadline = Instant::now();

    // When: readiness advancement observes expiry (no sleeps or deadline
    // extension are needed to test the actual timeout branch).
    let error = sender.advance_write().unwrap_err();

    // Then: the dead transport cannot accept later bytes, but replay still
    // owns the one encrypted sequence; it was neither retried nor discarded.
    assert!(
        matches!(error, WritePacketError::ReplayOwned(ConnError::Io(ref error))
        if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!(!sender.connected());
    assert!(!sender.write_pending());
    assert_eq!(sender.writer_sequence(), 1);
    assert_eq!(sender.writer.recover(0).unwrap().len(), 1);
}

#[test]
fn stuck_output_write_outlives_its_deadline_while_the_peer_keeps_talking() {
    // Given: a flow-control output frame stuck behind a peer that does not
    // read, past its live-write deadline.
    let (mut sender, mut peer) = pair();
    sender.peer_silence = Some(super::super::FLOW_CONTROL_PEER_SILENCE);
    sender
        .start_write_packet_owned(7, &vec![3; 1024 * 1024])
        .unwrap();
    assert!(sender.write_pending());
    // Last heard a whole silence window ago: without news it would fail.
    let long_ago = Instant::now() - super::super::FLOW_CONTROL_PEER_SILENCE;
    let sequence = sender.reader_sequence();
    let pending = sender.pending_live.as_mut().unwrap();
    pending.heard = Some(((sequence, 0), long_ago));
    pending.deadline = Instant::now();

    // When: the peer is still sending (a keep-alive while its reads are held).
    peer.write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();
    sender
        .read_packet_deadline(Instant::now() + Duration::from_secs(1))
        .unwrap();
    let now = Instant::now();
    assert!(!sender.advance_write().unwrap());

    // Then: the frame stays live with a fresh deadline, not a soft disconnect.
    assert!(sender.connected());
    assert!(sender.write_pending());
    assert!(sender.pending_write_deadline().unwrap() > now);
}

#[test]
fn stuck_output_write_fails_once_the_peer_falls_silent() {
    // Given: a stuck flow-control frame whose peer was last heard a whole
    // silence window ago.
    let (mut sender, _peer) = pair();
    let silence = super::super::FLOW_CONTROL_PEER_SILENCE;
    sender.peer_silence = Some(silence);
    sender
        .start_write_packet_owned(7, &vec![3; 1024 * 1024])
        .unwrap();
    // Its live-write wait began a whole silence window ago.
    let timeout = sender.live_write_timeout;
    let pending = sender.pending_live.as_mut().unwrap();
    pending.deadline = Instant::now() - silence + timeout;

    // When: the deadline is observed without any packet from the peer.
    let error = sender.advance_write().unwrap_err();

    // Then: a vanished peer is still dropped and replay keeps the frame.
    assert!(
        matches!(error, WritePacketError::ReplayOwned(ConnError::Io(ref error))
        if error.kind() == io::ErrorKind::TimedOut)
    );
    assert!(!sender.connected());
    assert_eq!(sender.writer.recover(0).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn stuck_output_write_counts_peer_packets_this_side_has_not_read() {
    // Given: a stuck flow-control frame last heard a silence window ago, on
    // a session that has stopped reading its peer (its replies are held
    // behind the stuck frame).
    let (mut sender, mut peer) = pair();
    let silence = super::super::FLOW_CONTROL_PEER_SILENCE;
    sender.peer_silence = Some(silence);
    sender
        .start_write_packet_owned(7, &vec![3; 1024 * 1024])
        .unwrap();
    let long_ago = Instant::now() - silence;
    let mark = sender.inbound_mark();
    let pending = sender.pending_live.as_mut().unwrap();
    pending.heard = Some((mark, long_ago));
    pending.deadline = Instant::now();

    // When: the peer's keep-alive reaches the kernel but is not read.
    peer.write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();
    let arrived = Instant::now() + Duration::from_secs(2);
    while sender.inbound_mark() == mark && Instant::now() < arrived {
        thread::sleep(Duration::from_millis(5));
    }
    let now = Instant::now();
    assert!(!sender.advance_write().unwrap());

    // Then: the unread packet still proves the peer alive.
    assert!(sender.connected());
    assert!(sender.pending_write_deadline().unwrap() > now);
}

#[test]
fn batch_write_unprobed_delivers_multiple_frames_and_in_place_read_decodes_them() {
    let (mut sender, mut peer) = pair();
    let payloads: Vec<(u8, Vec<u8>)> = (0..5u8)
        .map(|i| (i + 1, vec![i.wrapping_mul(37); 1024 * (usize::from(i) + 1)]))
        .collect();
    let admitted = sender
        .start_write_batch_owned_unprobed(payloads.iter().map(|(h, p)| (*h, p.as_slice())))
        .unwrap();
    assert_eq!(admitted, payloads.len());

    let expected = payloads.clone();
    let receiver = thread::spawn(move || {
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while received.len() < expected.len() {
            assert!(Instant::now() < deadline, "timed out reading batch");
            let mut got = false;
            if let Some((header, bytes)) = peer
                .try_read_packet_with(|header, payload| (header, payload.to_vec()))
                .unwrap()
            {
                received.push((header, bytes));
                got = true;
            }
            if !got {
                thread::sleep(Duration::from_millis(1));
            }
        }
        (received, peer.reader_sequence())
    });
    drain(&mut sender);
    let (received, sequence) = receiver.join().unwrap();
    assert_eq!(received, payloads);
    assert_eq!(sequence, payloads.len() as i64);
    assert_eq!(sender.writer_sequence(), payloads.len() as i64);
}

#[test]
fn batch_write_unprobed_handles_partial_send_under_small_window_and_recovery() {
    let (mut sender, mut peer) = pair();
    let frames: Vec<(u8, Vec<u8>)> = (0..4u8).map(|i| (7, vec![0x20 + i; 300 * 1024])).collect();
    let admitted = sender
        .start_write_batch_owned_unprobed(frames.iter().map(|(h, p)| (*h, p.as_slice())))
        .unwrap();
    assert_eq!(admitted, frames.len());
    assert!(sender.write_pending());
    assert!(matches!(
        sender.write_packet_owned(0, b"blocked"),
        Err(WritePacketError::BeforeReplay(ConnError::Backpressure))
    ));

    let expected = frames.clone();
    let receiver = thread::spawn(move || {
        let mut got = Vec::new();
        for _ in 0..expected.len() {
            let packet = peer.read_packet().unwrap();
            got.push((packet.header(), packet.into_payload()));
        }
        (got, peer.reader_sequence())
    });
    drain(&mut sender);
    let (got, sequence) = receiver.join().unwrap();
    assert_eq!(got, frames);
    assert_eq!(sequence, frames.len() as i64);
    assert_eq!(sender.writer_sequence(), frames.len() as i64);
    assert_eq!(sender.writer.recover(0).unwrap().len(), frames.len());
}
