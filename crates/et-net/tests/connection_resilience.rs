#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use et_net::connection::{
    ConnError, Connection, DEFAULT_LIVE_WRITE_TIMEOUT, MAX_RECOVERY_PROTO_LEN,
};

#[test]
fn eof_invalidates_connection_so_future_output_is_buffered() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = TcpStream::connect(address).unwrap();
    let (server, _) = listener.accept().unwrap();
    drop(client);

    let mut connection = Connection::new_server(server, &[3; 32]);
    assert!(connection.read_packet().is_err());
    assert!(connection.write_packet(7, b"buffered").is_ok());
    assert_eq!(connection.writer_sequence(), 1);
}

#[test]
fn strict_write_rejects_a_synchronized_closed_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let mut observer = server.try_clone().unwrap();

    client.shutdown(Shutdown::Write).unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(observer.read(&mut byte).unwrap(), 0);

    let mut connection = Connection::new_server(server, &[3; 32]);
    let error = connection
        .write_packet_live(7, b"must-be-live")
        .unwrap_err();
    assert!(matches!(
        error,
        et_net::connection::ConnError::Io(error)
            if error.kind() == std::io::ErrorKind::NotConnected
    ));
    assert!(!connection.connected());
}

#[test]
fn initialization_read_uses_one_absolute_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.write_all(&[0_u8; 1]).unwrap();
    let mut connection = Connection::new_server(server, &[3; 32]);

    let error = connection
        .read_packet_until(Instant::now() + Duration::from_millis(50))
        .unwrap_err();
    assert!(matches!(
        error,
        et_net::connection::ConnError::Io(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            )
    ));
}

#[test]
fn recovery_protobuf_limit_is_explicit_and_enforced() {
    let old_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let old_client = TcpStream::connect(old_listener.local_addr().unwrap()).unwrap();
    let (old_server, _) = old_listener.accept().unwrap();
    let mut connection = Connection::new_server(old_server, &[4; 32]);
    drop(old_client);
    connection.disconnect();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _: et_core::proto::SequenceHeader =
            et_net::framing_io::read_proto_limited(&mut stream, MAX_RECOVERY_PROTO_LEN).unwrap();
        use std::io::Write;
        stream
            .write_all(&(MAX_RECOVERY_PROTO_LEN + 1).to_le_bytes())
            .unwrap();
    });
    let stream = TcpStream::connect(address).unwrap();
    assert!(connection.recover(stream).is_err());
    peer.join().unwrap();
}

/// Regression: a blackholed peer (no FIN/RST, peer stops reading) used to make
/// `write_all` block for minutes while the server session lock was held,
/// which prevented `ActiveSession::recover` from starting. Live writes must
/// soft-disconnect within roughly [`DEFAULT_LIVE_WRITE_TIMEOUT`].
#[test]
fn blackholed_peer_write_soft_disconnects_within_live_timeout() {
    // The peer's receive buffer is small too (inherited from the listener,
    // so it is in place before the window is negotiated): together with the
    // 4 KiB send buffer the blackhole fills after a few frames instead of
    // after megabytes of loopback autotuning.
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    listener.set_recv_buffer_size(4 * 1024).unwrap();
    listener
        .bind(
            &"127.0.0.1:0"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
    listener.listen(1).unwrap();
    let listener: TcpListener = listener.into();
    let address = listener.local_addr().unwrap();
    // Peer that accepts but never reads — fills the sender's TCP buffer.
    let sink = thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        thread::park();
    });
    let stream = TcpStream::connect(address).unwrap();
    shrink_send_buffer(&stream);
    let mut connection = Connection::new_server(stream, &[9; 32]);
    let payload = vec![0u8; 32 * 1024];
    let mut disconnected = false;
    // Fill the socket send buffer until the bounded write times out. The
    // bound is per write: no single `write_packet` may block longer than the
    // live write timeout (plus scheduling slack). Time spent encrypting and
    // queueing the frames that still fit is not blocking, so it is not
    // charged to the bound; under a loaded parallel run it used to be.
    for _ in 0..4_096 {
        let call_started = Instant::now();
        let result = connection.write_packet(7, &payload);
        let call = call_started.elapsed();
        assert!(
            call < DEFAULT_LIVE_WRITE_TIMEOUT + Duration::from_secs(3),
            "write_packet blocked for {call:?} without soft-disconnect"
        );
        match result {
            Ok(()) if connection.connected() => {}
            Ok(()) => {
                disconnected = true;
                break;
            }
            Err(ConnError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                assert!(
                    !connection.connected(),
                    "timed-out live write did not soft-disconnect"
                );
                disconnected = true;
                break;
            }
            Err(error) => panic!("blackhole write failed unexpectedly: {error}"),
        }
    }
    assert!(
        disconnected,
        "expected soft-disconnect after blackhole write timeout"
    );
    // Further output buffers for reconnect instead of hanging.
    connection.write_packet(8, b"buffered").unwrap();
    assert!(!connection.connected());
    assert!(connection.writer_sequence() >= 1);
    sink.thread().unpark();
    let _ = sink.join();
}

fn shrink_send_buffer(stream: &TcpStream) {
    // 4 KiB send buffer so the blackhole fills quickly under CI load.
    socket2::SockRef::from(stream)
        .set_send_buffer_size(4 * 1024)
        .unwrap();
}

#[test]
fn detected_disconnect_buffers_write_exactly_once() {
    let old_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client_stream = TcpStream::connect(old_listener.local_addr().unwrap()).unwrap();
    let (server_stream, _) = old_listener.accept().unwrap();
    let mut observer = server_stream.try_clone().unwrap();
    let mut client = Connection::new_client(client_stream, &[5; 32]);
    let mut server = Connection::new_server(server_stream, &[5; 32]);
    client.shutdown().unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(observer.read(&mut byte).unwrap(), 0);

    server.write_packet(9, b"once").unwrap();
    assert_eq!(server.writer_sequence(), 1);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let recovered_client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (recovered_server, _) = listener.accept().unwrap();
    let peer = thread::spawn(move || {
        client.recover(recovered_client).unwrap();
        client.read_packet().unwrap()
    });
    server.recover(recovered_server).unwrap();
    let packet = peer.join().unwrap();
    assert_eq!(packet.header(), 9);
    assert_eq!(packet.payload(), b"once");
    assert_eq!(server.writer_sequence(), 1);
}

/// A peer that ends a session sends its last packets and then closes. A
/// write probe that finds that EOF must not discard what the reader already
/// received: `et -T` lost its last output and exit status that way whenever
/// an acknowledgement went out between the final read and the EOF.
#[cfg(target_os = "linux")]
#[test]
fn write_probe_at_peer_eof_keeps_already_received_packets_readable() {
    use et_core::proto::TerminalPacketType;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};

    // Given: the server sent its last output and exit status, then closed,
    // and the client has read both, but only consumed the first.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client_stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server_stream, _) = listener.accept().unwrap();
    let observer = client_stream.try_clone().unwrap();
    let mut client = Connection::new_client(client_stream, &[8; 32]);
    let mut server = Connection::new_server(server_stream, &[8; 32]);
    server
        .write_packet(TerminalPacketType::TerminalBuffer as u8, b"last output")
        .unwrap();
    server
        .write_packet(TerminalPacketType::TerminalExitStatus as u8, b"exit status")
        .unwrap();
    server.shutdown().unwrap();
    let mut closed = [PollFd::new(&observer, PollFlags::RDHUP)];
    let timeout = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    poll(&mut closed, Some(&timeout)).unwrap();
    assert!(closed[0].revents().contains(PollFlags::RDHUP));
    let first = client.try_read_packet().unwrap().unwrap();
    assert_eq!(first.payload(), b"last output");

    // When: the client sends a keep-alive, whose probe sees the EOF.
    client
        .write_packet(TerminalPacketType::KeepAlive as u8, &[])
        .unwrap();

    // Then: the exit status is still read before the EOF is reported.
    let second = client.try_read_packet().unwrap();
    assert_eq!(
        second.as_ref().map(|packet| packet.payload()),
        Some(b"exit status".as_slice())
    );
    assert!(client.try_read_packet().is_err());
    assert!(!client.connected());
}

/// ANT-2026-VAMER5RC: a bad attacker-supplied sequence is a caught error, and
/// the live victim socket is not closed before recover succeeds.
#[test]
fn recover_does_not_displace_live_session_on_bad_sequence() {
    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_client = TcpStream::connect(live_listener.local_addr().unwrap()).unwrap();
    let (live_server, _) = live_listener.accept().unwrap();
    let mut server = Connection::new_server(live_server, &[6; 32]);
    let mut client = Connection::new_client(live_client, &[6; 32]);
    client.write_packet(1, b"hello").unwrap();
    let hello = server.read_packet().unwrap();
    assert_eq!(hello.payload(), b"hello");
    assert!(server.connected());

    let attack_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let attack_address = attack_listener.local_addr().unwrap();
    let attacker = thread::spawn(move || {
        let (mut stream, _) = attack_listener.accept().unwrap();
        let _: et_core::proto::SequenceHeader =
            et_net::framing_io::read_proto_limited(&mut stream, 4 * 1024).unwrap();
        let bad = et_core::proto::SequenceHeader {
            sequence_number: Some(999_999),
            reset: None,
            reset_salt: None,
        };
        et_net::framing_io::write_proto(&mut stream, &bad).unwrap();
        stream
    });
    let attack = TcpStream::connect(attack_address).unwrap();
    assert!(server.recover(attack).is_err());
    assert!(
        server.connected(),
        "failed recover must leave the live session connected"
    );
    let _ = attacker.join();

    client.write_packet(2, b"still-here").unwrap();
    let still = server.read_packet().unwrap();
    assert_eq!(still.payload(), b"still-here");
}
