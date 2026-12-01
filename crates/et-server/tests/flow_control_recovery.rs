#![forbid(unsafe_code)]

mod runtime_support;
mod support;

use std::io::{self, Read};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use et_core::keys::passkey_to_key;
use et_core::packet::Packet;
use et_core::proto::{
    ConnectStatus, FlowControlMode, SequenceHeader, TerminalBuffer, TerminalPacketType,
};
use et_net::connection::Connection;
use et_net::framing_io::{read_proto_limited, write_proto};
use et_net::local_packet::{read_local_packet, write_local_packet};
use et_server::SessionState;
use prost::Message;
use runtime_support::{default_payload, initialize, TestRuntime, ID_A, KEY_A, TIMEOUT};

/// Bound on waiting for an event that the test itself causes (a snapshot, a
/// finished recovery, a recovered packet). Every wait returns as soon as the
/// event happens; the bound only turns a hang into a failure. Recovery runs
/// encrypted catch-up through a proxy thread, so under a loaded parallel
/// `cargo test --workspace` it can take longer than the 3 s handshake bound.
const EVENT_TIMEOUT: Duration = Duration::from_secs(30);

struct RecoveryGate {
    port: u16,
    snapshot: mpsc::Receiver<()>,
    release: mpsc::SyncSender<()>,
    stop: mpsc::Receiver<TcpStream>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

impl RecoveryGate {
    fn start(mut server: TcpStream) -> Self {
        // The handshake helper bounds this stream at 3 s. The relay must not
        // inherit that: it idles between the last recovered packet and
        // `finish`, which ends it by shutting the stream down.
        server.set_read_timeout(None).unwrap();
        server.set_write_timeout(None).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (snapshot_tx, snapshot) = mpsc::sync_channel(0);
        let (release, release_rx) = mpsc::sync_channel(0);
        let (stop_tx, stop) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let (mut client, _) = listener.accept()?;
            stop_tx
                .send(server.try_clone()?)
                .map_err(|_| io::Error::other("proxy stop receiver closed"))?;
            let mut client_read = client.try_clone()?;
            let mut server_write = server.try_clone()?;
            let upstream = thread::spawn(move || io::copy(&mut client_read, &mut server_write));

            let sequence: SequenceHeader = read_proto_limited(&mut server, 4 * 1024)?;
            snapshot_tx
                .send(())
                .map_err(|_| io::Error::other("snapshot receiver closed"))?;
            release_rx
                .recv()
                .map_err(|_| io::Error::other("recovery release sender closed"))?;
            write_proto(&mut client, &sequence)?;
            io::copy(&mut server, &mut client)?;
            let _ = client.shutdown(Shutdown::Both);
            upstream
                .join()
                .map_err(|_| io::Error::other("recovery upload worker panicked"))??;
            Ok(())
        });
        Self {
            port,
            snapshot,
            release,
            stop,
            worker: Some(worker),
        }
    }

    fn finish(&mut self) {
        let stream = self.stop.recv_timeout(EVENT_TIMEOUT).unwrap();
        if let Err(error) = stream.shutdown(Shutdown::Both) {
            assert_eq!(
                error.kind(),
                io::ErrorKind::NotConnected,
                "could not stop the recovery proxy"
            );
        }
        self.worker.take().unwrap().join().unwrap().unwrap();
    }
}

impl Drop for RecoveryGate {
    fn drop(&mut self) {
        if let Ok(stream) = self.stop.try_recv() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn recovery_snapshot_holds_flow_output_and_control_for_new_connection() {
    let mut server = TestRuntime::start();
    let _terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let mut payload = default_payload();
    payload.flowcontrol = Some(FlowControlMode::Backpressure as i32);
    let (mut client, initial) = initialize(stream, &key, payload);
    assert_eq!(initial.error, None);

    // The initial response can precede the session's activation; a returning
    // handshake before it is (correctly) a new client.
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, EVENT_TIMEOUT)
        .unwrap();
    let (returning, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    let mut gate = RecoveryGate::start(returning);
    let recovery_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, gate.port)).unwrap();
    recovery_stream
        .set_read_timeout(Some(EVENT_TIMEOUT))
        .unwrap();
    recovery_stream
        .set_write_timeout(Some(EVENT_TIMEOUT))
        .unwrap();
    let (client_tx, client_rx) = mpsc::sync_channel::<Connection>(0);
    let recovery = thread::spawn(move || {
        client.recover(recovery_stream).unwrap();
        client
            .write_packet(TerminalPacketType::KeepAlive as u8, &[])
            .unwrap();
        client_tx.send(client).unwrap();
    });

    gate.snapshot.recv_timeout(EVENT_TIMEOUT).unwrap();
    server.handle.send_packet(ID_A, 41, b"output").unwrap();
    server
        .handle
        .send_packet(ID_A, TerminalPacketType::KeepAlive as u8, b"control")
        .unwrap();
    gate.release.send(()).unwrap();

    let mut client = client_rx.recv_timeout(EVENT_TIMEOUT).unwrap();
    recovery.join().unwrap();
    let acknowledgement = client.read_packet().unwrap();
    assert_eq!(
        acknowledgement.header(),
        TerminalPacketType::KeepAlive as u8
    );
    let output = client.read_packet().unwrap();
    let control = client.read_packet().unwrap();
    assert_eq!(
        (output.header(), output.payload()),
        (41, b"output".as_slice())
    );
    assert_eq!(
        (control.header(), control.payload()),
        (TerminalPacketType::KeepAlive as u8, b"control".as_slice())
    );

    client.shutdown().unwrap();
    gate.finish();
    server.runtime.shutdown().unwrap();
}

#[test]
fn terminal_hup_during_recovery_delivers_final_output_once_on_the_new_connection() {
    let mut server = TestRuntime::start();
    let mut terminal = server.register(ID_A, KEY_A);
    let (stream, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::NewClient as i32));
    let key = passkey_to_key(KEY_A).unwrap();
    let mut payload = default_payload();
    payload.flowcontrol = Some(FlowControlMode::Backpressure as i32);
    let (mut client, initial) = initialize(stream, &key, payload);
    assert_eq!(initial.error, None);
    let init = read_local_packet(&mut terminal).unwrap();
    assert_eq!(init.header(), TerminalPacketType::TerminalInit as u8);

    let mut old_stream = client.try_clone_stream().unwrap();
    old_stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    // The initial response can precede the session's activation; a returning
    // handshake before it is (correctly) a new client.
    server
        .handle
        .wait_for_state(ID_A, SessionState::Active, EVENT_TIMEOUT)
        .unwrap();
    let (returning, response) = server.handshake(ID_A);
    assert_eq!(response.status, Some(ConnectStatus::ReturningClient as i32));
    let mut gate = RecoveryGate::start(returning);
    let recovery_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, gate.port)).unwrap();
    recovery_stream
        .set_read_timeout(Some(EVENT_TIMEOUT))
        .unwrap();
    recovery_stream
        .set_write_timeout(Some(EVENT_TIMEOUT))
        .unwrap();
    let (client_tx, client_rx) = mpsc::sync_channel::<Connection>(0);
    let recovery = thread::spawn(move || {
        client.recover(recovery_stream).unwrap();
        client
            .write_packet(TerminalPacketType::KeepAlive as u8, &[])
            .unwrap();
        client_tx.send(client).unwrap();
    });

    // The server has taken its connection snapshot and the flow writer is
    // paused. Queue the shell's final output while recovery remains gated.
    gate.snapshot.recv_timeout(EVENT_TIMEOUT).unwrap();
    let final_output = TerminalBuffer {
        buffer: Some(b"final-before-hup".to_vec()),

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

    // Release the exact sequence-header barrier and wait for the recovered
    // keepalive. That event proves the candidate was installed and the old
    // stream was retired; checking before it would race the recovery timeout.
    gate.release.send(()).unwrap();
    let mut client = client_rx.recv_timeout(EVENT_TIMEOUT).unwrap();
    recovery.join().unwrap();
    let acknowledgement = client.read_packet().unwrap();
    assert_eq!(
        acknowledgement.header(),
        TerminalPacketType::KeepAlive as u8
    );

    // Graceful stop must preserve the recovery pause: retiring the old stream
    // yields EOF/reset without even one byte of the final encrypted packet.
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
        "final output reached the old connection during recovery: {old_read:?}"
    );

    let delivered = client.read_packet().unwrap();
    assert_eq!(delivered.header(), TerminalPacketType::TerminalBuffer as u8);
    assert_eq!(
        TerminalBuffer::decode(delivered.payload()).unwrap(),
        final_output
    );
    drop(terminal);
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

    gate.finish();
    server.runtime.shutdown().unwrap();
}
