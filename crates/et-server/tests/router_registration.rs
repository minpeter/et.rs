#![forbid(unsafe_code)]

mod support;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use et_core::packet::Packet;
use et_core::proto::{TerminalPacketType, TerminalUserInfo};
use et_net::local_packet::{
    parse_registration_status, read_local_packet, write_local_packet, RouterFraming,
    MAX_LOCAL_PACKET_LEN, MAX_REGISTRATION_LEN, REGISTRATION_STATUS,
};
use et_server::path::select_router_path_for;
use et_server::{Registry, Router, RouterEvent, RouterReject, REGISTRATION_TIMEOUT};
use prost::Message;
use support::TestDir;

const ID: &str = "abcdefghijklmnop";
const KEY: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";

fn current_ids() -> (i64, i64) {
    peer_identity()
}

fn peer_identity() -> (i64, i64) {
    (
        i64::from(rustix::process::geteuid().as_raw()),
        i64::from(rustix::process::getegid().as_raw()),
    )
}

fn info(
    id: Option<&str>,
    key: Option<&str>,
    uid: Option<i64>,
    gid: Option<i64>,
) -> TerminalUserInfo {
    info_with_capability(id, key, uid, gid, false)
}

fn info_with_capability(
    id: Option<&str>,
    key: Option<&str>,
    uid: Option<i64>,
    gid: Option<i64>,
    startup_ack: bool,
) -> TerminalUserInfo {
    TerminalUserInfo {
        id: id.map(str::to_owned),
        passkey: key.map(str::to_owned),
        uid,
        gid,
        fd: startup_ack.then_some(-6),
        ptyactive: None,
        hadreversetunnels: None,
        disconnect_timeout_seconds: None,
        upstream_router_stream: None,
        supports_socket_connect: None,
    }
}

fn connect_packet(path: &std::path::Path, packet: &Packet) -> UnixStream {
    let mut stream = UnixStream::connect(path).unwrap();
    write_local_packet(&mut stream, packet).unwrap();
    stream
}

fn send_packet(path: &std::path::Path, packet: &Packet) {
    drop(connect_packet(path, packet));
}

fn expect_rejected(router: &Router, expected: RouterReject) {
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Rejected(expected)
    );
}

#[test]
fn valid_plaintext_registration_is_retained() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();

    let (uid, gid) = peer_identity();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let _terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );

    let registered = registry.get(ID).unwrap().unwrap();
    assert_eq!(registered.uid, u32::try_from(uid).unwrap());
    assert_eq!(registered.gid, u32::try_from(gid).unwrap());
    assert_eq!(&registered.key, KEY.as_bytes());
    router.shutdown().unwrap();
}

#[test]
fn router_registration_stores_kernel_identity_instead_of_forged_ids() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(0, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let (forged_uid, forged_gid) = if rustix::process::geteuid().as_raw() == 0 {
        (1, 1)
    } else {
        (0, 0)
    };

    let _terminal = connect_packet(
        &path,
        &Packet::new(
            TerminalPacketType::TerminalUserInfo as u8,
            info(Some(ID), Some(KEY), Some(forged_uid), Some(forged_gid)).encode_to_vec(),
        ),
    );

    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    let registered = registry.get(ID).unwrap().unwrap();
    assert_eq!(registered.uid, rustix::process::geteuid().as_raw());
    assert_eq!(registered.gid, rustix::process::getegid().as_raw());
    assert_ne!(i64::from(registered.uid), forged_uid);
    router.shutdown().unwrap();
}

#[test]
fn encrypted_wrong_type_and_malformed_packets_leave_no_entries() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let payload = info(Some(ID), Some(KEY), Some(1), Some(1)).encode_to_vec();

    send_packet(
        &path,
        &Packet::raw(
            true,
            TerminalPacketType::TerminalUserInfo as u8,
            payload.as_slice(),
        ),
    );
    expect_rejected(&router, RouterReject::Encrypted);
    send_packet(
        &path,
        &Packet::new(TerminalPacketType::TerminalInit as u8, payload),
    );
    expect_rejected(&router, RouterReject::WrongPacketType);
    send_packet(
        &path,
        &Packet::new(TerminalPacketType::TerminalUserInfo as u8, [0xff, 0xff]),
    );
    expect_rejected(&router, RouterReject::MalformedUserInfo);
    assert_eq!(registry.len().unwrap(), 0);
    router.shutdown().unwrap();
}

#[test]
fn missing_and_invalid_fields_are_rejected() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let cases = [
        info(None, Some(KEY), Some(1), Some(1)),
        info(Some(ID), None, Some(1), Some(1)),
        info(Some("short"), Some(KEY), Some(1), Some(1)),
        info(Some("abcdefghijklmno!"), Some(KEY), Some(1), Some(1)),
        info(Some(ID), Some("short"), Some(1), Some(1)),
        info(
            Some(ID),
            Some("ABCDEFGHIJKLMNOPQRSTUVWXYZabcde!"),
            Some(1),
            Some(1),
        ),
    ];

    for value in cases {
        send_packet(
            &path,
            &Packet::new(
                TerminalPacketType::TerminalUserInfo as u8,
                value.encode_to_vec(),
            ),
        );
        expect_rejected(&router, RouterReject::InvalidRegistration);
    }
    assert_eq!(registry.len().unwrap(), 0);
    router.shutdown().unwrap();
}

#[test]
fn duplicate_rejection_preserves_the_original_registration() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();

    let (uid, gid) = peer_identity();
    let first = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let _terminal = connect_packet(&path, &first);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );

    let duplicate = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    send_packet(&path, &duplicate);
    expect_rejected(&router, RouterReject::Duplicate);
    assert_eq!(
        registry.get(ID).unwrap().unwrap().uid,
        u32::try_from(uid).unwrap()
    );
    assert_eq!(registry.len().unwrap(), 1);
    router.shutdown().unwrap();
}

#[test]
fn terminal_disconnect_is_typed_and_same_id_can_register_again() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let (uid, gid) = peer_identity();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );

    let terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    drop(terminal);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Disconnected { id: ID.to_owned() }
    );
    registry
        .wait_until_absent(ID, Duration::from_secs(2))
        .unwrap();

    let _fresh_terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    assert_eq!(registry.len().unwrap(), 1);
    router.shutdown().unwrap();
}

#[test]
fn new_router_sends_no_control_packet_to_legacy_terminal() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry).unwrap();
    let (uid, gid) = current_ids();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let mut terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    terminal
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let error = read_local_packet(&mut terminal).unwrap_err();
    assert!(matches!(
        error,
        et_net::local_packet::LocalPacketError::Io(ref io)
            if matches!(io.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
    router.shutdown().unwrap();
}

#[test]
fn registration_status_names_the_framing_the_terminal_reads() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry).unwrap();
    let (uid, gid) = current_ids();
    let mut terminals = Vec::new();
    // et.rs 0.0.43 and older accept only the bare success byte; current
    // et.rs asks for, and is told about, the upstream raw stream.
    for (id, upstream_router_stream, payload, framing) in [
        ("legacyetrs000000", None, &[0u8][..], RouterFraming::Packets),
        (
            "currentetrs00000",
            Some(true),
            &[0u8, 1][..],
            RouterFraming::Upstream,
        ),
    ] {
        let mut value = info_with_capability(Some(id), Some(KEY), Some(uid), Some(gid), true);
        value.upstream_router_stream = upstream_router_stream;
        let mut terminal = connect_packet(
            &path,
            &Packet::new(
                TerminalPacketType::TerminalUserInfo as u8,
                value.encode_to_vec(),
            ),
        );
        terminal
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let status = read_local_packet(&mut terminal).unwrap();
        assert!(!status.is_encrypted());
        assert_eq!(status.header(), REGISTRATION_STATUS);
        assert_eq!(status.payload(), payload);
        assert_eq!(parse_registration_status(&status).unwrap(), framing);
        assert_eq!(
            router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
            RouterEvent::Registered { id: id.to_owned() }
        );
        terminals.push(terminal);
    }
    router.shutdown().unwrap();
}

#[test]
fn rejected_registration_is_answered_only_with_the_status_sentinel() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry).unwrap();
    let (uid, gid) = current_ids();
    let _original = connect_packet(
        &path,
        &Packet::new(
            TerminalPacketType::TerminalUserInfo as u8,
            info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
        ),
    );
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );

    for (value, reject) in [
        (
            info(Some(ID), Some(KEY), Some(uid), Some(gid)),
            RouterReject::Duplicate,
        ),
        (
            info(Some("short"), Some(KEY), Some(uid), Some(gid)),
            RouterReject::InvalidRegistration,
        ),
    ] {
        // An ET C++ terminal treats any packet here as fatal: upstream closes
        // a refused registration without writing.
        let mut silent = connect_packet(
            &path,
            &Packet::new(
                TerminalPacketType::TerminalUserInfo as u8,
                value.encode_to_vec(),
            ),
        );
        silent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        expect_rejected(&router, reject);
        let mut received = Vec::new();
        silent.read_to_end(&mut received).unwrap();
        assert!(received.is_empty(), "{reject:?}: {received:?}");

        // An et.rs terminal that registered with the sentinel still learns
        // why it was refused.
        let mut value = value;
        value.fd = Some(-6);
        value.upstream_router_stream = Some(true);
        let mut answered = connect_packet(
            &path,
            &Packet::new(
                TerminalPacketType::TerminalUserInfo as u8,
                value.encode_to_vec(),
            ),
        );
        answered
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        expect_rejected(&router, reject);
        let status = read_local_packet(&mut answered).unwrap();
        let error = parse_registration_status(&status).unwrap_err();
        assert!(
            error.to_string().contains(&format!("{reject:?}")),
            "{error}"
        );
    }
    router.shutdown().unwrap();
}

#[test]
fn broken_registration_ack_rolls_back_and_router_keeps_serving() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let (uid, gid) = current_ids();
    let mut broken = UnixStream::connect(&path).unwrap();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info_with_capability(Some(ID), Some(KEY), Some(uid), Some(gid), true).encode_to_vec(),
    );
    write_local_packet(&mut broken, &packet).unwrap();
    broken.shutdown(Shutdown::Read).unwrap();
    expect_rejected(&router, RouterReject::RegistryUnavailable);
    assert!(registry.is_empty().unwrap());

    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let _terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    router.shutdown().unwrap();
}

#[test]
fn idle_registration_expires_on_monotonic_deadline() {
    let dir = TestDir::new();
    let path = dir.socket();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, Registry::new()).unwrap();
    let _idle = UnixStream::connect(&path).unwrap();
    assert_eq!(
        router
            .recv_event_timeout(REGISTRATION_TIMEOUT + Duration::from_secs(2))
            .unwrap(),
        RouterEvent::Rejected(RouterReject::Timeout)
    );
    router.shutdown().unwrap();
}

#[test]
fn malformed_local_frames_are_capped_and_classified() {
    let dir = TestDir::new();
    let path = dir.socket();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, Registry::new()).unwrap();

    for prefix in [
        (-1i64).to_ne_bytes(),
        (MAX_REGISTRATION_LEN as i64 + 1).to_ne_bytes(),
        (MAX_LOCAL_PACKET_LEN as i64 + 1).to_ne_bytes(),
    ] {
        let mut stream = UnixStream::connect(&path).unwrap();
        stream.write_all(&prefix).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        expect_rejected(&router, RouterReject::MalformedFrame);
    }

    let mut stream = UnixStream::connect(&path).unwrap();
    stream.write_all(&[0; 7]).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    expect_rejected(&router, RouterReject::MalformedFrame);
    router.shutdown().unwrap();
}

/// A field number `TerminalUserInfo` does not define.
const PADDING_TAG: u32 = 99_999;

/// `value` padded with an unknown field, which protobuf parsers skip, to a
/// registration packet of exactly `packet_len` bytes, header included.
fn padded_registration(value: &TerminalUserInfo, packet_len: usize) -> Packet {
    let encoded = value.encode_to_vec();
    (0..packet_len)
        .map(|padding| {
            let mut payload = encoded.clone();
            prost::encoding::encode_key(
                PADDING_TAG,
                prost::encoding::WireType::LengthDelimited,
                &mut payload,
            );
            prost::encoding::encode_varint(padding as u64, &mut payload);
            payload.resize(payload.len() + padding, b'p');
            Packet::new(TerminalPacketType::TerminalUserInfo as u8, payload)
        })
        .find(|packet| packet.wire_len() == packet_len)
        .expect("padding reaches the packet length")
}

#[test]
fn registration_packets_are_capped_at_the_upstream_registration_length() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry.clone()).unwrap();
    let (uid, gid) = current_ids();
    // An et.rs registration, which the router answers whenever it reads one.
    let value = info_with_capability(Some(ID), Some(KEY), Some(uid), Some(gid), true);

    // Given: a registration one byte over upstream's MAX_REGISTRATION_LENGTH.
    let mut oversized = connect_packet(
        &path,
        &padded_registration(&value, MAX_REGISTRATION_LEN + 1),
    );
    oversized
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // Then: it is refused as a malformed frame, without a reply.
    expect_rejected(&router, RouterReject::MalformedFrame);
    let mut byte = [0u8; 1];
    match oversized.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("oversized registration was answered: {other:?}"),
    }
    assert!(registry.is_empty().unwrap());

    // And: one exactly at the limit registers.
    let mut terminal = connect_packet(&path, &padded_registration(&value, MAX_REGISTRATION_LEN));
    terminal
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let status = read_local_packet(&mut terminal).unwrap();
    assert_eq!(
        parse_registration_status(&status).unwrap(),
        RouterFraming::Packets
    );
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    router.shutdown().unwrap();
}

#[test]
fn pending_registration_cap_releases_a_slot_after_peer_close() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry).unwrap();
    let mut idle: Vec<_> = (0..64)
        .map(|_| UnixStream::connect(&path).unwrap())
        .collect();

    let (uid, gid) = peer_identity();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let _queued = connect_packet(&path, &packet);
    drop(idle.pop());

    expect_rejected(&router, RouterReject::MalformedFrame);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    router.shutdown().unwrap();
}

#[test]
fn idle_pending_registration_expires_and_router_remains_live() {
    let dir = TestDir::new();
    let path = dir.socket();
    let registry = Registry::new();
    let selected = select_router_path_for(1000, Some(&path), None, None).unwrap();
    let mut router = Router::start(selected, registry).unwrap();
    let mut idle = UnixStream::connect(&path).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(7))).unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(std::io::Read::read(&mut idle, &mut byte).unwrap(), 0);
    expect_rejected(&router, RouterReject::Timeout);

    let (uid, gid) = peer_identity();
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
    );
    let _terminal = connect_packet(&path, &packet);
    assert_eq!(
        router.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    router.shutdown().unwrap();
}

#[test]
fn dead_peer_credential_mismatch_is_rejected_without_clobbering() {
    // EternalTerminal #942 + upstream UserTerminalRouter: a dead-peer
    // registration still present in the registry may be superseded only by a
    // terminal presenting the matching uid and passkey.
    const OTHER_KEY: &str = "0123456789abcdefghijklmnopqrstuv";

    let dir = TestDir::new();
    let path1 = dir.path().join("router-1.sock");
    let path2 = dir.path().join("router-2.sock");
    let registry = Registry::new();
    let (uid, gid) = peer_identity();

    // Register T1 on router1, then shut router1 down so T1 stays stored in the
    // shared registry when its peer closes (deterministically exercising the
    // dead-peer Occupied branch without racing router1's watcher HUP scan).
    let selected1 = select_router_path_for(1000, Some(&path1), None, None).unwrap();
    let mut router1 = Router::start(selected1, registry.clone()).unwrap();
    let t1 = connect_packet(
        &path1,
        &Packet::new(
            TerminalPacketType::TerminalUserInfo as u8,
            info(Some(ID), Some(KEY), Some(uid), Some(gid)).encode_to_vec(),
        ),
    );
    assert_eq!(
        router1.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    router1.shutdown().unwrap();

    // Close T1's peer; T1 is now dead while still occupying the registry slot.
    drop(t1);

    let selected2 = select_router_path_for(1000, Some(&path2), None, None).unwrap();
    let mut router2 = Router::start(selected2, registry.clone()).unwrap();

    // A replacement with a mismatched passkey must be rejected and must not
    // clobber the existing registration.
    let mut wrong = connect_packet(
        &path2,
        &Packet::new(
            TerminalPacketType::TerminalUserInfo as u8,
            info_with_capability(Some(ID), Some(OTHER_KEY), Some(uid), Some(gid), true)
                .encode_to_vec(),
        ),
    );
    wrong
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    expect_rejected(&router2, RouterReject::Duplicate);
    let status = read_local_packet(&mut wrong).unwrap();
    assert!(parse_registration_status(&status).is_err());
    assert_eq!(registry.get(ID).unwrap().unwrap().key, *KEY.as_bytes());
    assert_eq!(registry.len().unwrap(), 1);

    // A replacement with matching uid + passkey supersedes the dead slot and
    // emits Disconnected before Registered.
    let mut replacement = connect_packet(
        &path2,
        &Packet::new(
            TerminalPacketType::TerminalUserInfo as u8,
            info_with_capability(Some(ID), Some(KEY), Some(uid), Some(gid), true).encode_to_vec(),
        ),
    );
    replacement
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let status = read_local_packet(&mut replacement).unwrap();
    assert_eq!(
        parse_registration_status(&status).unwrap(),
        RouterFraming::Packets
    );
    assert_eq!(
        router2.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Disconnected { id: ID.to_owned() }
    );
    assert_eq!(
        router2.recv_event_timeout(Duration::from_secs(2)).unwrap(),
        RouterEvent::Registered { id: ID.to_owned() }
    );
    assert_eq!(registry.get(ID).unwrap().unwrap().key, *KEY.as_bytes());
    router2.shutdown().unwrap();
}
