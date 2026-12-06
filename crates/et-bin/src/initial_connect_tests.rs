use std::time::Duration;

use et_core::proto::{ConnectResponse, ConnectStatus, InitialResponse};

use super::{
    accept_initial_response, accept_reconnect_response, accept_response,
    initialization_admission_deadline, ReconnectStatus,
};
use crate::deadline::Deadline;
use crate::error::ClientError;

#[test]
fn expired_handshake_deadline_keeps_the_os_error_detail() {
    let error = super::connect_error(
        Deadline::after(Duration::ZERO),
        "completing the ET handshake",
        std::io::Error::new(std::io::ErrorKind::ConnectionReset, "peer reset detail"),
    );
    assert_eq!(error.to_string(), "ET connection failed while completing the ET handshake: Operation timed out: peer reset detail");
    assert!(error.is_retryable_initial_connect());
}

#[test]
fn short_outer_budget_is_rejected_before_connection_admission() {
    assert!(matches!(
        initialization_admission_deadline(Deadline::after(Duration::from_secs(3))),
        Err(ClientError::BootstrapTimeout(
            "reserving the ET initialization budget"
        ))
    ));
    let outer = Deadline::after(Duration::from_secs(10));
    let admission = initialization_admission_deadline(outer).unwrap();
    assert!(admission.expires_at() < outer.expires_at());
}

#[test]
fn initial_response_without_error_is_accepted() {
    assert!(accept_initial_response(
        InitialResponse {
            error: None,
            x11_ready: None,
        },
        false
    )
    .is_ok());
    assert!(accept_initial_response(
        InitialResponse {
            error: None,
            x11_ready: Some(true),
        },
        true
    )
    .is_ok());
}

#[test]
fn x11_request_rejects_server_without_x11_ready() {
    let error = accept_initial_response(
        InitialResponse {
            error: None,
            x11_ready: None,
        },
        true,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The remote etserver does not support X11 forwarding"
    );
    let error = accept_initial_response(
        InitialResponse {
            error: None,
            x11_ready: Some(false),
        },
        true,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The remote etserver does not support X11 forwarding"
    );
}

#[test]
fn connect_once_sends_terminal_close_when_x11_ready_is_missing() {
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Instant;

    use et_core::keys::{gen_id_passkey, passkey_to_key};
    use et_core::proto::{
        ConnectRequest, EtPacketType, InitialPayload, TerminalPacketType, X11ForwardRequest,
    };
    use prost::Message;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let (id, passkey) = gen_id_passkey();
    let key = passkey_to_key(&passkey).unwrap();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let _req: ConnectRequest = et_net::framing_io::read_proto_limited_deadline(
            &mut stream,
            et_net::handshake::MAX_HANDSHAKE_PROTO_LEN,
            deadline,
        )
        .unwrap();
        et_net::framing_io::write_proto_limited_deadline(
            &mut stream,
            &ConnectResponse {
                status: Some(ConnectStatus::NewClient as i32),
                ..Default::default()
            },
            et_net::handshake::MAX_HANDSHAKE_PROTO_LEN,
            deadline,
        )
        .unwrap();

        let mut conn = et_net::connection::Connection::new_server(stream, &key);
        conn.set_io_timeout(Some(Duration::from_secs(5))).unwrap();
        let init = conn.read_packet().unwrap();
        assert_eq!(init.header(), EtPacketType::InitialPayload as u8);

        let reply = InitialResponse {
            error: None,
            x11_ready: None,
        };
        conn.write_packet_live(EtPacketType::InitialResponse as u8, &reply.encode_to_vec())
            .unwrap();

        let close = conn.read_packet().unwrap();
        assert_eq!(close.header(), TerminalPacketType::TerminalClose as u8);
        assert!(close.payload().is_empty());
        assert!(conn.read_packet().is_err());
    });

    let endpoint = super::Endpoint {
        host: "127.0.0.1".to_owned(),
        port: addr.port(),
    };
    let credentials = crate::bootstrap::Credentials { id, passkey };
    let payload = InitialPayload {
        x11: Some(X11ForwardRequest {
            destination: Some(format!("et-x11:{}", "a".repeat(32))),
            cookie: Some(vec![0x5a; 16]),
            screen: Some(0),
        }),
        ..Default::default()
    };

    let error = match super::connect_once(
        &endpoint,
        &credentials,
        &payload,
        &crate::resolver::SystemResolver,
        Deadline::after(Duration::from_secs(10)),
        false,
    ) {
        Ok(_) => panic!("missing x11_ready must fail"),
        Err(error) => error,
    };
    assert_eq!(
        error.to_string(),
        "The remote etserver does not support X11 forwarding"
    );
    server.join().unwrap();
}

#[test]
fn every_non_timeout_initial_response_error_is_fatal() {
    for message in [
        "reverse forwarding failed",
        "ETRS-RF-SKIP/1 0 13",
        "anything else",
    ] {
        assert!(matches!(
            accept_initial_response(
                InitialResponse {
                    error: Some(message.to_owned()),
                    x11_ready: None,
                },
                false
            ),
            Err(ClientError::InitialResponseRejected(error)) if error == message
        ));
    }
}

#[test]
fn forwarding_timeout_uses_bootstrap_timeout_classification() {
    let message = et_net::forward::encode_forward_timeout("deadline elapsed");
    assert!(matches!(
        accept_initial_response(
            InitialResponse {
                error: Some(message),
                x11_ready: None,
            },
            false
        ),
        Err(ClientError::BootstrapTimeout("setting up forwarding"))
    ));
}

#[test]
fn fresh_bootstrap_rejects_returning_status() {
    let response = ConnectResponse {
        status: Some(ConnectStatus::ReturningClient as i32),
        error: None,
        auth_challenge: None,
        reset_proof: None,
        reset_required: None,
        reset_salt: None,
        server_software: None,
    };
    assert!(matches!(
        accept_response(response),
        Err(ClientError::ReturningSessionRequiresRecovery)
    ));
}

#[test]
fn reconnect_accepts_only_returning_or_ended_sessions() {
    assert_eq!(
        accept_reconnect_response(ConnectResponse {
            status: Some(ConnectStatus::ReturningClient as i32),
            error: None,
            auth_challenge: None,
            reset_proof: None,
            reset_required: None,
            reset_salt: None,
            server_software: None,
        })
        .unwrap(),
        ReconnectStatus::Recover { salt: None }
    );
    assert_eq!(
        accept_reconnect_response(ConnectResponse {
            status: Some(ConnectStatus::InvalidKey as i32),
            error: None,
            auth_challenge: None,
            reset_proof: None,
            reset_required: None,
            reset_salt: None,
            server_software: None,
        })
        .unwrap(),
        ReconnectStatus::SessionEnded
    );
    assert!(matches!(
        accept_reconnect_response(ConnectResponse {
            status: Some(ConnectStatus::NewClient as i32),
            error: None,
            auth_challenge: None,
            reset_proof: None,
            reset_required: None,
            reset_salt: None,
            server_software: None,
        }),
        Err(ClientError::ServerRejected { .. })
    ));
    assert!(matches!(
        accept_reconnect_response(ConnectResponse {
            status: Some(ConnectStatus::MismatchedProtocol as i32),
            error: Some("wrong".to_owned()),
            auth_challenge: None,
            reset_proof: None,
            reset_required: None,
            reset_salt: None,
            server_software: None,
        }),
        Err(ClientError::ProtocolMismatch(_))
    ));
}
