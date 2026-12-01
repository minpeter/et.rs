//! Live QA: start a real session over ssh, then send an InitialPayload whose
//! reverse tunnel has neither a source nor an environment variable.
use std::net::TcpStream;
use std::process::Command;
use std::time::{Duration, Instant};

use et_core::proto::{InitialPayload, InitialResponse, PortForwardSourceRequest, SocketEndpoint};
use prost::Message;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (ssh_config, host, fifo, port) = (&args[1], &args[2], &args[3], args[4].parse::<u16>().unwrap());
    let (id, passkey) = et_core::keys::gen_id_passkey();
    let remote = format!(
        "printf '%s\\n' '{id}/{passkey}_xterm' | etterminal --verbose=0 --serverfifo={fifo}"
    );
    let out = Command::new("ssh").args(["-F", ssh_config, host, &remote]).output().unwrap();
    println!(
        "bootstrap: status={} stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let key = et_core::keys::passkey_to_key(&passkey).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let response = et_net::handshake::client_handshake(
        &mut stream, &id, &key, false, Instant::now() + Duration::from_secs(10),
    ).unwrap();
    println!(
        "ConnectResponse status={:?} serverSoftware={}",
        response.status,
        et_net::handshake::software_for_log(response.server_software.as_deref())
    );
    let mut connection = et_net::connection::Connection::new_client(stream, &key);
    let payload = InitialPayload {
        reversetunnels: vec![PortForwardSourceRequest {
            source: None,
            destination: Some(SocketEndpoint { name: Some("127.0.0.1".into()), port: Some(22) }),
            environmentvariable: None,
        }],
        ..Default::default()
    };
    connection.write_packet(253, &payload.encode_to_vec()).unwrap();
    let packet = connection.read_packet().unwrap();
    let initial = InitialResponse::decode(packet.payload()).unwrap();
    println!("INITIAL_RESPONSE header={} error={:?}", packet.header(), initial.error);
}
