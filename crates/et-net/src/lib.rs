#![forbid(unsafe_code)]

//! TCP transport for et.rs: SocketHandler framing, Connect handshake, and a
//! blocking [`connection::Connection`] over `TcpStream`.

pub mod connection;
mod connection_error;
mod connection_nonblocking;
pub mod forward;
mod forward_endpoint;
mod forward_io;
mod forward_worker;
pub mod framing_io;
pub mod handshake;
pub mod listener;
pub mod local;
pub mod local_packet;
pub(crate) mod socks;
pub mod ssh_agent_session_bind;
#[cfg(target_os = "linux")]
pub mod terminal_socket;
#[cfg(unix)]
pub mod user_socket_ops;
pub mod x11_forward;
