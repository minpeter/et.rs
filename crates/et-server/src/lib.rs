#![forbid(unsafe_code)]

//! Secure server listeners, local terminal registration, and encrypted session routing.

pub mod diag;
pub mod idle_memory;
pub mod path;
#[cfg(unix)]
pub mod private_storage;
mod registry;
mod registry_validation;
mod router;
mod router_loop;
mod router_registration;
mod runtime;
mod runtime_accept;
mod runtime_error;
mod runtime_handle;
mod runtime_handler;
mod runtime_lifecycle;
mod runtime_state;
mod session;
mod session_slot;
mod session_table;
mod session_wait;
mod socket_path;
#[cfg(windows)]
mod socket_path_windows;
mod terminal_bridge;
#[cfg(unix)]
mod x11_authority;

pub use registry::{Registration, RegistrationError, Registry};
pub use router::{
    Router, RouterError, RouterEvent, RouterReject, MAX_PENDING_REGISTRATIONS, REGISTRATION_TIMEOUT,
};
pub use runtime::Runtime;
pub use runtime_error::RuntimeError;
pub use runtime_handle::{HandleError, RuntimeHandle};
pub use session_table::{SessionState, SessionTable, SessionTableError};
