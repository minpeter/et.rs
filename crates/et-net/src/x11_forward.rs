//! Reconnectable X11 forwarding primitives (EternalTerminal #935).
//!
//! Mirrors upstream `src/terminal/forwarding/X11Forward.hpp` and server-side
//! `X11Authority` wire encoding:
//! - Synthetic `MIT-MAGIC-COOKIE-1` rewriting on the client destination socket
//!   before any bytes reach the local X server.
//! - Request validation (`et-x11:<32 alnum>`, 16-byte cookie, screen 0..=65535).
//! - `Xauthority` `FamilyWild` wire entry encoding.

use std::time::{Duration, Instant};

use et_core::crypto::constant_time_eq;
use et_core::proto::{SocketEndpoint, X11ForwardRequest};

pub const X11_FORWARD_PREFIX: &str = "et-x11:";
pub const X11_FORWARD_TOKEN_SIZE: usize = 32;
pub const X11_AUTH_PROTOCOL: &str = "MIT-MAGIC-COOKIE-1";
pub const X11_COOKIE_SIZE: usize = 16;
pub const X11_UNTRUSTED_TIMEOUT: Duration = Duration::from_secs(20 * 60);

const X11_PROTOCOL_MAJOR_VERSION: u16 = 11;
const X11_SETUP_HEADER_LEN: usize = 12;
const X11_AUTH_PROTOCOL_LEN: usize = X11_AUTH_PROTOCOL.len();
const X11_COOKIE_OFFSET: usize = X11_SETUP_HEADER_LEN + ((X11_AUTH_PROTOCOL_LEN + 3) & !3);

#[derive(Clone, PartialEq)]
pub struct X11Forward {
    pub endpoint: SocketEndpoint,
    pub destination: String,
    pub local_cookie: [u8; X11_COOKIE_SIZE],
    pub proxy_cookie: [u8; X11_COOKIE_SIZE],
    pub screen: i32,
    /// `None` for trusted (`-Y`) forwarding; `Some(deadline)` for untrusted (`-X`).
    pub expires: Option<Instant>,
}

impl std::fmt::Debug for X11Forward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Forward")
            .field("endpoint", &self.endpoint)
            .field("destination", &self.destination)
            .field("local_cookie", &"[redacted]")
            .field("proxy_cookie", &"[redacted]")
            .field("screen", &self.screen)
            .field("expires", &self.expires)
            .finish()
    }
}

impl X11Forward {
    pub fn is_expired(&self) -> bool {
        self.expires
            .is_some_and(|expires| Instant::now() >= expires)
    }
}

pub fn is_valid_x11_destination(destination: &str) -> bool {
    destination.len() == X11_FORWARD_PREFIX.len() + X11_FORWARD_TOKEN_SIZE
        && destination
            .strip_prefix(X11_FORWARD_PREFIX)
            .is_some_and(|token| token.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Validate a client's `X11ForwardRequest` on the server, matching upstream
/// `TerminalServer::runTerminal`.
pub fn validate_x11_request(
    request: &X11ForwardRequest,
    no_shell: bool,
) -> Result<(&str, &[u8], i32), &'static str> {
    let destination = request.destination.as_deref().unwrap_or("");
    let cookie = request.cookie.as_deref().unwrap_or(&[]);
    let screen = request.screen.unwrap_or(0);
    if no_shell
        || cookie.len() != X11_COOKIE_SIZE
        || !(0..=65535).contains(&screen)
        || !is_valid_x11_destination(destination)
    {
        return Err("Invalid X11 forwarding request");
    }
    Ok((destination, cookie, screen))
}

/// Error returned when an X11 setup packet is invalid, expired, or has a
/// mismatched proxy cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X11SetupRejected;

/// Rewrites the synthetic proxy cookie in the initial X11 connection setup
/// packet to the real local display cookie.
///
/// The X11 setup header and authorization can arrive split across multiple ET
/// packets. Until the setup packet is authenticated, no bytes are forwarded to
/// the local X server.
#[derive(Clone)]
pub struct X11Setup {
    proxy_cookie: [u8; X11_COOKIE_SIZE],
    local_cookie: [u8; X11_COOKIE_SIZE],
    expires: Option<Instant>,
    pending: Vec<u8>,
    complete: bool,
}

impl std::fmt::Debug for X11Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Setup")
            .field("proxy_cookie", &"[redacted]")
            .field("local_cookie", &"[redacted]")
            .field("expires", &self.expires)
            .field("pending_len", &self.pending.len())
            .field("complete", &self.complete)
            .finish()
    }
}

impl X11Setup {
    pub fn new(forward: &X11Forward) -> Self {
        Self {
            proxy_cookie: forward.proxy_cookie,
            local_cookie: forward.local_cookie,
            expires: forward.expires,
            pending: Vec::new(),
            complete: false,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Feed inbound bytes from the remote X11 client.
    ///
    /// - `Ok(None)`: still waiting for the rest of the X11 setup packet.
    /// - `Ok(Some(bytes))`: authenticated bytes ready to write to the local X11 server.
    /// - `Err(X11SetupRejected)`: invalid, mismatched, or expired setup; caller must close the
    ///   destination socket without writing anything to X11.
    pub fn rewrite(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, X11SetupRejected> {
        if self.complete {
            return Ok(Some(data.to_vec()));
        }
        self.pending.extend_from_slice(data);
        if self.pending.len() < X11_SETUP_HEADER_LEN {
            return Ok(None);
        }
        let little = match self.pending[0] {
            b'l' => true,
            b'B' => false,
            _ => return Err(X11SetupRejected),
        };
        let read16 = |offset: usize| -> u16 {
            let bytes = [self.pending[offset], self.pending[offset + 1]];
            if little {
                u16::from_le_bytes(bytes)
            } else {
                u16::from_be_bytes(bytes)
            }
        };
        if read16(2) != X11_PROTOCOL_MAJOR_VERSION
            || usize::from(read16(6)) != X11_AUTH_PROTOCOL_LEN
            || usize::from(read16(8)) != X11_COOKIE_SIZE
        {
            return Err(X11SetupRejected);
        }
        if self.pending.len() < X11_COOKIE_OFFSET + X11_COOKIE_SIZE {
            return Ok(None);
        }
        let protocol =
            &self.pending[X11_SETUP_HEADER_LEN..X11_SETUP_HEADER_LEN + X11_AUTH_PROTOCOL_LEN];
        let cookie = &self.pending[X11_COOKIE_OFFSET..X11_COOKIE_OFFSET + X11_COOKIE_SIZE];
        let expired = self
            .expires
            .is_some_and(|expires| Instant::now() >= expires);
        if protocol != X11_AUTH_PROTOCOL.as_bytes()
            || !constant_time_eq(cookie, &self.proxy_cookie)
            || expired
        {
            return Err(X11SetupRejected);
        }
        self.pending[X11_COOKIE_OFFSET..X11_COOKIE_OFFSET + X11_COOKIE_SIZE]
            .copy_from_slice(&self.local_cookie);
        self.complete = true;
        Ok(Some(std::mem::take(&mut self.pending)))
    }
}

/// Encode one `Xauthority` `FamilyWild` (0xffff) entry for `display` and
/// `cookie`, matching upstream `X11Authority::create`.
pub fn encode_xauthority_entry(display: &str, cookie: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(2 + 8 + display.len() + X11_AUTH_PROTOCOL.len() + cookie.len());
    out.extend_from_slice(&[0xff, 0xff]);
    let push_field = |buf: &mut Vec<u8>, bytes: &[u8]| {
        let len = u16::try_from(bytes.len()).expect("xauthority field length fits in u16");
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(bytes);
    };
    push_field(&mut out, b"");
    push_field(&mut out, display.as_bytes());
    push_field(&mut out, X11_AUTH_PROTOCOL.as_bytes());
    push_field(&mut out, cookie);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_setup(cookie: &[u8; X11_COOKIE_SIZE], little: bool) -> Vec<u8> {
        let mut setup = vec![0u8; 12];
        setup[0] = if little { b'l' } else { b'B' };
        let write16 = |buf: &mut [u8], offset: usize, val: u16| {
            let bytes = if little {
                val.to_le_bytes()
            } else {
                val.to_be_bytes()
            };
            buf[offset..offset + 2].copy_from_slice(&bytes);
        };
        write16(&mut setup, 2, 11);
        write16(&mut setup, 6, X11_AUTH_PROTOCOL.len() as u16);
        write16(&mut setup, 8, X11_COOKIE_SIZE as u16);
        setup.extend_from_slice(X11_AUTH_PROTOCOL.as_bytes());
        setup.extend_from_slice(&[0, 0]);
        setup.extend_from_slice(cookie);
        setup
    }

    fn sample_forward() -> X11Forward {
        X11Forward {
            endpoint: SocketEndpoint {
                name: Some("/tmp/.X11-unix/X0".to_owned()),
                port: None,
            },
            destination: format!("{X11_FORWARD_PREFIX}{}", "a".repeat(X11_FORWARD_TOKEN_SIZE)),
            local_cookie: [b'l'; X11_COOKIE_SIZE],
            proxy_cookie: [b'p'; X11_COOKIE_SIZE],
            screen: 0,
            expires: None,
        }
    }

    #[test]
    fn rewrites_split_authenticated_setup_and_passes_subsequent_data() {
        for little in [true, false] {
            let forward = sample_forward();
            let mut setup_bytes = build_setup(&forward.proxy_cookie, little);
            let mut expected = build_setup(&forward.local_cookie, little);
            expected.extend_from_slice(b"post-setup");

            let mut rewriter = X11Setup::new(&forward);
            assert_eq!(rewriter.rewrite(&setup_bytes[..8]), Ok(None));
            assert_eq!(rewriter.rewrite(&setup_bytes[8..40]), Ok(None));
            setup_bytes.extend_from_slice(b"post-setup");
            assert_eq!(rewriter.rewrite(&setup_bytes[40..]), Ok(Some(expected)));
            assert!(rewriter.is_complete());
            assert_eq!(rewriter.rewrite(b"later"), Ok(Some(b"later".to_vec())));
        }
    }

    #[test]
    fn rejects_bad_cookie_expiry_and_malformed_setup_headers() {
        for little in [true, false] {
            let forward = sample_forward();
            let base = build_setup(&forward.proxy_cookie, little);

            // Bad cookie
            let mut bad_cookie = base.clone();
            bad_cookie[X11_COOKIE_OFFSET] = b'x';
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_cookie),
                Err(X11SetupRejected)
            );

            // Expired setup
            let mut expired_forward = forward.clone();
            expired_forward.expires = Some(Instant::now());
            assert_eq!(
                X11Setup::new(&expired_forward).rewrite(&base),
                Err(X11SetupRejected)
            );

            // Invalid byte order
            let mut bad_order = base.clone();
            bad_order[0] = b'x';
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_order),
                Err(X11SetupRejected)
            );

            // Unsupported protocol major version
            let mut bad_version = base.clone();
            bad_version[if little { 2 } else { 3 }] = 10;
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_version),
                Err(X11SetupRejected)
            );

            // Wrong auth protocol length
            let mut bad_proto_len = base.clone();
            bad_proto_len[if little { 6 } else { 7 }] = (X11_AUTH_PROTOCOL.len() - 1) as u8;
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_proto_len),
                Err(X11SetupRejected)
            );

            // Wrong auth cookie length
            let mut bad_cookie_len = base.clone();
            bad_cookie_len[if little { 8 } else { 9 }] = (X11_COOKIE_SIZE - 1) as u8;
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_cookie_len),
                Err(X11SetupRejected)
            );

            // Wrong auth protocol name
            let mut bad_proto_name = base.clone();
            bad_proto_name[12 + X11_AUTH_PROTOCOL.len() - 1] = b'2';
            assert_eq!(
                X11Setup::new(&forward).rewrite(&bad_proto_name),
                Err(X11SetupRejected)
            );
        }
    }

    #[test]
    fn validates_x11_requests_matching_upstream_rules() {
        let valid = X11ForwardRequest {
            destination: Some(format!("{X11_FORWARD_PREFIX}{}", "a".repeat(32))),
            cookie: Some(vec![b'p'; X11_COOKIE_SIZE]),
            screen: Some(0),
        };
        assert!(validate_x11_request(&valid, false).is_ok());
        assert_eq!(
            validate_x11_request(&valid, true),
            Err("Invalid X11 forwarding request")
        );

        let mut short_cookie = valid.clone();
        short_cookie.cookie = Some(b"short".to_vec());
        assert!(validate_x11_request(&short_cookie, false).is_err());

        let mut neg_screen = valid.clone();
        neg_screen.screen = Some(-1);
        assert!(validate_x11_request(&neg_screen, false).is_err());

        let mut big_screen = valid.clone();
        big_screen.screen = Some(70000);
        assert!(validate_x11_request(&big_screen, false).is_err());

        let mut bad_prefix = valid.clone();
        bad_prefix.destination = Some(format!("badpfx:{}", "a".repeat(32)));
        assert!(validate_x11_request(&bad_prefix, false).is_err());

        let mut non_alnum = valid.clone();
        non_alnum.destination = Some(format!("{X11_FORWARD_PREFIX}{}!", "a".repeat(31)));
        assert!(validate_x11_request(&non_alnum, false).is_err());
    }

    #[test]
    fn encodes_xauthority_family_wild_wire_entry() {
        let cookie = b"PROXYCOOKIE67890";
        let bytes = encode_xauthority_entry("42", cookie);
        let mut expected = vec![0xff, 0xff, 0x00, 0x00, 0x00, 0x02, b'4', b'2', 0x00, 18];
        expected.extend_from_slice(b"MIT-MAGIC-COOKIE-1");
        expected.extend_from_slice(&[0x00, 16]);
        expected.extend_from_slice(cookie);
        assert_eq!(bytes, expected);
    }

    #[test]
    fn debug_redacts_x11_cookies() {
        let forward = sample_forward();
        let forward_debug = format!("{forward:?}");
        assert!(forward_debug.contains("[redacted]"));
        assert!(!forward_debug.contains("112, 112, 112"));
        assert!(!forward_debug.contains("108, 108, 108"));

        let mut setup = X11Setup::new(&forward);
        assert_eq!(setup.rewrite(&[b'l', 0, 11, 0]), Ok(None));
        let setup_debug = format!("{setup:?}");
        assert!(setup_debug.contains("[redacted]"));
        assert!(setup_debug.contains("pending_len: 4"));
        assert!(!setup_debug.contains("112, 112, 112"));
        assert!(!setup_debug.contains("108, 108, 108"));
    }
}
