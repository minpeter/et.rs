//! Client-side local DISPLAY parsing and `xauth` cookie preparation
//! (EternalTerminal #935).
//!
//! Mirrors upstream `prepareX11Forward` in `src/terminal/TerminalClientMain.cpp`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::path::PathBuf;
use std::time::Instant;

use et_core::proto::SocketEndpoint;
use et_net::x11_forward::{
    X11Forward, X11_AUTH_PROTOCOL, X11_COOKIE_SIZE, X11_FORWARD_PREFIX, X11_UNTRUSTED_TIMEOUT,
};

use crate::bootstrap::{InvocationCompletion, SshInvocation};
use crate::deadline::Deadline;
use crate::error::ClientError;
use crate::ssh_process::{run_checked, SshRunner};

#[cfg_attr(windows, allow(dead_code))]
struct TempAuthorityDir(PathBuf);

#[cfg_attr(windows, allow(dead_code))]
impl TempAuthorityDir {
    fn create() -> Result<Self, &'static str> {
        let base = std::env::temp_dir();
        for _ in 0..16 {
            let (suffix, _) = et_core::keys::gen_id_passkey();
            let candidate = base.join(format!("et_xauth_{}", &suffix[..6]));
            #[cfg_attr(windows, allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => break,
            }
        }
        Err("Could not create a local X11 authority directory")
    }

    fn authority_path(&self) -> PathBuf {
        self.0.join("authority")
    }
}

impl Drop for TempAuthorityDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Parse local `DISPLAY` into the local X11 server `SocketEndpoint` and screen
/// number, matching upstream's regex:
/// `(\[[A-Za-z0-9_.:-]+\]|[A-Za-z0-9_.-]*):([0-9]{1,5})(?:\.([0-9]{1,5}))?`
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_local_display(display: &str) -> Result<(SocketEndpoint, i32), &'static str> {
    if display.is_empty() {
        return Err("X11 forwarding requires a local DISPLAY");
    }
    let Some((host, rest)) = display.rsplit_once(':') else {
        return Err("Unsupported local X11 DISPLAY format");
    };
    let valid_host = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    } else {
        host.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !valid_host {
        return Err("Unsupported local X11 DISPLAY format");
    }
    let (num_str, screen_str) = match rest.split_once('.') {
        Some((num, screen)) => (num, Some(screen)),
        None => (rest, None),
    };
    let valid_digits =
        |s: &str| (1..=5).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    if !valid_digits(num_str) || screen_str.is_some_and(|s| !valid_digits(s)) {
        return Err("Unsupported local X11 DISPLAY format");
    }
    let number: u32 = num_str
        .parse()
        .map_err(|_| "Invalid local X11 DISPLAY number or screen")?;
    let screen: u32 = match screen_str {
        Some(s) => s
            .parse()
            .map_err(|_| "Invalid local X11 DISPLAY number or screen")?,
        None => 0,
    };
    if number > 59535 || screen > 65535 {
        return Err("Invalid local X11 DISPLAY number or screen");
    }
    let endpoint = if host.is_empty() || host == "unix" {
        SocketEndpoint {
            name: Some(format!("/tmp/.X11-unix/X{number}")),
            port: None,
        }
    } else {
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        SocketEndpoint {
            name: Some(clean_host.to_owned()),
            port: Some((6000 + number) as i32),
        }
    };
    Ok((endpoint, screen as i32))
}

/// Extract the first valid 16-byte `MIT-MAGIC-COOKIE-1` from `xauth list` output.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_xauth_cookie(output: &str) -> Option<[u8; X11_COOKIE_SIZE]> {
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_address), Some(protocol), Some(hex_cookie), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if protocol != X11_AUTH_PROTOCOL || hex_cookie.len() != X11_COOKIE_SIZE * 2 {
            continue;
        }
        if let Some(cookie) = decode_hex_cookie(hex_cookie) {
            return Some(cookie);
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
fn decode_hex_cookie(hex: &str) -> Option<[u8; X11_COOKIE_SIZE]> {
    let bytes = hex.as_bytes();
    if bytes.len() != X11_COOKIE_SIZE * 2 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; X11_COOKIE_SIZE];
    for (index, slot) in out.iter_mut().enumerate() {
        let hi = nibble(bytes[index * 2])?;
        let lo = nibble(bytes[index * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(windows)]
pub fn prepare_x11_forward(
    _trusted: bool,
    _runner: &dyn SshRunner,
    _deadline: Deadline,
) -> Result<X11Forward, ClientError> {
    Err(ClientError::Terminal(
        "X11 forwarding is unavailable on Windows clients".to_owned(),
    ))
}

#[cfg(unix)]
pub fn prepare_x11_forward(
    trusted: bool,
    runner: &dyn SshRunner,
    deadline: Deadline,
) -> Result<X11Forward, ClientError> {
    let display = std::env::var("DISPLAY").ok();
    prepare_x11_forward_with_display(display.as_deref(), trusted, runner, deadline)
}

#[cfg_attr(windows, allow(dead_code))]
pub fn prepare_x11_forward_with_display(
    display: Option<&str>,
    trusted: bool,
    runner: &dyn SshRunner,
    deadline: Deadline,
) -> Result<X11Forward, ClientError> {
    let display = display.filter(|value| !value.is_empty()).ok_or_else(|| {
        ClientError::Terminal("X11 forwarding requires a local DISPLAY".to_owned())
    })?;
    let (endpoint, screen) = parse_local_display(display)
        .map_err(|message| ClientError::Terminal(message.to_owned()))?;
    let mut args = Vec::new();
    let _temp_dir;
    let expires;
    if !trusted {
        let temp_dir = TempAuthorityDir::create()
            .map_err(|message| ClientError::Terminal(message.to_owned()))?;
        let auth_path = temp_dir.authority_path();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&auth_path).map_err(|_| {
            ClientError::Terminal("Could not create a local X11 authority file".to_owned())
        })?;
        let path_str = auth_path.to_string_lossy().into_owned();
        // Give the local X server slightly longer than ET's admission window.
        expires = Some(Instant::now() + X11_UNTRUSTED_TIMEOUT);
        let generate = SshInvocation {
            program: "xauth".to_owned(),
            args: vec![
                "-f".to_owned(),
                path_str.clone(),
                "generate".to_owned(),
                display.to_owned(),
                ".".to_owned(),
                "untrusted".to_owned(),
                "timeout".to_owned(),
                (X11_UNTRUSTED_TIMEOUT.as_secs() + 60).to_string(),
            ],
            operation: "generating an untrusted X11 cookie",
            completion: InvocationCompletion::Exit,
            control_path: None,
        };
        let _ = run_checked(runner, &generate, deadline)?;
        args.push("-f".to_owned());
        args.push(path_str);
        _temp_dir = Some(temp_dir);
    } else {
        expires = None;
        _temp_dir = None;
    }
    args.push("list".to_owned());
    args.push(display.to_owned());
    let list = SshInvocation {
        program: "xauth".to_owned(),
        args,
        operation: "reading local X11 authority",
        completion: InvocationCompletion::Exit,
        control_path: None,
    };
    let output = run_checked(runner, &list, deadline)?;
    let stdout = String::from_utf8_lossy(&output);
    let local_cookie = parse_xauth_cookie(&stdout).ok_or_else(|| {
        ClientError::Terminal(
            if trusted {
                "xauth found no local X11 cookie"
            } else {
                "xauth could not generate an untrusted X11 cookie"
            }
            .to_owned(),
        )
    })?;
    let (_, token) = et_core::keys::gen_id_passkey();
    let destination = format!("{X11_FORWARD_PREFIX}{token}");
    let proxy_cookie = et_core::crypto::random_bytes::<X11_COOKIE_SIZE>();
    Ok(X11Forward {
        endpoint,
        destination,
        local_cookie,
        proxy_cookie,
        screen,
        expires,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_process::SshOutput;
    use std::cell::RefCell;
    use std::time::Duration;

    struct ScriptedRunner<F> {
        invocations: RefCell<Vec<SshInvocation>>,
        handler: F,
    }

    impl<F> ScriptedRunner<F>
    where
        F: Fn(&SshInvocation) -> Vec<u8>,
    {
        fn new(handler: F) -> Self {
            Self {
                invocations: RefCell::new(Vec::new()),
                handler,
            }
        }
    }

    impl<F> SshRunner for ScriptedRunner<F>
    where
        F: Fn(&SshInvocation) -> Vec<u8>,
    {
        fn run(
            &self,
            invocation: &SshInvocation,
            _deadline: Deadline,
        ) -> Result<SshOutput, ClientError> {
            self.invocations.borrow_mut().push(invocation.clone());
            Ok(SshOutput {
                status: None,
                stdout: (self.handler)(invocation),
            })
        }
    }

    #[test]
    fn parses_local_display_formats_and_rejects_invalid() {
        assert_eq!(
            parse_local_display(""),
            Err("X11 forwarding requires a local DISPLAY")
        );
        assert_eq!(
            parse_local_display("not-a-display"),
            Err("Unsupported local X11 DISPLAY format")
        );
        assert_eq!(
            parse_local_display(":60000"),
            Err("Invalid local X11 DISPLAY number or screen")
        );
        assert_eq!(
            parse_local_display(":0.70000"),
            Err("Invalid local X11 DISPLAY number or screen")
        );

        assert_eq!(
            parse_local_display(":0"),
            Ok((
                SocketEndpoint {
                    name: Some("/tmp/.X11-unix/X0".to_owned()),
                    port: None,
                },
                0
            ))
        );
        assert_eq!(
            parse_local_display("unix:2.1"),
            Ok((
                SocketEndpoint {
                    name: Some("/tmp/.X11-unix/X2".to_owned()),
                    port: None,
                },
                1
            ))
        );
        assert_eq!(
            parse_local_display("localhost:10.2"),
            Ok((
                SocketEndpoint {
                    name: Some("localhost".to_owned()),
                    port: Some(6010),
                },
                2
            ))
        );
        assert_eq!(
            parse_local_display("[::1]:3"),
            Ok((
                SocketEndpoint {
                    name: Some("::1".to_owned()),
                    port: Some(6003),
                },
                0
            ))
        );
    }

    #[test]
    fn parses_valid_xauth_cookie_and_ignores_malformed_lines() {
        let output = "\
short line
host/unix:0 WRONG-PROTO 0123456789abcdef0123456789abcdef
host/unix:0 MIT-MAGIC-COOKIE-1 0123
host/unix:0 MIT-MAGIC-COOKIE-1 0123456789abcdef0123456789abcdef extra
host/unix:0 MIT-MAGIC-COOKIE-1 zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz
";
        assert_eq!(parse_xauth_cookie(output), None);

        let with_valid =
            format!("{output}host/unix:0  MIT-MAGIC-COOKIE-1  0123456789abcdef0123456789abcdef\n");
        assert_eq!(
            parse_xauth_cookie(&with_valid),
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef,
            ])
        );
    }

    #[test]
    fn prepares_trusted_and_untrusted_x11_and_cleans_up_temp_authority() {
        let valid_cookie = "0123456789abcdef0123456789abcdef";
        let deadline = Deadline::after(Duration::from_secs(10));

        // Trusted mode
        let runner = ScriptedRunner::new(|inv| {
            assert_eq!(inv.program, "xauth");
            assert_eq!(inv.args, ["list", "unix:2.1"]);
            format!("ignored\nhost/unix:2  MIT-MAGIC-COOKIE-1  {valid_cookie}\n").into_bytes()
        });
        let trusted =
            prepare_x11_forward_with_display(Some("unix:2.1"), true, &runner, deadline).unwrap();
        assert_eq!(trusted.screen, 1);
        assert_eq!(trusted.endpoint.name.as_deref(), Some("/tmp/.X11-unix/X2"));
        assert_eq!(trusted.endpoint.port, None);
        assert!(trusted.expires.is_none());
        assert!(et_net::x11_forward::is_valid_x11_destination(
            &trusted.destination
        ));

        // Untrusted mode: generates temp authority, lists it, and cleans up dir.
        let temp_dir_seen = RefCell::new(None::<PathBuf>);
        let runner = ScriptedRunner::new(|inv| {
            assert_eq!(inv.program, "xauth");
            assert_eq!(inv.args[0], "-f");
            let auth_path = PathBuf::from(&inv.args[1]);
            *temp_dir_seen.borrow_mut() = Some(auth_path.parent().unwrap().to_path_buf());
            if inv.args[2] == "generate" {
                assert_eq!(
                    inv.args,
                    [
                        "-f",
                        &inv.args[1],
                        "generate",
                        ":0",
                        ".",
                        "untrusted",
                        "timeout",
                        "1260",
                    ]
                );
                Vec::new()
            } else {
                assert_eq!(inv.args, ["-f", &inv.args[1], "list", ":0"]);
                format!("host/unix:0  MIT-MAGIC-COOKIE-1  {valid_cookie}\n").into_bytes()
            }
        });
        let untrusted =
            prepare_x11_forward_with_display(Some(":0"), false, &runner, deadline).unwrap();
        assert!(untrusted.expires.is_some());
        let dir = temp_dir_seen.into_inner().unwrap();
        assert!(!dir.exists(), "temp xauth directory was not cleaned up");

        // Untrusted mode failure still cleans up temp dir and reports exact error.
        let temp_dir_seen = RefCell::new(None::<PathBuf>);
        let runner = ScriptedRunner::new(|inv| {
            if inv.args.first().map(String::as_str) == Some("-f") {
                *temp_dir_seen.borrow_mut() =
                    Some(PathBuf::from(&inv.args[1]).parent().unwrap().to_path_buf());
            }
            Vec::new()
        });
        let error =
            prepare_x11_forward_with_display(Some(":0"), false, &runner, deadline).unwrap_err();
        assert_eq!(
            error.to_string(),
            "xauth could not generate an untrusted X11 cookie"
        );
        let dir = temp_dir_seen.into_inner().unwrap();
        assert!(!dir.exists(), "temp xauth directory leaked after failure");

        // Trusted mode missing cookie reports exact error.
        let runner = ScriptedRunner::new(|_| Vec::new());
        let error =
            prepare_x11_forward_with_display(Some(":0"), true, &runner, deadline).unwrap_err();
        assert_eq!(error.to_string(), "xauth found no local X11 cookie");
    }

    #[cfg(windows)]
    #[test]
    fn windows_client_rejects_x11_forwarding() {
        let runner = ScriptedRunner::new(|_| Vec::new());
        let deadline = Deadline::after(Duration::from_secs(10));
        let error = prepare_x11_forward(false, &runner, deadline).unwrap_err();
        assert_eq!(
            error.to_string(),
            "X11 forwarding is unavailable on Windows clients"
        );
    }
}
