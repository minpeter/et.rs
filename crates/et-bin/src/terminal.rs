use et_net::local::LocalStream;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::Parser;
use et_core::packet::Packet;
use et_core::proto::{TerminalPacketType, TerminalUserInfo};
use et_net::local_packet::{
    parse_registration_status, read_local_packet, status_packet, write_local_packet, RouterFraming,
    STARTUP_STATUS,
};
use et_server::path::select_router_path;
use prost::Message;

use crate::terminal_credentials::{parse_credential_input, CredentialInput};
use crate::terminal_pty;

const MAX_CREDENTIAL_INPUT: u64 = 4096;

#[derive(Debug, Parser)]
#[command(
    name = "etterminal",
    version = et_cli::VERSION,
    long_version = et_cli::LONG_VERSION
)]
struct TerminalArgs {
    #[arg(long)]
    serverfifo: Option<PathBuf>,
    #[arg(short = 'v', long, default_value_t = 0)]
    verbose: u8,
    #[arg(long, conflicts_with = "idpasskeyfile")]
    idpasskey: Option<String>,
    #[arg(long)]
    idpasskeyfile: Option<PathBuf>,
    #[arg(long, hide = true)]
    session_child: bool,
    #[arg(long, hide = true, requires = "session_child")]
    ready_socket: Option<PathBuf>,
    #[arg(short = 'l', long = "logdir", help = "Base directory for log files.")]
    logdir: Option<PathBuf>,
    #[arg(long = "logtostdout", help = "Write log to stdout")]
    logtostdout: bool,
    #[arg(long, help = "Run as a jumphost relay to --dsthost/--dstport")]
    jump: bool,
    #[arg(long, help = "Must be set if jump is set to true")]
    dsthost: Option<String>,
    #[arg(
        long,
        default_value_t = 2022,
        help = "Must be set if jump is set to true"
    )]
    dstport: u16,
}

pub fn run(args: &[OsString]) -> Result<i32, clap::Error> {
    let mut parsed = TerminalArgs::try_parse_from(
        ["etterminal"]
            .iter()
            .map(|value| OsString::from(*value))
            .chain(args.iter().cloned()),
    )?;
    #[cfg(unix)]
    if parsed.session_child {
        crate::detach::close_inherited_descriptors().map_err(|error| {
            clap_error(format!("could not close inherited descriptors: {error}"))
        })?;
    }
    parsed.verbose = et_cli::logging::effective_verbose(parsed.verbose);
    let log_directory = et_cli::logging::effective_log_directory(parsed.logdir.clone());
    let input = load_credentials(&parsed).map_err(clap_error)?;
    // Upstream names these logs `etterminal-<user>-<id>` (or `etjump-...`).
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_owned());
    et_cli::logging::init(et_cli::logging::LogOptions {
        directory: log_directory,
        prefix: format!(
            "{}-{user}-{}",
            if parsed.jump { "etjump" } else { "etterminal" },
            input.id
        ),
        to_stdout: parsed.logtostdout,
        silent: false,
        append_pid: true,
        verbose: parsed.verbose,
        max_size: et_cli::logging::DEFAULT_MAX_LOG_SIZE,
    })
    .map_err(|error| clap_error(error.to_string()))?;
    let router_path = select_router_path(parsed.serverfifo.as_deref())
        .map_err(|error| clap_error(error.to_string()))?;
    #[cfg(unix)]
    if parsed.session_child {
        rustix::process::setsid()
            .map_err(|error| clap_error(format!("could not create terminal session: {error}")))?;
    }
    if parsed.jump {
        return run_jump(&parsed, router_path.path(), &input);
    }
    if !parsed.session_child {
        crate::terminal_daemon::spawn(router_path.path(), &input, parsed.verbose)
            .map_err(clap_error)?;
        return print_marker(&input);
    }
    let result = (|| {
        let registration_ack = et_net::local::supports_registration_ack(router_path.path());
        let mut router = et_net::local::connect(router_path.path())
            .map_err(|error| clap_error(format!("could not connect terminal router: {error}")))?;
        let framing = register(&mut router, &input, registration_ack, false, false, None)
            .map_err(clap_error)?;
        let ready_socket = parsed
            .ready_socket
            .as_deref()
            .ok_or_else(|| clap_error("terminal session child has no readiness socket"))?;
        crate::terminal_daemon::signal(ready_socket).map_err(clap_error)?;
        let mut startup = router
            .try_clone()
            .map_err(|error| clap_error(format!("could not clone startup channel: {error}")))?;
        let resume = terminal_pty::RouterResume {
            path: router_path.path().to_path_buf(),
            id: input.id.clone(),
            passkey: input.passkey.clone(),
            had_reverse_tunnels: false,
            disconnect_timeout_seconds: None,
        };
        let result = terminal_pty::run_resuming(router, &input.term, framing, resume, |router| {
            if registration_ack {
                report_startup(router, Ok(()))?;
            }
            Ok(())
        });
        if registration_ack {
            if let Err(error) = &result {
                let _ = report_startup(&mut startup, Err(error));
            }
        }
        result.map_err(clap_error)
    })();
    if let Err(error) = &result {
        crate::terminal_daemon::fail(&error.to_string());
    }
    result
}

/// `etterminal --jump`: print the marker the client scrapes, then relay the
/// session between the local jumphost router and the final destination,
/// mirroring upstream `TerminalMain.cpp`'s `--jump` branch.
fn run_jump(
    args: &TerminalArgs,
    router_path: &std::path::Path,
    input: &CredentialInput,
) -> Result<i32, clap::Error> {
    let destination_host = args
        .dsthost
        .as_deref()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| clap_error("--dsthost must be set when --jump is used"))?
        .to_owned();
    if !args.session_child {
        // Upstream calls `DaemonCreator::createSessionLeader()` here so the
        // bootstrap ssh can return while the relay keeps running.
        crate::terminal_daemon::spawn_with_args(
            router_path,
            input,
            args.verbose,
            &[
                "--jump".to_owned(),
                format!("--dsthost={destination_host}"),
                format!("--dstport={}", args.dstport),
            ],
        )
        .map_err(clap_error)?;
        return print_marker(input);
    }
    let result = (|| {
        let registration_ack = et_net::local::supports_registration_ack(router_path);
        let mut router = et_net::local::connect(router_path)
            .map_err(|error| clap_error(format!("could not connect terminal router: {error}")))?;
        // The jumphost relay is length-prefixed packets in both directions,
        // whatever router stream framing the registration negotiated.
        register(&mut router, input, registration_ack, false, false, None).map_err(clap_error)?;
        let ready_socket = parsed_ready_socket(args)?;
        crate::terminal_daemon::signal(ready_socket).map_err(clap_error)?;
        let mut startup = router
            .try_clone()
            .map_err(|error| clap_error(format!("could not clone startup channel: {error}")))?;
        let result = crate::terminal_jump::run_with_startup(
            router,
            input,
            &destination_host,
            args.dstport,
            registration_ack,
            |router| {
                if registration_ack {
                    report_startup(router, Ok(()))?;
                }
                Ok(())
            },
        );
        if registration_ack {
            if let Err(error) = &result {
                let _ = report_startup(&mut startup, Err(error));
            }
        }
        result.map_err(clap_error)
    })();
    if let Err(error) = &result {
        crate::terminal_daemon::fail(&error.to_string());
    }
    result
}

fn parsed_ready_socket(args: &TerminalArgs) -> Result<&std::path::Path, clap::Error> {
    args.ready_socket
        .as_deref()
        .ok_or_else(|| clap_error("terminal session child has no readiness socket"))
}

fn print_marker(input: &CredentialInput) -> Result<i32, clap::Error> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "IDPASSKEY:{}/{}", input.id, input.passkey)
        .and_then(|()| output.flush())
        .map_err(|error| clap_error(format!("could not write bootstrap marker: {error}")))?;
    Ok(0)
}

fn load_credentials(args: &TerminalArgs) -> Result<CredentialInput, String> {
    if let Some(path) = args.idpasskeyfile.as_deref() {
        let mut value = String::new();
        fs::File::open(path)
            .map_err(|error| format!("could not open id/passkey file: {error}"))?
            .take(MAX_CREDENTIAL_INPUT + 1)
            .read_to_string(&mut value)
            .map_err(|error| format!("could not read id/passkey file: {error}"))?;
        if value.len() > MAX_CREDENTIAL_INPUT as usize {
            return Err("id/passkey file exceeds 4096 bytes".to_owned());
        }
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned());
        return parse_credential_input(&format!("{}_{}", value.trim(), term));
    }
    if let Some(value) = args.idpasskey.as_deref() {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_owned());
        return parse_credential_input(&format!("{value}_{term}"));
    }
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_CREDENTIAL_INPUT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read id/passkey from stdin: {error}"))?;
    if bytes.len() > MAX_CREDENTIAL_INPUT as usize {
        return Err("id/passkey input exceeds 4096 bytes".to_owned());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "id/passkey input is not UTF-8".to_owned())?;
    parse_credential_input(text.trim())
}

/// Register with the router and return how it frames the router stream.
///
/// With `registration_ack` (an et.rs etserver's capability sidecar) the
/// terminal asks for the upstream stream and reads `REGISTRATION_STATUS`:
/// et.rs 0.0.43 and older answer a bare success and keep writing
/// length-prefixed packets. Without it the router is upstream's, which never
/// answers and always writes the upstream stream.
pub(crate) fn register(
    router: &mut LocalStream,
    input: &CredentialInput,
    registration_ack: bool,
    pty_active: bool,
    had_reverse_tunnels: bool,
    disconnect_timeout_seconds: Option<i32>,
) -> Result<RouterFraming, String> {
    // Upstream uses these to chown forwarded named pipes; Windows has no
    // POSIX ids, so the session reports zero there.
    let (uid, gid) = registration_identity();
    let user = TerminalUserInfo {
        id: Some(input.id.clone()),
        passkey: Some(input.passkey.clone()),
        uid: Some(uid),
        gid: Some(gid),
        // Local-only capability sentinel, sent only after the router advertises
        // support out of band. Old routers and old terminals therefore retain
        // their original packet sequence in both mixed-version directions.
        fd: registration_ack.then_some(-6),
        disconnect_timeout_seconds,
        hadreversetunnels: had_reverse_tunnels.then_some(true),
        ptyactive: pty_active.then_some(true),
        upstream_router_stream: registration_ack.then_some(true),
        // Upstream #934: on Linux this terminal opens forwarded Unix
        // destinations from the SSH login session (TERMINAL_SOCKET_CONNECT).
        supports_socket_connect: cfg!(target_os = "linux").then_some(true),
    };
    let packet = Packet::new(
        TerminalPacketType::TerminalUserInfo as u8,
        user.encode_to_vec(),
    );
    write_local_packet(router, &packet)
        .map_err(|error| format!("could not register terminal: {error}"))?;
    if !registration_ack {
        return Ok(RouterFraming::Upstream);
    }
    router
        .set_read_timeout(Some(crate::terminal_daemon::registration_timeout()))
        .map_err(|error| format!("could not set registration acknowledgement deadline: {error}"))?;
    let acknowledgement = read_local_packet(router)
        .map_err(|error| format!("could not read registration acknowledgement: {error}"))
        .and_then(|packet| {
            parse_registration_status(&packet)
                .map_err(|error| format!("terminal registration rejected: {error}"))
        });
    let _ = router.set_read_timeout(None);
    acknowledgement
}

fn report_startup(router: &mut LocalStream, result: Result<(), &String>) -> Result<(), String> {
    let packet = status_packet(STARTUP_STATUS, result.map_err(String::as_str));
    write_local_packet(router, &packet)
        .map_err(|error| format!("could not report terminal startup: {error}"))
}

#[cfg(unix)]
fn registration_identity() -> (i64, i64) {
    (
        i64::from(rustix::process::geteuid().as_raw()),
        i64::from(rustix::process::getegid().as_raw()),
    )
}

#[cfg(windows)]
fn registration_identity() -> (i64, i64) {
    (0, 0)
}

fn clap_error(message: impl Into<String>) -> clap::Error {
    clap::Error::raw(ErrorKind::Io, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_accepts_short_and_long_verbose_flags() {
        let default = TerminalArgs::try_parse_from(["etterminal"]).unwrap();
        assert_eq!(default.verbose, 0);

        let short = TerminalArgs::try_parse_from(["etterminal", "-v", "2"]).unwrap();
        assert_eq!(short.verbose, 2);

        let attached = TerminalArgs::try_parse_from(["etterminal", "-v3"]).unwrap();
        assert_eq!(attached.verbose, 3);

        let long = TerminalArgs::try_parse_from(["etterminal", "--verbose", "4"]).unwrap();
        assert_eq!(long.verbose, 4);
    }

    #[cfg(unix)]
    #[test]
    fn terminal_registration_identity_matches_effective_peer_credentials() {
        assert_eq!(
            registration_identity(),
            (
                i64::from(rustix::process::geteuid().as_raw()),
                i64::from(rustix::process::getegid().as_raw()),
            )
        );
    }
}
