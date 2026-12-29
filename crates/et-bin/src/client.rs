use std::ffi::OsString;
use std::time::Duration;

use et_cli::client::{ClientArgs, RemoteShellKind};
use et_cli::host::parse_positional_host;

use et_net::connection::Connection;

use crate::bootstrap::{
    build_invocation, build_jump_invocation, build_shell_probe, cmd_safe, provisional_credentials,
    validate_ssh_destination, BootstrapRequest, Credentials, JumpBootstrapRequest, RemoteShell,
};
use crate::client_environment::{
    bound_jumphost_locale_environment, bounded_locale_environment, normalize_terminal_type,
    reserved_environment_value_lengths,
};
use crate::deadline::Deadline;
use crate::error::ClientError;
use crate::initial_connect::{connect_initial, reconnect, Endpoint, ReconnectOutcome};
use crate::resolver::{EndpointResolver, SystemResolver};
use crate::ssh_config::{resolve_ssh_config_on_port, validate_ssh_config_file, SshConfigQuery};
use crate::ssh_process::{
    run_bootstrap, run_shell_probe, SshMasterTarget, SshRunner, SshSession, SystemSsh,
    UserControlPath,
};

const RECONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Capped exponential backoff schedule for transient reconnect retries
/// (100 ms -> 200 ms -> 500 ms -> 1000 ms).
const RECONNECT_BACKOFF_SCHEDULE: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ReconnectBackoff {
    step: usize,
}

impl ReconnectBackoff {
    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = RECONNECT_BACKOFF_SCHEDULE[self.step.min(RECONNECT_BACKOFF_SCHEDULE.len() - 1)];
        if self.step + 1 < RECONNECT_BACKOFF_SCHEDULE.len() {
            self.step += 1;
        }
        delay
    }

    #[cfg(any(unix, test))]
    pub(crate) fn reset(&mut self) {
        self.step = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteMode {
    bootstrap_shell: RemoteShell,
    terminal_shell: RemoteShellKind,
    terminal_path: Option<String>,
}

/// Interactive sessions without an explicit `--name` receive an auto-generated
/// `YYYYMMDD-xxxx` name unless persistence or interactive PTY mode is disabled.
fn should_auto_name_session(args: &ClientArgs) -> bool {
    args.session_name.is_none()
        && !args.no_persist
        && !args.no_terminal
        && !args.no_pty
        && !args.no_remote_command
        && args.stdio_forward.is_none()
        && args.jumphost.is_none()
        && args.command.is_none()
        && args.command_operands.is_empty()
        && !args.ctl
        && !args.background
        && args.control_path.is_none()
}

fn resolve_remote_mode(args: &ClientArgs, detected_shell: Option<RemoteShell>) -> RemoteMode {
    let bootstrap_shell = if args.remote_is_windows() {
        RemoteShell::Cmd
    } else {
        detected_shell.unwrap_or(RemoteShell::Posix)
    };
    let terminal_shell = if args.remote_shell.is_some() || args.winserver {
        args.effective_remote_shell()
    } else {
        match bootstrap_shell {
            RemoteShell::Posix => RemoteShellKind::Posix,
            RemoteShell::Cmd => RemoteShellKind::Cmd,
        }
    };
    RemoteMode {
        bootstrap_shell,
        terminal_shell,
        terminal_path: args
            .effective_terminal_path()
            .or_else(|| (bootstrap_shell == RemoteShell::Cmd).then(|| "et.exe".to_owned())),
    }
}

pub fn run(args: &[OsString]) -> Result<i32, clap::Error> {
    let mut parsed = ClientArgs::try_parse_from(
        ["et"]
            .iter()
            .map(|value| OsString::from(*value))
            .chain(args.iter().cloned()),
    )?;
    if parsed.ssh_version {
        println!(
            "OpenSSH_9.9p1 EternalTerminal_{}",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(0);
    }
    parsed.verbose = et_cli::logging::effective_verbose(parsed.verbose);
    parsed.silent = et_cli::logging::effective_silent(parsed.silent);
    #[cfg(unix)]
    if let Some(code) = crate::local_daemon::prepare(&mut parsed, args)
        .map_err(|error| clap::Error::raw(clap::error::ErrorKind::Io, error))?
    {
        return Ok(code);
    }
    // `--telemetry` is accepted for upstream compatibility and ignored:
    // et.rs never collects telemetry, and upstream prints nothing here.
    init_logging(&parsed).map_err(|error| clap::Error::raw(clap::error::ErrorKind::Io, error))?;
    let runner = SystemSsh::default();
    let resolver = SystemResolver;
    let deadline = runner.deadline();
    match run_client(&parsed, &runner, &resolver, deadline) {
        Ok(code) => Ok(code),
        Err(error) => {
            #[cfg(unix)]
            crate::local_daemon::failed(&error.to_string());
            eprintln!("et: {error}");
            Ok(error.exit_code())
        }
    }
}

fn run_client(
    args: &ClientArgs,
    runner: &dyn SshRunner,
    resolver: &dyn EndpointResolver,
    deadline: Deadline,
) -> Result<i32, ClientError> {
    #[cfg(unix)]
    if !args.print_config && args.control_path.is_some() && crate::local_mux::passenger(args) {
        if let Some(code) =
            crate::local_mux::try_run(args).map_err(|e| ClientError::Terminal(e.to_string()))?
        {
            return Ok(code);
        }
    }
    #[cfg(windows)]
    if !args.print_config
        && (args.ctl
            || args.control_path.is_some()
            || args.control_command.is_some()
            || args.background)
    {
        return Err(ClientError::Unsupported(
            "local mux/control/background sessions are not supported on Windows",
        ));
    }
    #[cfg(windows)]
    if args.stdio_forward.is_some() {
        return Err(ClientError::Unsupported(
            "-W/--stdio-forward is not supported on Windows",
        ));
    }
    if args.list_sessions {
        return crate::session_store::print_sessions();
    }
    if let Some(name) = args.attach.as_deref() {
        return crate::session_store::attach(name, args, resolver, deadline);
    }
    if let Some(name) = args.kill_named.as_deref() {
        return crate::session_store::kill(name, resolver, deadline);
    }
    let host = args
        .host
        .as_deref()
        .ok_or(ClientError::Unsupported("a destination host is required"))?;
    let destination = parse_positional_host(host, args.port)?;
    let requested_user = command_user(destination.user, args.username.clone());
    validate_ssh_destination(&destination.host, requested_user.as_deref())?;
    let ssh_config = selected_ssh_config(args)?;
    let mut query_options = session_ssh_options(args);
    if let Some(jumphost) = args.jumphost.as_deref() {
        validate_jumphost(jumphost)?;
        query_options.insert(0, format!("ProxyJump={jumphost}"));
    }
    // The destination port is ET's port, not SSH's. Resolve configuration
    // before choosing forwarding, environment budgets, or the native relay.
    let mut resolved = resolve_ssh_config_on_port(
        runner,
        SshConfigQuery {
            host_alias: &destination.host,
            requested_user: requested_user.as_deref(),
            explicit_port: args.ssh_port,
            ssh_options: &query_options,
            ssh_config: ssh_config.as_deref(),
            parse_local_forwards: true,
        },
        deadline,
    )?;
    resolved.apply_session_options(&args.session_options)?;
    if args.print_config {
        print!("{}", resolved.dump);
        return Ok(0);
    }
    let cli_control_path_override = args.control_path.is_some()
        || args.control_path_explicit_none
        || args.session_options.iter().any(|option| {
            et_cli::client::split_ssh_option(option)
                .0
                .eq_ignore_ascii_case("controlpath")
        });
    let effective = effective_ssh_args(args, &resolved)?;
    let args = &effective;
    #[cfg(unix)]
    if crate::local_mux::passenger(args) {
        if let Some(code) =
            crate::local_mux::try_run(args).map_err(|e| ClientError::Terminal(e.to_string()))?
        {
            return Ok(code);
        }
    }
    #[cfg(unix)]
    if args.ctl && !args.no_persist && !args.forward_x11 {
        if let Some(name) = args.session_name.as_deref() {
            if let Some(saved) = crate::session_store::load_for(
                name,
                &resolved.hostname,
                destination.port,
                requested_user.as_deref().or(resolved.user.as_deref()),
            )? {
                let id = saved.id.clone();
                match crate::session_store::attach_saved(saved, args, resolver, deadline) {
                    Err(error @ ClientError::ServerInvalidKey(_)) => {
                        if !crate::session_store::remove_if_matches(name, &id)? {
                            return Err(error);
                        }
                    }
                    result => return result,
                }
            }
        }
    }
    validate_bootstrap_mode(args)?;
    #[cfg(unix)]
    let local_session = match crate::local_session::prepare(args) {
        Ok(prepared) => prepared,
        Err(error) => {
            // Another auto client may have won the bind after our first probe.
            if args.control_master == Some(et_cli::client::ControlMasterMode::Auto) {
                if let Ok(Some(code)) = crate::local_mux::try_run(args) {
                    return Ok(code);
                }
            }
            return Err(error);
        }
    };
    let mut forward_config =
        crate::forward_config::build(args, std::env::var("SSH_AUTH_SOCK").ok().as_deref())?;
    forward_config.apply_ssh_config(&resolved)?;
    let x11_forward = if args.forward_x11 {
        let prepared = crate::x11_forward::prepare_x11_forward(args.trust_x11, runner, deadline)?;
        forward_config.initial_payload.x11 = Some(et_core::proto::X11ForwardRequest {
            destination: Some(prepared.destination.clone()),
            cookie: Some(prepared.proxy_cookie.to_vec()),
            screen: Some(prepared.screen),
        });
        Some(prepared)
    } else {
        None
    };
    let local_term = std::env::var("TERM").ok();
    let term = normalize_terminal_type(local_term.as_deref());
    let x11_reserved = if x11_forward.is_some() {
        &["DISPLAY", "XAUTHORITY"][..]
    } else {
        &[][..]
    };
    let reserved_environment = reserved_environment_value_lengths(
        forward_config
            .initial_payload
            .environmentvariables
            .iter()
            .map(|(name, value)| (name.as_str(), value.len())),
        forward_config
            .initial_payload
            .reversetunnels
            .iter()
            .filter_map(|request| request.environmentvariable.as_deref())
            .chain(x11_reserved.iter().copied()),
    );
    if reserved_environment.len() > crate::client_environment::MAX_ENVIRONMENT {
        return Err(
            crate::forward_config::ForwardConfigError::TooManyEnvironmentNames(
                reserved_environment.len(),
            )
            .into(),
        );
    }
    // Forwarding owns its exported names. Explicit SetEnv wins over
    // variables selected by SendEnv, including TERM overrides.
    let mut locale_environment =
        bounded_locale_environment(
            resolved.set_env.iter().cloned().chain(
                crate::client_environment::ssh_send_environment(&resolved.send_env),
            ),
            &reserved_environment,
            forward_config.initial_payload.flowcontrol,
            forward_config.initial_payload.command.as_deref(),
        )
        .map_err(crate::forward_config::ForwardConfigError::EnvironmentPacketTooLarge)?;
    if args.jumphost.is_some() {
        bound_jumphost_locale_environment(&forward_config.initial_payload, &mut locale_environment)
            .map_err(crate::forward_config::ForwardConfigError::JumphostPacketTooLarge)?;
    }

    let user = requested_user.or_else(|| resolved.user.clone());
    let ssh_session = (!args.forward_ssh_agent).then(|| {
        SshSession::start(
            runner,
            SshMasterTarget {
                host_alias: &destination.host,
                user: user.as_deref(),
                resolved_host: &resolved.hostname,
                resolved_port: resolved.port,
                jumphost: args.jumphost.as_deref(),
                user_control_path: resolved_user_control_path(&resolved, cli_control_path_override),
            },
            &args.ssh_option,
            ssh_config.as_deref(),
            deadline,
        )
    });
    let has_forwarding = !forward_config.local_sources.is_empty()
        || !forward_config.initial_payload.reversetunnels.is_empty()
        || x11_forward.is_some();
    // Bind local sources only after the encrypted session exists so accepted
    // tunnels can be multiplexed immediately (avoids pre-handshake accept races).
    let local_sources = forward_config.local_sources;
    let mut initial_payload = forward_config.initial_payload;
    validate_ssh_destination(&destination.host, user.as_deref())?;
    let probe_request = BootstrapRequest {
        user: user.clone(),
        host_alias: destination.host.clone(),
        jumphost: args.jumphost.clone(),
        terminal_path: None,
        server_fifo: None,
        kill_other_sessions: false,
        verbose: args.verbose,
        ssh_options: args.ssh_option.clone(),
        ssh_config: ssh_config.clone(),
        term: term.clone(),
        remote_shell: RemoteShell::Posix,
        session_shell: None,
    };
    let auto_detect_shell = args.remote_shell.is_none() && !args.winserver;
    let cached_shell = if auto_detect_shell {
        ssh_session
            .as_ref()
            .and_then(SshSession::cached_remote_shell)
    } else {
        None
    };
    let mut remote_mode = resolve_remote_mode(
        args,
        if auto_detect_shell {
            Some(cached_shell.unwrap_or(RemoteShell::Posix))
        } else {
            None
        },
    );
    let provisional = provisional_credentials()?;
    let make_bootstrap_request = |mode: &RemoteMode| BootstrapRequest {
        user: user.clone(),
        host_alias: destination.host.clone(),
        jumphost: args.jumphost.clone(),
        terminal_path: mode.terminal_path.clone(),
        server_fifo: args.serverfifo.clone(),
        kill_other_sessions: args.kill_other_sessions,
        verbose: args.verbose,
        ssh_options: args.ssh_option.clone(),
        ssh_config: ssh_config.clone(),
        term: term.clone(),
        remote_shell: mode.bootstrap_shell,
        session_shell: (mode.terminal_shell == RemoteShellKind::Powershell)
            .then(|| "powershell.exe".to_owned()),
    };
    let mut request = make_bootstrap_request(&remote_mode);
    let (mut credentials, mut session_binds) = match run_destination_bootstrap(
        args,
        runner,
        ssh_session.as_ref(),
        &resolved.dump,
        &request,
        &provisional,
        deadline,
    ) {
        Ok(result) => result,
        Err(initial_error) if auto_detect_shell && is_shell_mismatch_candidate(&initial_error) => {
            if cached_shell.is_some() {
                if let Some(session) = ssh_session.as_ref() {
                    session.clear_cached_remote_shell();
                }
            }
            let mut probe = build_shell_probe(&probe_request);
            // Windows cmd.exe returns exit code 255 when a piped POSIX bootstrap
            // (`printf ... | ...`) fails. When we don't already have an active
            // SSH ControlMaster, probe in BatchMode=yes so an interactive SSH
            // auth/transport 255 fails immediately without re-prompting.
            let ssh_master_active = ssh_session
                .as_ref()
                .is_some_and(SshSession::has_active_master);
            if matches!(initial_error, ClientError::SshNonZero(Some(255))) && !ssh_master_active {
                probe.args.insert(0, "-oBatchMode=yes".to_owned());
            }
            let probe_runner: &dyn SshRunner = match ssh_session.as_ref() {
                Some(session) => session,
                None => runner,
            };
            match run_shell_probe(probe_runner, &probe, deadline) {
                Ok(probed_shell) if probed_shell != remote_mode.bootstrap_shell => {
                    if let Some(session) = ssh_session.as_ref() {
                        session.cache_remote_shell(probed_shell);
                    }
                    remote_mode = resolve_remote_mode(args, Some(probed_shell));
                    request = make_bootstrap_request(&remote_mode);
                    run_destination_bootstrap(
                        args,
                        runner,
                        ssh_session.as_ref(),
                        &resolved.dump,
                        &request,
                        &provisional,
                        deadline,
                    )?
                }
                _ => return Err(initial_error),
            }
        }
        Err(initial_error) => return Err(initial_error),
    };
    if remote_mode.terminal_shell != RemoteShellKind::Posix {
        locale_environment =
            build_windows_locale_environment(&resolved, &initial_payload, args.jumphost.is_some())?;
    }
    et_cli::logging::info("etserver started");
    // Without a jumphost the ET connection goes straight to the destination.
    // With one, upstream starts a second `etterminal --jump` on the jumphost
    // and the ET session is established against the jumphost's etserver,
    // which relays to the destination.
    let mut endpoint = Endpoint {
        host: resolved.hostname,
        port: destination.port,
    };
    if let Some(jumphost) = args.jumphost.as_deref() {
        let parsed_jump = et_cli::host::parse_host_string(jumphost);
        let jump_host = parsed_jump
            .host
            .trim_matches(|c| c == '[' || c == ']')
            .to_owned();
        let jump_user = Some(parsed_jump.user.as_str()).filter(|user| !user.is_empty());
        validate_ssh_destination(&jump_host, jump_user)?;
        // An explicit `jump:2200` must reach the config query, because the
        // resolved port is part of the control-master identity and the jump
        // bootstrap emits `-p 2200`. Resolving without it would hash (and
        // start) a master for port 22 and then force the 2200 session onto it.
        let jump_explicit_port = parsed_jump
            .port_suffix
            .strip_prefix(':')
            .map(|port| {
                port.parse::<u16>()
                    .map_err(|_| et_cli::host::HostError::BadPort(port.to_owned()))
            })
            .transpose()
            .map_err(ClientError::Host)?;
        let jump_resolved = resolve_ssh_config_on_port(
            runner,
            SshConfigQuery {
                host_alias: &jump_host,
                requested_user: jump_user,
                explicit_port: jump_explicit_port,
                ssh_options: &[],
                ssh_config: ssh_config.as_deref(),
                parse_local_forwards: false,
            },
            deadline,
        )?;
        let jump_effective_user = jump_user
            .map(str::to_owned)
            .or_else(|| jump_resolved.user.clone());
        let jump_request = JumpBootstrapRequest {
            jumphost: jumphost.to_owned(),
            destination_host: endpoint.host.clone(),
            destination_port: endpoint.port,
            jump_server_fifo: args.jserverfifo.clone(),
            terminal_path: jump_terminal_path(args, remote_mode.bootstrap_shell),
            kill_other_sessions: args.kill_other_sessions,
            verbose: args.verbose,
            ssh_config: ssh_config.clone(),
            term: request.term.clone(),
        };
        // Upstream `SshSetupHandler::SetupSsh` hands the jump terminal the
        // id/passkey the destination terminal answered with: an ET C++
        // etterminal replaces the provisional `XXX` credentials with its own.
        let jump_invocation = build_jump_invocation(&jump_request, &credentials);
        if args.forward_ssh_agent {
            let (jump_credentials, jump_bind) = crate::ssh_agent_bootstrap::run_capturing(
                runner,
                &jump_invocation,
                &jump_resolved.dump,
                "jumphost",
                deadline,
            )?;
            credentials = jump_credentials;
            if let Some(bind) = jump_bind {
                session_binds.insert(0, bind);
            }
        } else {
            let jump_session = SshSession::start(
                runner,
                SshMasterTarget {
                    host_alias: &jump_host,
                    user: jump_effective_user.as_deref(),
                    resolved_host: &jump_resolved.hostname,
                    resolved_port: jump_resolved.port,
                    jumphost: None,
                    user_control_path: resolved_user_control_path(&jump_resolved, false),
                },
                &[],
                ssh_config.as_deref(),
                deadline,
            );
            credentials = run_bootstrap(&jump_session, &jump_invocation, deadline)?;
        }
        endpoint = Endpoint {
            host: jump_resolved.hostname,
            port: args.jport,
        };
        // The jumphost etserver dispatches on this flag and hands the payload
        // to the jump terminal instead of starting a shell.
        initial_payload.jumphost = Some(true);
    }
    initial_payload
        .environmentvariables
        .extend(locale_environment);
    let mut agent_forward = crate::agent_forward::AgentForward::prepare(
        args,
        &credentials.id,
        &mut initial_payload,
        {
            session_binds.extend(forward_config.ssh_agent_session_binds);
            session_binds
        },
    )?;
    et_cli::logging::info(format!("Connecting to {endpoint}"));
    let connection = connect_initial(
        &endpoint,
        &credentials,
        &initial_payload,
        resolver,
        deadline,
    )?;
    agent_forward.established();
    let mut persisted_session_name: Option<String> = None;
    if let Some(name) = args.session_name.as_deref() {
        if args.jumphost.is_none() && !args.no_pty && !args.no_persist {
            crate::session_store::save_direct(
                name,
                &endpoint.host,
                endpoint.port,
                probe_request.user.as_deref(),
                &credentials.id,
                &credentials.passkey,
            )?;
            persisted_session_name = Some(name.to_owned());
        }
    } else if should_auto_name_session(args) {
        let name = crate::session_store::make_default_session_name();
        match crate::session_store::save_direct(
            &name,
            &endpoint.host,
            endpoint.port,
            probe_request.user.as_deref(),
            &credentials.id,
            &credentials.passkey,
        ) {
            Ok(()) => persisted_session_name = Some(name),
            Err(error) => {
                et_cli::logging::warn(format!(
                    "could not persist auto-generated session '{name}': {error}"
                ));
            }
        }
    }
    #[cfg(unix)]
    crate::local_daemon::detach().map_err(|e| ClientError::Terminal(e.to_string()))?;
    et_cli::logging::verbose(1, format!("Client created with id: {}", credentials.id));
    if args.no_terminal
        && !has_forwarding
        && !args.ctl
        && args.control_path.is_none()
        && !args.no_remote_command
    {
        #[cfg(unix)]
        crate::local_daemon::ready().map_err(|e| ClientError::Terminal(e.to_string()))?;
        return Ok(0);
    }
    #[cfg(unix)]
    let (forwarder, skipped) = et_net::forward::Forwarder::start_with_origins_deadline_inline(
        local_sources,
        deadline.expires_at(),
        std::sync::Arc::new(et_net::forward::SystemForwardResolver),
    )
    .map_err(|error| ClientError::Terminal(error.to_string()))?;
    #[cfg(not(unix))]
    let (forwarder, skipped) = et_net::forward::Forwarder::start_with_origins_deadline(
        local_sources,
        deadline.expires_at(),
        std::sync::Arc::new(et_net::forward::SystemForwardResolver),
    )
    .map_err(|error| ClientError::Terminal(error.to_string()))?;
    for skipped in skipped {
        let source = skipped.request.source.unwrap_or_default();
        let label = match (source.name.as_deref(), source.port) {
            (Some(name), Some(port)) if !name.is_empty() => format!("{name}:{port}"),
            (_, Some(port)) => port.to_string(),
            (Some(name), None) => name.to_owned(),
            (None, None) => "<missing>".to_owned(),
        };
        et_cli::logging::warn(format!(
            "SSH localforward source '{label}' could not bind: {}; skipping forwarding row",
            skipped.error
        ));
    }
    agent_forward.replay(&forwarder)?;
    if let Some(x11) = x11_forward {
        forwarder
            .set_x11_forward(Some(x11))
            .map_err(|error| ClientError::Terminal(error.to_string()))?;
    }
    let local_mode = {
        #[cfg(unix)]
        {
            crate::local_session::enabled(args)
        }
        #[cfg(windows)]
        {
            false
        }
    };
    // Keystrokes read while waiting between reconnect attempts; the terminal
    // loop sends them once the session recovers, like upstream's BackedWriter.
    let reconnect_input = crate::client_terminal::ReconnectInput::default();
    let touch_name = persisted_session_name.clone();
    let touch_id = credentials.id.clone();
    let reconnect_session = |connection: &mut Connection| {
        let outcome = if local_mode {
            reconnect(
                connection,
                &endpoint,
                &credentials,
                resolver,
                Deadline::after(Duration::from_secs(2)),
            )
        } else {
            reconnect_with_retry(
                connection,
                &endpoint,
                &credentials,
                resolver,
                &reconnect_input,
            )
        }?;
        let outcome = agent_forward.reconnected(outcome)?;
        if outcome == ReconnectOutcome::Recovered {
            if let Some(name) = touch_name.as_deref() {
                let _ = crate::session_store::touch_session(name, &touch_id);
            }
        }
        Ok(outcome)
    };
    let session_ref =
        persisted_session_name
            .as_deref()
            .map(|name| crate::session_store::SessionRef {
                name,
                id: &credentials.id,
            });
    #[cfg(unix)]
    if let Some(prepared) = local_session {
        return crate::local_session::run(
            connection,
            args,
            &credentials.id,
            session_ref,
            prepared,
            forwarder,
            reconnect_session,
        );
    }
    #[cfg(unix)]
    crate::local_daemon::ready().map_err(|e| ClientError::Terminal(e.to_string()))?;
    let finish = crate::client_terminal::run(
        connection,
        crate::client_terminal::TerminalOptions {
            command: args.command.as_deref(),
            no_exit: args.no_exit,
            keepalive: args.keepalive,
            flow_control: args.flow_control,
            terminal_enabled: !args.no_terminal && args.stdio_forward.is_none(),
            lines: crate::client_terminal::RemoteLines::from(remote_mode.terminal_shell),
            connection_name: &request.host_alias,
            close_on_hangup: args.close_on_hangup,
            no_pty: args.no_pty,
            stdio_forward: args.stdio_forward.is_some(),
            reconnect_input: &reconnect_input,
            session: session_ref,
        },
        forwarder,
        reconnect_session,
    )?;
    if finish.remote_ended {
        if let Some(name) = persisted_session_name.as_deref() {
            crate::session_store::forget_ended(name, &credentials.id);
        }
    }
    Ok(finish.code)
}

/// Reconnect, retrying transient network failures until the link returns.
///
/// A laptop that slept through a Wi-Fi drop wakes with no route to the
/// server for several seconds; a single failed attempt must not kill the
/// session (upstream ET retries until the server ends the session). Raw
/// mode turns off ISIG, so Ctrl-C arrives as the 0x03 byte on stdin and is
/// honoured as "give up now" while waiting between attempts. Other input
/// read while waiting is kept in `input` for the recovered session.
fn reconnect_with_retry(
    connection: &mut Connection,
    endpoint: &Endpoint,
    credentials: &Credentials,
    resolver: &dyn EndpointResolver,
    input: &crate::client_terminal::ReconnectInput,
) -> Result<ReconnectOutcome, ClientError> {
    let mut backoff = ReconnectBackoff::default();
    retry_transient(
        || {
            reconnect(
                connection,
                endpoint,
                credentials,
                resolver,
                Deadline::after(RECONNECT_TIMEOUT),
            )
        },
        |error| {
            et_cli::logging::info(format!("reconnect attempt failed, retrying: {error}"));
            reconnect_wait_aborted(backoff.next_delay(), input)
        },
    )
}

/// Run `attempt` until it succeeds, retrying transient network errors.
/// `wait` runs between attempts and returns `true` to give up with the
/// last error; non-transient errors propagate immediately.
fn retry_transient<T>(
    mut attempt: impl FnMut() -> Result<T, ClientError>,
    mut wait: impl FnMut(&ClientError) -> bool,
) -> Result<T, ClientError> {
    loop {
        match attempt() {
            Ok(value) => return Ok(value),
            Err(error) if error.is_transient_reconnect() => {
                if wait(&error) {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

/// Wait out the retry delay. Returns `true` when the user pressed Ctrl-C.
///
/// Stdin is in raw mode, so the byte must be read to be seen. Other input
/// typed while the link is down is kept, in order, in `input`; the terminal
/// loop sends it after recovery, as upstream ET replays input it queued
/// while disconnected.
#[cfg(unix)]
fn reconnect_wait_aborted(delay: Duration, input: &crate::client_terminal::ReconnectInput) -> bool {
    use std::io::IsTerminal;
    use std::os::fd::AsFd;

    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        std::thread::sleep(delay);
        return false;
    }
    let stdout = std::io::stdout();
    if crate::client_terminal_loop::probe_stdin_poll_fallback(stdin.as_fd(), stdout.as_fd()) {
        return wait_for_interrupt(&stdout, delay, input);
    }
    wait_for_interrupt(&stdin, delay, input)
}

/// Read `stdin` for up to `delay`: `true` on Ctrl-C, otherwise every byte
/// read is appended to `input`.
#[cfg(unix)]
fn wait_for_interrupt(
    stdin: impl std::os::fd::AsFd,
    delay: Duration,
    input: &crate::client_terminal::ReconnectInput,
) -> bool {
    wait_for_interrupt_with_fallback(&stdin, None::<&std::io::Stdout>, delay, input)
}

/// EternalTerminal #947: like [`wait_for_interrupt`], switching to a readable
/// tty `fallback` (stdout) on `POLLNVAL`, and sleeping the remaining backoff
/// delay if input remains unpollable instead of tight-looping reconnects.
#[cfg(unix)]
fn wait_for_interrupt_with_fallback(
    stdin: impl std::os::fd::AsFd,
    fallback: Option<impl std::os::fd::AsFd>,
    delay: Duration,
    input: &crate::client_terminal::ReconnectInput,
) -> bool {
    wait_for_interrupt_with_poll(stdin, fallback, delay, input, |fd, timeout| {
        let mut descriptors = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        match rustix::event::poll(&mut descriptors, Some(timeout)) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(descriptors[0].revents())),
            Err(error) => Err(error),
        }
    })
}

#[cfg(unix)]
fn wait_for_interrupt_with_poll<P>(
    stdin: impl std::os::fd::AsFd,
    fallback: Option<impl std::os::fd::AsFd>,
    delay: Duration,
    input: &crate::client_terminal::ReconnectInput,
    mut poll_fd: P,
) -> bool
where
    P: FnMut(
        std::os::fd::BorrowedFd<'_>,
        &rustix::time::Timespec,
    ) -> Result<Option<rustix::event::PollFlags>, rustix::io::Errno>,
{
    use rustix::event::PollFlags;
    use rustix::time::Timespec;

    const CTRL_C: u8 = 0x03;
    let deadline = std::time::Instant::now() + delay;
    let sleep_remaining = || {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if !left.is_zero() {
            std::thread::sleep(left);
        }
    };
    let mut use_fallback = false;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let Ok(timeout) = Timespec::try_from(remaining) else {
            return false;
        };
        let active_fd = if use_fallback {
            fallback
                .as_ref()
                .expect("fallback enabled only when available")
                .as_fd()
        } else {
            stdin.as_fd()
        };
        match poll_fd(active_fd, &timeout) {
            Ok(None) => return false,
            Ok(Some(revents)) => {
                if revents.contains(PollFlags::NVAL) {
                    if !use_fallback {
                        if let Some(candidate) = fallback.as_ref() {
                            if crate::client_terminal::should_fallback_to_stdout_tty(
                                true,
                                rustix::termios::isatty(&stdin),
                                rustix::termios::isatty(candidate),
                                rustix::fs::fcntl_getfl(candidate).ok(),
                            ) {
                                use_fallback = true;
                                continue;
                            }
                        }
                    }
                    sleep_remaining();
                    return false;
                }
                if !revents.contains(PollFlags::IN) {
                    sleep_remaining();
                    return false;
                }
                // Read the descriptor directly: bytes left in std's stdin
                // buffer would be invisible to the terminal loop's poll.
                let mut bytes = [0u8; 256];
                match rustix::io::read(active_fd, &mut bytes) {
                    // EOF: stdin is gone, nothing to poll for any more.
                    Ok(0) => {
                        sleep_remaining();
                        return false;
                    }
                    Ok(count) if bytes[..count].contains(&CTRL_C) => return true,
                    Ok(count) => input.keep(&bytes[..count]),
                    Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                    Err(_) => {
                        sleep_remaining();
                        return false;
                    }
                }
            }
            Err(error) if error == rustix::io::Errno::INTR => {}
            Err(_) => {
                sleep_remaining();
                return false;
            }
        }
    }
}

#[cfg(windows)]
fn reconnect_wait_aborted(
    delay: Duration,
    _input: &crate::client_terminal::ReconnectInput,
) -> bool {
    // The Windows console loop owns stdin; a Ctrl-C abort would need a
    // console reader here. Sleep and retry: the process can still be killed,
    // and unread console input stays queued for the recovered session.
    std::thread::sleep(delay);
    false
}

/// Configure logging like upstream `TerminalClientMain`: files land in
/// `--logdir` (default temp dir) under an `etclient-<user>` prefix unless
/// `--silent` is given.
fn init_logging(args: &ClientArgs) -> std::io::Result<()> {
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_owned());
    et_cli::logging::init(et_cli::logging::LogOptions {
        directory: et_cli::logging::effective_log_directory(
            args.logdir.as_deref().map(std::path::PathBuf::from),
        ),
        prefix: format!("etclient-{user}"),
        to_stdout: args.logtostdout,
        silent: args.silent,
        append_pid: true,
        verbose: args.verbose,
        max_size: et_cli::logging::DEFAULT_MAX_LOG_SIZE,
    })?;
    et_net::ssh_agent_session_bind::install_logger(log_ssh_agent_session_bind);
    Ok(())
}

fn log_ssh_agent_session_bind(
    level: et_net::ssh_agent_session_bind::SessionBindLog,
    message: &str,
) {
    match level {
        et_net::ssh_agent_session_bind::SessionBindLog::Warning => et_cli::logging::warn(message),
        et_net::ssh_agent_session_bind::SessionBindLog::Info => et_cli::logging::info(message),
        et_net::ssh_agent_session_bind::SessionBindLog::Verbose => {
            et_cli::logging::verbose(1, message)
        }
    }
}

fn bootstrap_log_message(request: &BootstrapRequest) -> String {
    format!(
        "starting SSH bootstrap host={} options={}",
        request.host_alias,
        request.ssh_options.len()
    )
}

fn selected_ssh_config(args: &ClientArgs) -> Result<Option<String>, ClientError> {
    if args.no_ssh_config {
        return Ok(Some("none".to_owned()));
    }
    match args.ssh_config.as_deref() {
        None => Ok(None),
        Some("none") => Ok(Some("none".to_owned())),
        Some(path) => {
            validate_ssh_config_file(path)?;
            Ok(Some(path.to_owned()))
        }
    }
}

fn command_user(positional: Option<String>, option: Option<String>) -> Option<String> {
    option.or_else(|| positional.filter(|user| !user.is_empty()))
}

#[cfg(test)]
fn effective_user(
    positional: Option<String>,
    option: Option<String>,
    ssh_config: Option<String>,
) -> Option<String> {
    command_user(positional, option).or(ssh_config)
}

fn jump_terminal_path(args: &ClientArgs, destination_shell: RemoteShell) -> Option<String> {
    let path = args.terminal_path.as_deref()?;
    // A destination-only Windows executable path (e.g. `C:\...\et.exe`) cannot
    // execute on a POSIX jumphost; let the jumphost resolve `etterminal` via PATH.
    if destination_shell == RemoteShell::Cmd
        && (path.contains('\\') || path.to_ascii_lowercase().ends_with(".exe"))
    {
        return None;
    }
    Some(path.to_owned())
}

fn validate_bootstrap_mode(args: &ClientArgs) -> Result<(), ClientError> {
    #[cfg(windows)]
    if args.forward_ssh_agent {
        return Err(ClientError::Unsupported(
            "SSH agent forwarding is not supported on Windows",
        ));
    }
    if args.jserverfifo.is_some() && args.jumphost.is_none() {
        return Err(ClientError::Unsupported(
            "--jserverfifo requires --jumphost",
        ));
    }
    if let Some(jumphost) = args.jumphost.as_deref() {
        validate_jumphost(jumphost)?;
    }
    if args.no_exit && args.command.is_none() {
        return Err(ClientError::Unsupported("--no-exit requires --command"));
    }
    if args.no_remote_command
        && args
            .command
            .as_deref()
            .is_some_and(|command| !command.is_empty())
    {
        return Err(ClientError::Unsupported(
            "-N cannot be combined with a remote command",
        ));
    }
    if args.no_pty && !args.no_remote_command && args.command.as_deref().unwrap_or("").is_empty() {
        return Err(ClientError::Unsupported(
            "-T/--no-pty requires a remote command",
        ));
    }
    if args.forward_x11 {
        if args.jumphost.is_some() {
            return Err(ClientError::Unsupported(
                "X11 forwarding through an ET jumphost is unsupported",
            ));
        }
        if args.stdio_forward.is_some() || args.no_remote_command {
            return Err(ClientError::Unsupported(
                "X11 forwarding requires a remote shell or command",
            ));
        }
    }
    Ok(())
}

fn effective_ssh_args(
    args: &ClientArgs,
    config: &crate::ssh_config::ResolvedSshConfig,
) -> Result<ClientArgs, ClientError> {
    let mut args = args.clone();
    args.ssh_option = session_ssh_options(&args);
    if args.forward_x11 || args.disable_x11 {
        args.ssh_option.insert(0, "ForwardX11=no".to_owned());
    }
    if let Some(port) = args.ssh_port {
        args.ssh_option.insert(0, format!("Port={port}"));
    }
    if let Some(cipher) = &args.cipher {
        args.ssh_option.insert(0, format!("Ciphers={cipher}"));
    }
    for identity in &args.identity_files {
        args.ssh_option.push(format!("IdentityFile={identity}"));
    }
    if config.batch_mode
        && !args.ssh_option.iter().any(|option| {
            et_cli::client::split_ssh_option(option)
                .0
                .eq_ignore_ascii_case("BatchMode")
        })
    {
        args.ssh_option.push("BatchMode=yes".to_owned());
    }
    if !args.keepalive_explicit && config.server_alive_interval > 0 {
        args.keepalive = config
            .server_alive_interval
            .min(et_cli::client::MAX_KEEPALIVE);
    }
    if !args.no_remote_command && args.command.as_deref().is_none_or(str::is_empty) {
        args.command.clone_from(&config.remote_command);
    }
    args.no_terminal |= args.no_remote_command;
    args.control_master = args.control_master.or(config.control_master);
    if !args.control_path_explicit_none {
        args.control_path = args.control_path.or_else(|| config.control_path.clone());
    }
    args.control_persist = args.control_persist.or(config.control_persist);
    if config.clear_all_forwardings {
        args.tunnel.clear();
        args.reverse_tunnel.clear();
        args.dynamic.clear();
    }
    if args.jumphost.is_none() {
        args.jumphost.clone_from(&config.proxy_jump);
    }
    args.forward_ssh_agent |= config.forward_agent;
    if args.forward_ssh_agent && args.ssh_socket.is_none() {
        match config.identity_agent.as_deref() {
            Some("none") => args.forward_ssh_agent = false,
            None | Some("SSH_AUTH_SOCK") => {}
            Some(socket) => {
                // ssh -G expands ~ but leaves runtime substitutions intact.
                // Do not silently forward to a literal unresolved expression.
                if socket.is_empty() || socket.chars().any(|c| c.is_control() || "$%~".contains(c))
                {
                    return Err(ClientError::SshConfigMalformed("unsupported identityagent"));
                }
                args.ssh_socket = Some(socket.to_owned());
            }
        }
    }
    Ok(args)
}

fn resolved_user_control_path(
    resolved: &crate::ssh_config::ResolvedSshConfig,
    cli_control_path_override: bool,
) -> UserControlPath<'_> {
    if cli_control_path_override {
        return UserControlPath::Unknown;
    }
    match resolved.raw_control_path.as_deref() {
        Some(path) if path.eq_ignore_ascii_case("none") => UserControlPath::None,
        Some(path) => UserControlPath::Configured(path),
        None if resolved.saw_control_directive => UserControlPath::None,
        None => UserControlPath::Unknown,
    }
}

fn is_shell_mismatch_candidate(error: &ClientError) -> bool {
    matches!(error, ClientError::SshNonZero(Some(_)))
        || matches!(error, ClientError::MissingIdPasskeyMarker)
}

fn build_windows_locale_environment(
    resolved: &crate::ssh_config::ResolvedSshConfig,
    initial_payload: &et_core::proto::InitialPayload,
    has_jumphost: bool,
) -> Result<Vec<(String, String)>, ClientError> {
    // Windows environment variable names are case-insensitive: re-filter
    // with case-insensitive reserved-name checks and first-wins deduplication.
    let reserved = reserved_environment_value_lengths(
        std::iter::empty(),
        initial_payload
            .reversetunnels
            .iter()
            .filter_map(|request| request.environmentvariable.as_deref()),
    );
    let mut windows_names = std::collections::BTreeSet::new();
    let mut locale_environment = bounded_locale_environment(
        resolved
            .set_env
            .iter()
            .cloned()
            .chain(crate::client_environment::ssh_send_environment(
                &resolved.send_env,
            ))
            .filter(|(name, _)| {
                !reserved
                    .keys()
                    .any(|reserved| reserved.eq_ignore_ascii_case(name))
                    && windows_names.insert(name.to_ascii_uppercase())
            }),
        &reserved,
        initial_payload.flowcontrol,
        initial_payload.command.as_deref(),
    )
    .map_err(crate::forward_config::ForwardConfigError::EnvironmentPacketTooLarge)?;
    if has_jumphost {
        bound_jumphost_locale_environment(initial_payload, &mut locale_environment)
            .map_err(crate::forward_config::ForwardConfigError::JumphostPacketTooLarge)?;
    }
    Ok(locale_environment)
}

fn run_destination_bootstrap(
    args: &ClientArgs,
    runner: &dyn SshRunner,
    ssh_session: Option<&SshSession<'_>>,
    resolved_dump: &str,
    request: &BootstrapRequest,
    provisional: &Credentials,
    deadline: Deadline,
) -> Result<(Credentials, Vec<Vec<u8>>), ClientError> {
    if request.remote_shell == RemoteShell::Cmd {
        // cmd.exe cannot quote the credential line, so anything unusual in
        // TERM or the paths must be rejected before it reaches the remote.
        for value in [
            request.term.as_str(),
            provisional.id.as_str(),
            provisional.passkey.as_str(),
        ] {
            if !cmd_safe(value) {
                return Err(ClientError::Unsupported(
                    "Windows bootstrap requires alphanumeric TERM and credentials",
                ));
            }
        }
    }
    let invocation = build_invocation(request, provisional);
    et_cli::logging::verbose(1, bootstrap_log_message(request));
    // #879: the ssh that opens the connection must see the recorder. Bypass
    // the private control master for that invocation so it authenticates
    // through IdentityAgent instead of an already-open master.
    if args.forward_ssh_agent {
        let (credentials, bind) = crate::ssh_agent_bootstrap::run_capturing(
            runner,
            &invocation,
            resolved_dump,
            "destination",
            deadline,
        )?;
        Ok((credentials, bind.into_iter().collect()))
    } else {
        let session = ssh_session.expect("ssh session started when agent forwarding is disabled");
        Ok((run_bootstrap(session, &invocation, deadline)?, Vec::new()))
    }
}

/// Session `-o` scalars use the last value, while OpenSSH uses the first.
/// Put those scalars first without reversing additive forwarding/environment rows.
fn session_ssh_options(args: &ClientArgs) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut selected = Vec::new();
    for option in args.session_options.iter().rev() {
        let key = et_cli::client::split_ssh_option(option)
            .0
            .to_ascii_lowercase();
        // ET applies additive forwarding/environment options after resolution;
        // all other options must reach ssh -G so OpenSSH validates and resolves
        // their scalar precedence.
        if matches!(
            key.as_str(),
            "localforward" | "remoteforward" | "dynamicforward" | "sendenv" | "setenv" | "user"
        ) {
            continue;
        }
        if matches!(key.as_str(), "identityfile" | "certificatefile") || seen.insert(key) {
            selected.push(option.clone());
        }
    }
    selected.reverse();
    if let Some(mode) = args.control_master {
        let value = match mode {
            et_cli::client::ControlMasterMode::No => "no",
            et_cli::client::ControlMasterMode::Yes => "yes",
            et_cli::client::ControlMasterMode::Auto => "auto",
        };
        selected.insert(0, format!("ControlMaster={value}"));
    }
    if let Some(path) = &args.control_path {
        selected.insert(0, format!("ControlPath={path}"));
    }
    if let Some(persist) = args.control_persist {
        let value = if !persist.enabled {
            "no".to_owned()
        } else if persist.seconds == 0 {
            "yes".to_owned()
        } else {
            persist.seconds.to_string()
        };
        selected.insert(0, format!("ControlPersist={value}"));
    }
    selected.extend(args.ssh_option.iter().cloned());
    selected
}

/// Validate `--jumphost` as an SSH ProxyJump target (OpenSSH `-J` argument).
///
/// Rejects empty values and option-injection shapes (`-o...`) that would be
/// interpreted as extra `ssh` flags rather than a hop host.
fn validate_jumphost(jumphost: &str) -> Result<(), ClientError> {
    if jumphost.trim().is_empty() {
        return Err(ClientError::Unsupported("empty --jumphost value"));
    }
    // ET starts one native jump terminal, not a chain of native relays.
    if jumphost.contains(',') {
        return Err(ClientError::Unsupported(
            "multi-hop jumphost is unsupported",
        ));
    }
    if !jumphost
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"._-@[]:%".contains(&c))
    {
        return Err(ClientError::InvalidSshComponent("jumphost"));
    }
    let parsed = et_cli::host::parse_host_string(jumphost);
    let host = parsed
        .host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&parsed.host);
    let valid_host = if parsed.host.starts_with('[') {
        let (address, zone) = host
            .split_once('%')
            .map_or((host, None), |(address, zone)| (address, Some(zone)));
        address.parse::<std::net::Ipv6Addr>().is_ok()
            && zone.is_none_or(|zone| {
                !zone.is_empty()
                    && zone
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            })
    } else {
        host.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    let rebuilt = format!(
        "{}{}{}{}",
        parsed.user,
        if parsed.user.is_empty() { "" } else { "@" },
        parsed.host,
        parsed.port_suffix
    );
    if rebuilt != jumphost
        || host.is_empty()
        || !valid_host
        || parsed.user.contains(['[', ']', ':', '%'])
        || host.starts_with('-')
        || parsed.user.starts_with('-')
        || (!parsed.port_suffix.is_empty()
            && !parsed.port_suffix[1..]
                .parse::<u16>()
                .is_ok_and(|port| port != 0))
    {
        return Err(ClientError::InvalidSshComponent("jumphost"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_config_translates_commands_keepalive_and_bootstrap_options() {
        use et_cli::client::{ControlMasterMode, ControlPersist};
        let config = crate::ssh_config::ResolvedSshConfig {
            remote_command: Some("echo from-config".into()),
            server_alive_interval: 9,
            batch_mode: true,
            control_master: Some(ControlMasterMode::Auto),
            control_path: Some("/tmp/config-master".into()),
            control_persist: Some(ControlPersist {
                enabled: true,
                seconds: 42,
            }),
            clear_all_forwardings: true,
            ..Default::default()
        };
        let cli =
            ClientArgs::try_parse_from(["et", "-L8080:80", "-R8081:81", "-D1080", "host"]).unwrap();
        let args = effective_ssh_args(&cli, &config).unwrap();
        assert_eq!(args.command.as_deref(), Some("echo from-config"));
        assert_eq!(args.keepalive, 5);
        assert!(args.ssh_option.contains(&"BatchMode=yes".into()));
        assert!(
            args.tunnel.is_empty() && args.reverse_tunnel.is_empty() && args.dynamic.is_empty()
        );
        assert_eq!(args.control_master, config.control_master);
        assert_eq!(args.control_path, config.control_path);
        assert_eq!(args.control_persist, config.control_persist);

        let explicit = ClientArgs::try_parse_from([
            "et",
            "-k2",
            "-p2223",
            "-caes256-ctr",
            "-i/tmp/key",
            "-S/tmp/cli",
            "-oControlMaster=no",
            "host",
            "echo",
            "cli",
        ])
        .unwrap();
        let args = effective_ssh_args(&explicit, &config).unwrap();
        assert_eq!(args.command.as_deref(), Some("echo cli"));
        assert_eq!(args.keepalive, 2);
        assert_eq!(args.control_master, Some(ControlMasterMode::No));
        assert_eq!(args.control_path.as_deref(), Some("/tmp/cli"));
        for option in ["Port=2223", "Ciphers=aes256-ctr", "IdentityFile=/tmp/key"] {
            assert!(args.ssh_option.iter().any(|actual| actual == option));
        }
        let no_command = ClientArgs::try_parse_from(["et", "-NT", "host"]).unwrap();
        let args = effective_ssh_args(&no_command, &config).unwrap();
        assert_eq!(args.command, None);
        assert!(validate_bootstrap_mode(&args).is_ok());
        let payload = crate::forward_config::build(&args, None)
            .unwrap()
            .initial_payload;
        assert_eq!(payload.no_shell, Some(true));
        assert_eq!(payload.no_pty, None);
        assert_eq!(payload.command, None);
        assert_eq!(
            payload.disconnect_timeout_seconds,
            Some(et_cli::client::FORWARD_ONLY_DISCONNECT_TIMEOUT_SECONDS)
        );
        let conflict = ClientArgs::try_parse_from(["et", "-N", "host", "true"]).unwrap();
        assert!(validate_bootstrap_mode(&conflict).is_err());
        for (interval, expected) in [(0, 5), (3, 3), (5, 5), (6, 5)] {
            let config = crate::ssh_config::ResolvedSshConfig {
                server_alive_interval: interval,
                ..Default::default()
            };
            assert_eq!(
                effective_ssh_args(&cli, &config).unwrap().keepalive,
                expected
            );
        }
    }

    #[test]
    fn session_options_keep_last_scalars_and_separate_bootstrap_passthrough() {
        let args = ClientArgs::try_parse_from([
            "et",
            "-oPort=22",
            "-o",
            "Port = 23",
            "-oRemoteCommand=echo config",
            "-oLocalForward=8080:80",
            "--ssh-option",
            "Port=24",
            "--ssh-option",
            "IdentityFile=/tmp/key",
            "host",
        ])
        .unwrap();
        assert_eq!(
            session_ssh_options(&args),
            [
                "Port = 23",
                "RemoteCommand=echo config",
                "Port=24",
                "IdentityFile=/tmp/key"
            ]
        );
    }

    #[test]
    fn repeated_identity_and_certificate_options_reach_bootstrap_in_order() {
        let args = ClientArgs::try_parse_from([
            "et",
            "-oIdentityFile=/key1",
            "-oIdentityFile=/key2",
            "-oCertificateFile=/cert1",
            "-oCertificateFile=/cert2",
            "host",
        ])
        .unwrap();
        let effective = effective_ssh_args(&args, &Default::default()).unwrap();
        assert_eq!(
            effective.ssh_option,
            [
                "IdentityFile=/key1",
                "IdentityFile=/key2",
                "CertificateFile=/cert1",
                "CertificateFile=/cert2"
            ]
        );
    }

    #[test]
    fn no_pty_requires_a_command() {
        let missing = et_cli::client::ClientArgs::try_parse_from(["et", "-T", "host"]).unwrap();
        assert!(matches!(
            validate_bootstrap_mode(&missing),
            Err(ClientError::Unsupported(
                "-T/--no-pty requires a remote command"
            ))
        ));
        let present =
            et_cli::client::ClientArgs::try_parse_from(["et", "-T", "host", "true"]).unwrap();
        assert!(validate_bootstrap_mode(&present).is_ok());
    }

    #[test]
    fn x11_forwarding_rejects_unsupported_modes_and_disables_ssh_x11() {
        let jump =
            ClientArgs::try_parse_from(["et", "-X", "--jumphost", "jump.example", "host"]).unwrap();
        assert!(matches!(
            validate_bootstrap_mode(&jump),
            Err(ClientError::Unsupported(
                "X11 forwarding through an ET jumphost is unsupported"
            ))
        ));

        let no_cmd = ClientArgs::try_parse_from(["et", "-X", "-N", "host"]).unwrap();
        assert!(matches!(
            validate_bootstrap_mode(&no_cmd),
            Err(ClientError::Unsupported(
                "X11 forwarding requires a remote shell or command"
            ))
        ));

        let stdio = ClientArgs::try_parse_from(["et", "-Y", "-W", "127.0.0.1:80", "host"]).unwrap();
        assert!(matches!(
            validate_bootstrap_mode(&stdio),
            Err(ClientError::Unsupported(
                "X11 forwarding requires a remote shell or command"
            ))
        ));

        for flag in ["-X", "-Y", "-x"] {
            let cli = ClientArgs::try_parse_from(["et", flag, "host"]).unwrap();
            let effective = effective_ssh_args(&cli, &Default::default()).unwrap();
            assert!(
                effective.ssh_option.iter().any(|o| o == "ForwardX11=no"),
                "expected ForwardX11=no for {flag}"
            );
        }

        let plain = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        let effective = effective_ssh_args(&plain, &Default::default()).unwrap();
        assert!(!effective.ssh_option.iter().any(|o| o == "ForwardX11=no"));
    }

    #[test]
    fn retry_transient_retries_until_success() {
        let mut attempts = 0;
        let result = retry_transient(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(ClientError::DnsTimeout("host:2022".to_owned()))
                } else {
                    Ok(7)
                }
            },
            |error| {
                assert!(error.is_transient_reconnect());
                false
            },
        );
        assert_eq!(result.unwrap(), 7);
        assert_eq!(attempts, 3);
    }

    #[test]
    fn retry_transient_gives_up_when_wait_aborts() {
        let mut attempts = 0;
        let result = retry_transient(
            || -> Result<(), ClientError> {
                attempts += 1;
                Err(ClientError::UnreachableEndpoint {
                    endpoint: "10.10.10.10:2022".to_owned(),
                    source: std::io::Error::from(std::io::ErrorKind::TimedOut),
                })
            },
            |_| true,
        );
        assert!(matches!(
            result,
            Err(ClientError::UnreachableEndpoint { .. })
        ));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn retry_transient_propagates_fatal_errors_immediately() {
        let mut attempts = 0;
        let result = retry_transient(
            || -> Result<(), ClientError> {
                attempts += 1;
                Err(ClientError::ProtocolMismatch(None))
            },
            |_| panic!("fatal errors must not wait for a retry"),
        );
        assert!(matches!(result, Err(ClientError::ProtocolMismatch(None))));
        assert_eq!(attempts, 1);
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_wait_keeps_typed_input_in_order() {
        use std::io::Write;

        let (local, mut typed) = std::os::unix::net::UnixStream::pair().unwrap();
        let input = crate::client_terminal::ReconnectInput::default();
        typed.write_all(b"echo 1\r").unwrap();
        assert!(!wait_for_interrupt(
            &local,
            Duration::from_millis(20),
            &input
        ));
        typed.write_all(b"echo 2\r").unwrap();
        assert!(!wait_for_interrupt(
            &local,
            Duration::from_millis(20),
            &input
        ));
        let mut kept = [0u8; 64];
        let count = input.take_into(&mut kept);
        assert_eq!(&kept[..count], b"echo 1\recho 2\r");
        assert!(input.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_wait_gives_up_on_ctrl_c() {
        use std::io::Write;

        let (local, mut typed) = std::os::unix::net::UnixStream::pair().unwrap();
        let input = crate::client_terminal::ReconnectInput::default();
        typed.write_all(b"x\x03").unwrap();
        assert!(wait_for_interrupt(&local, Duration::from_secs(10), &input));
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_wait_sleeps_delay_when_input_closes() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(writer);
        let input = crate::client_terminal::ReconnectInput::default();
        let start = std::time::Instant::now();
        assert!(!wait_for_interrupt(
            &reader,
            Duration::from_millis(40),
            &input
        ));
        assert!(start.elapsed() >= Duration::from_millis(25));

        // Write-only pipe end with closed reader yields POLLERR/EBADF;
        // reconnect backoff must still sleep instead of tight-looping.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let start = std::time::Instant::now();
        assert!(!wait_for_interrupt(
            &writer,
            Duration::from_millis(40),
            &input
        ));
        assert!(start.elapsed() >= Duration::from_millis(25));
    }

    #[test]
    fn transient_reconnect_classification() {
        assert!(ClientError::DnsTimeout("h:1".to_owned()).is_transient_reconnect());
        assert!(ClientError::BootstrapTimeout("x").is_transient_reconnect());
        assert!(
            ClientError::Transport(et_net::connection::ConnError::Io(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset
            )))
            .is_transient_reconnect()
        );
        assert!(!ClientError::ProtocolMismatch(None).is_transient_reconnect());
        assert!(!ClientError::ServerRejected {
            status: None,
            message: None
        }
        .is_transient_reconnect());
        assert!(!ClientError::InvalidPasskey.is_transient_reconnect());
    }

    #[test]
    fn reconnect_backoff_escalates_caps_and_resets() {
        let mut backoff = ReconnectBackoff::default();
        assert_eq!(backoff.next_delay(), Duration::from_millis(100));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));
        assert_eq!(backoff.next_delay(), Duration::from_millis(500));
        assert_eq!(backoff.next_delay(), Duration::from_millis(1000));
        assert_eq!(backoff.next_delay(), Duration::from_millis(1000));
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(100));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));
    }

    #[test]
    fn selected_ssh_config_maps_flags_and_none() {
        let ambient = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        assert_eq!(selected_ssh_config(&ambient).unwrap(), None);

        let disabled = ClientArgs::try_parse_from(["et", "--no-ssh-config", "host"]).unwrap();
        assert_eq!(
            selected_ssh_config(&disabled).unwrap().as_deref(),
            Some("none")
        );

        let none = ClientArgs::try_parse_from(["et", "--ssh-config", "none", "host"]).unwrap();
        assert_eq!(selected_ssh_config(&none).unwrap().as_deref(), Some("none"));

        let relative =
            ClientArgs::try_parse_from(["et", "--ssh-config", "relative", "host"]).unwrap();
        assert!(matches!(
            selected_ssh_config(&relative),
            Err(ClientError::InvalidSshConfig(
                "must be an absolute path or 'none'"
            ))
        ));
    }

    #[test]
    fn username_precedence_matches_upstream() {
        assert_eq!(
            effective_user(
                Some("positional".to_string()),
                Some("option".to_string()),
                Some("config".to_string()),
            ),
            Some("option".to_string())
        );
        assert_eq!(
            effective_user(None, Some("option".to_string()), Some("config".to_string()),),
            Some("option".to_string())
        );
        assert_eq!(
            effective_user(
                Some(String::new()),
                Some("option".to_string()),
                Some("config".to_string()),
            ),
            Some("option".to_string())
        );
    }

    #[test]
    fn jumphost_validation_rejects_injection_and_empty_hops() {
        assert!(validate_jumphost("jump.example").is_ok());
        assert!(validate_jumphost("user@jump.example:22").is_ok());
        assert!(validate_jumphost("user@[::1]:2222").is_ok());
        assert!(validate_jumphost("admin@[fe80::1%eth0]:2222").is_ok());
        for invalid in [
            "jump1,user@jump2",
            "good,-evil",
            "good,",
            "[::1]extra",
            "[::1",
            "[[::1]]",
            "[hostname]",
            "host%h",
            "jump:0",
            "jump:65536",
            "jump:abc",
            "a@b@c",
            "@host",
            "jump host",
            "$(command)",
            "ssh://host",
            "jump\n",
        ] {
            assert!(validate_jumphost(invalid).is_err(), "{invalid:?}");
        }
        assert!(matches!(
            validate_jumphost(""),
            Err(ClientError::Unsupported("empty --jumphost value"))
        ));
        assert!(matches!(
            validate_jumphost("  "),
            Err(ClientError::Unsupported("empty --jumphost value"))
        ));
        assert!(matches!(
            validate_jumphost("-oProxyCommand=bad"),
            Err(ClientError::InvalidSshComponent("jumphost"))
        ));
    }

    #[test]
    fn effective_ssh_precedence_and_disabled_agent_socket() {
        let base = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        let mut config = crate::ssh_config::ResolvedSshConfig {
            proxy_jump: Some("config-jump".into()),
            forward_agent: true,
            identity_agent: Some("/tmp/config agent".into()),
            ..Default::default()
        };
        let selected = effective_ssh_args(&base, &config).unwrap();
        assert_eq!(selected.jumphost.as_deref(), Some("config-jump"));
        assert!(selected.forward_ssh_agent);
        let forward = crate::forward_config::build(&selected, Some("/tmp/env-agent")).unwrap();
        assert_eq!(
            forward.initial_payload.reversetunnels[0]
                .destination
                .as_ref()
                .unwrap()
                .name
                .as_deref(),
            Some("/tmp/config agent")
        );
        let explicit = ClientArgs::try_parse_from([
            "et",
            "--jumphost=cli-jump",
            "--ssh-socket=/tmp/cli-agent",
            "--forward-ssh-agent",
            "host",
        ])
        .unwrap();
        config.proxy_jump = Some("invalid,multi-hop".into());
        config.identity_agent = Some("none".into());
        config.forward_agent = false;
        let selected = effective_ssh_args(&explicit, &config).unwrap();
        assert_eq!(selected.jumphost.as_deref(), Some("cli-jump"));
        assert_eq!(selected.ssh_socket.as_deref(), Some("/tmp/cli-agent"));
        assert!(selected.forward_ssh_agent);
        config.forward_agent = true;
        assert!(
            !effective_ssh_args(&base, &config)
                .unwrap()
                .forward_ssh_agent
        );
        config.identity_agent = Some("SSH_AUTH_SOCK".into());
        let selected = effective_ssh_args(&base, &config).unwrap();
        assert!(selected.forward_ssh_agent);
        assert_eq!(selected.ssh_socket, None);
        assert!(crate::forward_config::build(&selected, None).is_err());
        for unsupported in ["$AGENT", "${AGENT}", "%d/agent", "", "/tmp/a\0b"] {
            config.identity_agent = Some(unsupported.into());
            assert!(effective_ssh_args(&base, &config).is_err());
            assert!(effective_ssh_args(&explicit, &config).is_ok());
        }
        config.forward_agent = false;
        assert!(
            !effective_ssh_args(&base, &config)
                .unwrap()
                .forward_ssh_agent
        );
    }

    #[test]
    fn bootstrap_log_message_never_contains_credentials() {
        let request = BootstrapRequest {
            user: Some("user".to_owned()),
            host_alias: "host.example".to_owned(),
            jumphost: None,
            terminal_path: None,
            server_fifo: None,
            kill_other_sessions: false,
            verbose: 2,
            ssh_options: vec!["Compression=yes".to_owned()],
            ssh_config: None,
            term: "xterm".to_owned(),
            remote_shell: RemoteShell::Posix,
            session_shell: None,
        };
        let credentials = Credentials {
            id: "abcdefghijklmnop".to_owned(),
            passkey: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef".to_owned(),
        };
        let message = bootstrap_log_message(&request);
        assert!(!message.contains(&credentials.id));
        assert!(!message.contains(&credentials.passkey));
        assert_eq!(
            message,
            "starting SSH bootstrap host=host.example options=1"
        );
    }

    #[test]
    fn remote_mode_refactor_preserves_bare_posix_defaults() {
        let args = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        assert_eq!(
            resolve_remote_mode(&args, None),
            RemoteMode {
                bootstrap_shell: RemoteShell::Posix,
                terminal_shell: RemoteShellKind::Posix,
                terminal_path: None,
            }
        );
    }

    #[test]
    fn remote_mode_refactor_preserves_explicit_windows_defaults() {
        let args = ClientArgs::try_parse_from(["et", "--winserver", "host"]).unwrap();
        assert_eq!(
            resolve_remote_mode(&args, Some(RemoteShell::Posix)),
            RemoteMode {
                bootstrap_shell: RemoteShell::Cmd,
                terminal_shell: RemoteShellKind::Cmd,
                terminal_path: Some("et.exe".to_owned()),
            }
        );
    }

    #[test]
    fn explicit_powershell_preserves_terminal_override() {
        let args =
            ClientArgs::try_parse_from(["et", "--remote-shell", "powershell", "host"]).unwrap();
        assert_eq!(
            resolve_remote_mode(&args, Some(RemoteShell::Posix)),
            RemoteMode {
                bootstrap_shell: RemoteShell::Cmd,
                terminal_shell: RemoteShellKind::Powershell,
                terminal_path: Some("et.exe".to_owned()),
            }
        );
    }

    #[test]
    fn bare_detected_windows_uses_cmd_defaults() {
        let args = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        assert_eq!(
            resolve_remote_mode(&args, Some(RemoteShell::Cmd)),
            RemoteMode {
                bootstrap_shell: RemoteShell::Cmd,
                terminal_shell: RemoteShellKind::Cmd,
                terminal_path: Some("et.exe".to_owned()),
            }
        );
    }

    #[test]
    fn bare_detected_posix_preserves_posix_defaults() {
        let args = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        assert_eq!(
            resolve_remote_mode(&args, Some(RemoteShell::Posix)),
            RemoteMode {
                bootstrap_shell: RemoteShell::Posix,
                terminal_shell: RemoteShellKind::Posix,
                terminal_path: None,
            }
        );
    }

    #[test]
    fn jump_terminal_path_drops_windows_destination_exe_for_posix_jumphost() {
        let args = ClientArgs::try_parse_from([
            "et",
            "-J",
            "jump",
            "--winserver",
            "--terminal-path",
            r"C:\Users\dev\AppData\Local\et\et.exe",
            "winhost",
        ])
        .unwrap();
        assert_eq!(jump_terminal_path(&args, RemoteShell::Cmd), None);

        let posix = ClientArgs::try_parse_from([
            "et",
            "-J",
            "jump",
            "--terminal-path",
            "/opt/et/bin/etterminal",
            "linhost",
        ])
        .unwrap();
        assert_eq!(
            jump_terminal_path(&posix, RemoteShell::Posix).as_deref(),
            Some("/opt/et/bin/etterminal")
        );
    }

    #[test]
    fn should_auto_name_session_excludes_non_interactive_and_opt_out_modes() {
        let interactive = ClientArgs::try_parse_from(["et", "host"]).unwrap();
        assert!(should_auto_name_session(&interactive));
        for argv in [
            &["et", "--name", "work", "host"][..],
            &["et", "--no-persist", "host"][..],
            &["et", "--no-terminal", "host"][..],
            &["et", "-T", "host", "true"][..],
            &["et", "-N", "host"][..],
            &["et", "-W", "127.0.0.1:80", "host"][..],
            &["et", "-J", "jump", "host"][..],
            &["et", "--command", "echo hi", "host"][..],
            &["et", "host", "echo", "hi"][..],
            &["et", "--ctl", "host"][..],
            &["et", "-f", "-N", "host"][..],
            &["et", "-S", "/tmp/mux.sock", "host"][..],
        ] {
            let parsed = ClientArgs::try_parse_from(argv).unwrap();
            assert!(
                !should_auto_name_session(&parsed),
                "expected no auto-generated session name for {argv:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_wait_poll_nval_falls_back_to_readable_tty_stdout() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let pair = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize::default())
            .unwrap();
        let tty_name = pair.master.tty_name().unwrap();
        let tty_in = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tty_name)
            .unwrap();
        let tty_out = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tty_name)
            .unwrap();
        let mut master = pair.master.take_writer().unwrap();
        master.write_all(b"ok\n").unwrap();

        let input = crate::client_terminal::ReconnectInput::default();
        let mut polled_fds = Vec::new();
        let aborted = wait_for_interrupt_with_poll(
            &tty_in,
            Some(&tty_out),
            Duration::from_millis(80),
            &input,
            |fd, timeout| {
                polled_fds.push(fd.as_raw_fd());
                if fd.as_raw_fd() == tty_in.as_raw_fd() {
                    return Ok(Some(rustix::event::PollFlags::NVAL));
                }
                let mut descriptors = [rustix::event::PollFd::new(
                    &fd,
                    rustix::event::PollFlags::IN,
                )];
                match rustix::event::poll(&mut descriptors, Some(timeout)) {
                    Ok(0) => Ok(None),
                    Ok(_) => Ok(Some(descriptors[0].revents())),
                    Err(error) => Err(error),
                }
            },
        );
        assert!(!aborted);
        assert!(
            polled_fds.len() >= 2,
            "expected fallback poll: {polled_fds:?}"
        );
        assert_eq!(polled_fds[0], tty_in.as_raw_fd());
        assert!(polled_fds
            .iter()
            .skip(1)
            .all(|&fd| fd == tty_out.as_raw_fd()));
        let mut kept = [0u8; 32];
        let count = input.take_into(&mut kept);
        assert_eq!(&kept[..count], b"ok\n");
    }

    #[cfg(unix)]
    #[test]
    fn reconnect_wait_poll_nval_without_fallback_sleeps_remaining_delay() {
        let (local, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let input = crate::client_terminal::ReconnectInput::default();
        let mut polls = 0usize;
        let started = std::time::Instant::now();
        let aborted = wait_for_interrupt_with_poll(
            &local,
            None::<&std::os::unix::net::UnixStream>,
            Duration::from_millis(60),
            &input,
            |_, _| {
                polls += 1;
                Ok(Some(rustix::event::PollFlags::NVAL))
            },
        );
        assert!(!aborted);
        assert_eq!(polls, 1);
        assert!(
            started.elapsed() >= Duration::from_millis(45),
            "POLLNVAL returned without sleeping backoff: {:?}",
            started.elapsed()
        );
    }
}
