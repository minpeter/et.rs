//! `etctl` role: client-side control CLI for backgrounded `et --ctl` sessions.
//!
//! Port of upstream EternalTerminal `src/terminal/EtctlMain.cpp` (#820, #895,
//! #929, #931), integrated as a busybox role (`etctl` symlink or `et etctl`).

use std::ffi::OsString;

const OVERVIEW: &str = "\
Control backgrounded Eternal Terminal (et --ctl) sessions
Usage:
  etctl <command> [args]

  Open a reconnectable session in the background, then read its output and
  send it input. Run 'etctl <command> --help' for a command's options.
  NAME is a session name (its socket lives under ~/.et/control) or a socket path.

  open        start a control session in the background (idempotent)
  kill        force-stop a session daemon (key NAME eof ends it cleanly)

  run         run a command; capture its verbatim output + exit code
  read        read output (non-destructive)
  expect      wait for a pattern in the output
  write       inject raw input bytes (no newline)
  writeln     inject a line (or a hidden password)

  key         inject named keys (arrows, interrupt, eof, ...)
  wait        wait until output goes quiet

  resize      set terminal size
  sniff       tap the byte exchange (sent + received)
  observe     watch the live screen (read-only)
  attach      attach interactively (Ctrl-] to detach)

  sessions    list control sessions (+ saved ones with no socket)
  info        show session status
  gc          remove dead session sockets

  -h, --help     show this overview (or `etctl <command> --help`)
  -v, --version  print the etctl version
";

pub fn run(args: &[OsString]) -> Result<i32, clap::Error> {
    let Some(first) = args.first().and_then(|s| s.to_str()) else {
        eprint!("{OVERVIEW}");
        return Ok(2);
    };
    match first {
        "-h" | "--help" => {
            eprint!("{OVERVIEW}");
            return Ok(0);
        }
        "-v" | "--version" | "version" => {
            println!("etctl {}", et_cli::LONG_VERSION);
            return Ok(0);
        }
        _ => {}
    }

    #[cfg(unix)]
    {
        unix::run(first, args)
    }
    #[cfg(not(unix))]
    {
        if first == "help" {
            eprint!("{OVERVIEW}");
            return Ok(0);
        }
        eprintln!("etctl: control sessions (--ctl / etctl) are not supported on Windows");
        Ok(1)
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::fs;
    use std::io::{self, IsTerminal, Write};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use clap::{CommandFactory, Parser};
    use et_core::proto::TerminalInfo;
    use prost::Message;
    use regex::bytes::Regex;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::termios::{tcgetattr, tcgetwinsize, tcsetattr, LocalModes, OptionalActions};

    use crate::etctl_run::{cmd_run, remove_framing_cache, RunOverride};
    use crate::etctl_text::{escape_bytes, host_part, humanize_duration, key_to_bytes, strip_ansi};
    use crate::etctl_wire::{
        decode_read_resp, decode_transcript_resp, duration_from_secs, encode_cursor, one_shot,
        parse_non_negative_secs, session_alive, session_field, session_head_cursor, session_info,
        sleep_interruptible, stdout_broken, wait_session_gone, write_stdout_all, ScrollbackRead,
        CTL_INFO, CTL_KILL, CTL_READ, CTL_RESIZE, CTL_SNIFF, CTL_WRITE, CTL_WRITE_SECRET,
    };
    use crate::local_control;
    use crate::local_ipc;

    const OPEN_HELP: &str = "\
Start a control session in the background (idempotent).
Usage:
  etctl open NAME [user@]host[:port] [OPTION...]

  -h, --help  Print help
  ...         Passed through to et (see `et --help`); --command
              is merged into the session's setup

  NAME is the session name (etctl supplies et's --name);
  if NAME is already running it does nothing.  HOST comes
  before any et options.
";

    const GC_HELP: &str = "\
etctl gc [--idle [DUR]] [--force]
  Remove dead session sockets (a daemon that has exited leaves a
  stale socket), and remove stale control files from the
  saved-session directory.  With --idle, also end live sessions
  idle longer than DUR (default 8h; e.g. 30m, 6h, 2d, 1w): eof first,
  then a forced stop if it doesn't exit within a few seconds.
  --force skips the graceful eof and stops idle sessions outright.
";

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl sessions",
        about = "List control sessions, and saved sessions with no control socket.",
        disable_version_flag = true
    )]
    struct SessionsArgs {}

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl info",
        about = "Show session status (liveness, link, size, cursor).",
        disable_version_flag = true
    )]
    struct InfoArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl attach",
        about = "Attach interactively (Ctrl-] to detach).",
        disable_version_flag = true
    )]
    struct AttachArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            allow_hyphen_values = true,
            help = "Start at byte offset N (default: oldest retained)"
        )]
        cursor: Option<i64>,
        #[arg(long, help = "Start at the current head (only show new output)")]
        tail: bool,
        #[arg(
            long = "no-resize",
            help = "Don't match the session's size to this terminal"
        )]
        no_resize: bool,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl observe",
        about = "Watch the live screen, read-only (Ctrl-C/Ctrl-] to detach).",
        disable_version_flag = true
    )]
    struct ObserveArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            allow_hyphen_values = true,
            help = "Start at byte offset N (default: oldest retained)"
        )]
        cursor: Option<i64>,
        #[arg(long, help = "Start at the current head (only show new output)")]
        tail: bool,
        #[arg(
            long = "no-resize",
            help = "Don't match the session's size to this terminal"
        )]
        no_resize: bool,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl kill",
        about = "Force-stop a session's local daemon.",
        disable_version_flag = true
    )]
    struct KillArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "10",
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Block until the session has actually ended (default 10s, --wait=S)"
        )]
        wait: Option<f64>,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl read",
        about = "Read session output without consuming it.",
        disable_version_flag = true
    )]
    struct ReadArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            allow_hyphen_values = true,
            help = "Start at byte offset N (default: oldest retained)"
        )]
        cursor: Option<i64>,
        #[arg(long, help = "Remove ANSI escape sequences")]
        strip: bool,
        #[arg(long, help = "Tail new output until interrupted (Ctrl-C)")]
        follow: bool,
        #[arg(
            long,
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Wait up to S seconds for new output"
        )]
        timeout: Option<f64>,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl sniff",
        about = "Tap the byte exchange (sent input + received output).",
        disable_version_flag = true
    )]
    struct SniffArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            allow_hyphen_values = true,
            help = "Start at byte offset N (default: oldest retained)"
        )]
        cursor: Option<i64>,
        #[arg(long, help = "Start at the current head (only show new records)")]
        tail: bool,
        #[arg(long, help = "Keep streaming the exchange until interrupted (Ctrl-C)")]
        follow: bool,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl wait",
        about = "Wait until the session output goes quiet.",
        disable_version_flag = true
    )]
    struct WaitArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            long,
            default_value_t = 0.5,
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Required quiet period in seconds"
        )]
        idle: f64,
        #[arg(
            long,
            default_value_t = 30.0,
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Seconds before giving up"
        )]
        timeout: f64,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl write",
        about = "Inject raw input bytes (a TEXT arg, or stdin).",
        disable_version_flag = true
    )]
    struct WriteArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(
            value_name = "TEXT",
            allow_hyphen_values = true,
            help = "Text to send (raw, no newline added)"
        )]
        text: Option<String>,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl writeln",
        about = "Inject a line of input (or a hidden password).",
        disable_version_flag = true
    )]
    struct WritelnArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(value_name = "TEXT", allow_hyphen_values = true, help = "Text to send")]
        text: Option<String>,
        #[arg(long, help = "Read the line hidden without echo (e.g. a password)")]
        secret: bool,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl key",
        about = "Inject named keys (arrows, function keys, interrupt/eof, ...).",
        disable_version_flag = true
    )]
    struct KeyArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(value_name = "KEY", required = true, num_args = 1.., help = "Keys to send")]
        keys: Vec<String>,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl run",
        about = "Run a command; print its output verbatim, exit with its code.",
        disable_version_flag = true
    )]
    struct RunArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(value_name = "CMD", help = "Command to run")]
        cmd: String,
        #[arg(
            long,
            default_value_t = 60.0,
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Seconds before giving up"
        )]
        timeout: f64,
        #[arg(
            long,
            default_value = "auto",
            value_name = "MODE",
            help = "Run framing: auto, osc133, or mark"
        )]
        framing: String,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl expect",
        about = "Wait for a pattern to appear in the output.",
        disable_version_flag = true
    )]
    struct ExpectArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(value_name = "PATTERN", help = "Regex (or literal with --exact)")]
        pattern: String,
        #[arg(
            long,
            default_value_t = 30.0,
            value_name = "S",
            value_parser = parse_non_negative_secs,
            help = "Seconds before giving up"
        )]
        timeout: f64,
        #[arg(
            long = "from-start",
            help = "Also scan retained scrollback, not just new output"
        )]
        from_start: bool,
        #[arg(long, help = "Match PATTERN as a literal substring, not a regex")]
        exact: bool,
        #[arg(
            long,
            allow_hyphen_values = true,
            value_name = "N",
            help = "Scan output from byte offset N"
        )]
        cursor: Option<i64>,
    }

    #[derive(Parser, Debug)]
    #[command(
        name = "etctl resize",
        about = "Set the session's terminal size.",
        disable_version_flag = true
    )]
    struct ResizeArgs {
        #[arg(value_name = "NAME", help = "Session name or socket path")]
        name: String,
        #[arg(value_name = "ROWS", help = "Rows")]
        rows: i32,
        #[arg(value_name = "COLS", help = "Columns")]
        cols: i32,
    }

    struct SigGuard(Option<signal_hook::SigId>);
    impl Drop for SigGuard {
        fn drop(&mut self) {
            if let Some(id) = self.0.take() {
                signal_hook::low_level::unregister(id);
            }
        }
    }

    /// Async-signal-safe self-pipe + flag watcher so `poll()` wakes immediately
    /// on `SIGINT`/`SIGTERM`/`SIGHUP` even with `SA_RESTART`, guaranteeing that
    /// terminal guards (`ECHO`, raw mode) always restore and cancelled stdin
    /// input is never transmitted.
    struct SignalWatcher {
        ids: Vec<signal_hook::SigId>,
        interrupted: Arc<AtomicBool>,
        sigint: Arc<AtomicBool>,
        sigterm: Arc<AtomicBool>,
        sighup: Arc<AtomicBool>,
        wake_read: Option<UnixStream>,
    }

    impl Drop for SignalWatcher {
        fn drop(&mut self) {
            for id in self.ids.drain(..) {
                signal_hook::low_level::unregister(id);
            }
        }
    }

    impl SignalWatcher {
        fn install(watch_sigint: bool, watch_term: bool, watch_hup: bool) -> Self {
            let interrupted = Arc::new(AtomicBool::new(false));
            let sigint = Arc::new(AtomicBool::new(false));
            let sigterm = Arc::new(AtomicBool::new(false));
            let sighup = Arc::new(AtomicBool::new(false));
            let mut ids = Vec::new();
            // Keep internal wake descriptors at fd >= 3 so closed stdio
            // descriptors (`<&-`, `>&-`) are never hijacked as stdin/stdout.
            let pair = UnixStream::pair().ok().and_then(|(r, w)| {
                let r = rustix::io::fcntl_dupfd_cloexec(&r, 3).ok()?;
                let w = rustix::io::fcntl_dupfd_cloexec(&w, 3).ok()?;
                Some((UnixStream::from(r), UnixStream::from(w)))
            });
            let (wake_read, wake_write) = match pair {
                Some((r, w)) => {
                    let _ = r.set_nonblocking(true);
                    (Some(r), Some(w))
                }
                None => (None, None),
            };

            let mut register = |sig: i32, specific: &Arc<AtomicBool>| {
                if let Ok(id) = signal_hook::flag::register(sig, interrupted.clone()) {
                    ids.push(id);
                }
                if let Ok(id) = signal_hook::flag::register(sig, specific.clone()) {
                    ids.push(id);
                }
                if let Some(ref w) = wake_write {
                    if let Ok(clone_fd) = rustix::io::fcntl_dupfd_cloexec(w, 3) {
                        let clone = UnixStream::from(clone_fd);
                        if let Ok(id) = signal_hook::low_level::pipe::register(sig, clone) {
                            ids.push(id);
                        }
                    }
                }
            };

            if watch_sigint {
                register(signal_hook::consts::SIGINT, &sigint);
            }
            if watch_term {
                register(signal_hook::consts::SIGTERM, &sigterm);
            }
            if watch_hup {
                register(signal_hook::consts::SIGHUP, &sighup);
            }

            Self {
                ids,
                interrupted,
                sigint,
                sigterm,
                sighup,
                wake_read,
            }
        }

        fn flag(&self) -> &AtomicBool {
            &self.interrupted
        }

        fn triggered(&self) -> bool {
            self.interrupted.load(Ordering::Relaxed)
        }

        fn wake_stream(&self) -> Option<&UnixStream> {
            self.wake_read.as_ref()
        }

        fn exit_code(&self) -> i32 {
            if self.sigint.load(Ordering::Relaxed) {
                130
            } else if self.sigterm.load(Ordering::Relaxed) {
                143
            } else if self.sighup.load(Ordering::Relaxed) {
                129
            } else {
                130
            }
        }
    }

    fn parse_sub<T: Parser>(verb: &str, args: &[OsString]) -> Result<Option<T>, i32> {
        let argv = std::iter::once(OsString::from(format!("etctl {verb}")))
            .chain(args.iter().skip(1).cloned());
        match T::try_parse_from(argv) {
            Ok(parsed) => Ok(Some(parsed)),
            Err(err) => match err.kind() {
                clap::error::ErrorKind::DisplayHelp => {
                    print!("{err}");
                    Ok(None)
                }
                _ => {
                    eprint!("{err}");
                    Err(2)
                }
            },
        }
    }

    fn print_verb_help(verb: &str) {
        let mut cmd = match verb {
            "open" => {
                print!("{OPEN_HELP}");
                return;
            }
            "gc" => {
                print!("{GC_HELP}");
                return;
            }
            "sessions" => SessionsArgs::command(),
            "info" => InfoArgs::command(),
            "attach" => AttachArgs::command(),
            "observe" => ObserveArgs::command(),
            "kill" => KillArgs::command(),
            "read" => ReadArgs::command(),
            "sniff" => SniffArgs::command(),
            "wait" => WaitArgs::command(),
            "write" => WriteArgs::command(),
            "writeln" => WritelnArgs::command(),
            "key" => KeyArgs::command(),
            "run" => RunArgs::command(),
            "expect" => ExpectArgs::command(),
            "resize" => ResizeArgs::command(),
            _ => {
                eprint!("{}", super::OVERVIEW);
                return;
            }
        };
        let _ = cmd.print_help();
        println!();
    }

    pub fn run(cmd: &str, args: &[OsString]) -> Result<i32, clap::Error> {
        if cmd == "help" {
            if let Some(target) = args.get(1).and_then(|s| s.to_str()) {
                print_verb_help(target);
            } else {
                eprint!("{}", super::OVERVIEW);
            }
            return Ok(0);
        }
        if cmd == "open" {
            return Ok(cmd_open(args));
        }

        // Raw attach/observe handle Ctrl-C as a byte in raw mode and install
        // their own SIGTERM/SIGHUP (plus non-raw SIGINT) watcher for clean
        // terminal restoration.
        if matches!(cmd, "attach" | "observe") {
            return Ok(match cmd {
                "attach" => match parse_sub::<AttachArgs>(cmd, args) {
                    Ok(Some(a)) => {
                        let cursor = if a.tail {
                            let Some(head) = session_head_cursor(&a.name) else {
                                return Ok(1);
                            };
                            head
                        } else {
                            a.cursor.unwrap_or(-1)
                        };
                        cmd_attach(&a.name, false, cursor, !a.no_resize)
                    }
                    Ok(None) => 0,
                    Err(code) => code,
                },
                _ => match parse_sub::<ObserveArgs>(cmd, args) {
                    Ok(Some(a)) => {
                        let cursor = if a.tail {
                            let Some(head) = session_head_cursor(&a.name) else {
                                return Ok(1);
                            };
                            head
                        } else {
                            a.cursor.unwrap_or(-1)
                        };
                        cmd_attach(&a.name, true, cursor, !a.no_resize)
                    }
                    Ok(None) => 0,
                    Err(code) => code,
                },
            });
        }

        if cmd == "writeln" {
            return Ok(match parse_sub::<WritelnArgs>(cmd, args) {
                Ok(Some(a)) => {
                    let signals =
                        SignalWatcher::install(true, true, a.secret && io::stdin().is_terminal());
                    let mut bytes = if a.secret {
                        match read_hidden_line("input (hidden): ", &signals) {
                            Ok(line) => line,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                                return Ok(signals.exit_code());
                            }
                            Err(err) => {
                                eprintln!("etctl writeln: failed reading hidden input: {err}");
                                return Ok(1);
                            }
                        }
                    } else {
                        a.text.unwrap_or_default().into_bytes()
                    };
                    if signals.triggered() {
                        return Ok(signals.exit_code());
                    }
                    bytes.push(b'\n');
                    cmd_write(&a.name, &bytes, a.secret)
                }
                Ok(None) => 0,
                Err(code) => code,
            });
        }

        // Leave SIGHUP untouched for non-terminal verbs so `nohup etctl read --follow`
        // keeps ignoring SIGHUP; TTY termios modifiers (`writeln --secret` on a TTY
        // and `attach`/`observe`) trap SIGHUP locally to restore terminal settings.
        let signals = SignalWatcher::install(true, true, false);
        let interrupted = signals.flag();
        let code = match cmd {
            "gc" => cmd_gc(args, interrupted),
            "sessions" => match parse_sub::<SessionsArgs>(cmd, args) {
                Ok(Some(_)) => cmd_sessions(),
                Ok(None) => 0,
                Err(code) => code,
            },
            "info" => match parse_sub::<InfoArgs>(cmd, args) {
                Ok(Some(a)) => cmd_info(&a.name),
                Ok(None) => 0,
                Err(code) => code,
            },
            "kill" => match parse_sub::<KillArgs>(cmd, args) {
                Ok(Some(a)) => cmd_kill(&a.name, a.wait.unwrap_or(0.0), interrupted),
                Ok(None) => 0,
                Err(code) => code,
            },
            "read" => match parse_sub::<ReadArgs>(cmd, args) {
                Ok(Some(a)) => cmd_read(
                    &a.name,
                    a.cursor.unwrap_or(-1),
                    a.strip,
                    a.follow,
                    a.timeout.unwrap_or(0.0),
                    interrupted,
                ),
                Ok(None) => 0,
                Err(code) => code,
            },
            "sniff" => match parse_sub::<SniffArgs>(cmd, args) {
                Ok(Some(a)) => cmd_sniff(
                    &a.name,
                    a.follow,
                    a.cursor.unwrap_or(-1),
                    a.tail,
                    interrupted,
                ),
                Ok(None) => 0,
                Err(code) => code,
            },
            "wait" => match parse_sub::<WaitArgs>(cmd, args) {
                Ok(Some(a)) => cmd_wait(&a.name, a.idle, a.timeout, interrupted),
                Ok(None) => 0,
                Err(code) => code,
            },
            "write" => match parse_sub::<WriteArgs>(cmd, args) {
                Ok(Some(a)) => {
                    let bytes = match a.text {
                        Some(text) => text.into_bytes(),
                        None => match read_all_stdin(&signals) {
                            Ok(data) => data,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                                return Ok(signals.exit_code());
                            }
                            Err(err) => {
                                eprintln!("etctl write: failed reading stdin: {err}");
                                return Ok(1);
                            }
                        },
                    };
                    if signals.triggered() {
                        return Ok(signals.exit_code());
                    }
                    cmd_write(&a.name, &bytes, false)
                }
                Ok(None) => 0,
                Err(code) => code,
            },
            "key" => match parse_sub::<KeyArgs>(cmd, args) {
                Ok(Some(a)) => {
                    let mut bytes = Vec::new();
                    for k in &a.keys {
                        let Some(seq) = key_to_bytes(k) else {
                            eprintln!("etctl: unknown key '{k}'");
                            return Ok(2);
                        };
                        bytes.extend_from_slice(&seq);
                    }
                    cmd_write(&a.name, &bytes, false)
                }
                Ok(None) => 0,
                Err(code) => code,
            },
            "run" => match parse_sub::<RunArgs>(cmd, args) {
                Ok(Some(a)) => {
                    let ovr = match a.framing.as_str() {
                        "auto" => RunOverride::Auto,
                        "osc133" => RunOverride::ForceBracketOsc,
                        "mark" => RunOverride::ForceMark,
                        other => {
                            eprintln!(
                                "etctl run: unknown --framing '{other}' (want auto|osc133|mark)"
                            );
                            return Ok(2);
                        }
                    };
                    cmd_run(&a.name, &a.cmd, a.timeout, ovr, interrupted)
                }
                Ok(None) => 0,
                Err(code) => code,
            },
            "expect" => match parse_sub::<ExpectArgs>(cmd, args) {
                Ok(Some(a)) => cmd_expect(
                    &a.name,
                    &a.pattern,
                    a.timeout,
                    a.from_start,
                    a.exact,
                    a.cursor.unwrap_or(-1),
                    interrupted,
                ),
                Ok(None) => 0,
                Err(code) => code,
            },
            "resize" => match parse_sub::<ResizeArgs>(cmd, args) {
                Ok(Some(a)) => cmd_resize(&a.name, a.rows, a.cols),
                Ok(None) => 0,
                Err(code) => code,
            },
            _ => {
                eprintln!("etctl: unknown command '{cmd}'");
                eprint!("{}", super::OVERVIEW);
                2
            }
        };
        if signals.triggered() && code == 130 {
            return Ok(signals.exit_code());
        }
        Ok(code)
    }

    fn cmd_write(name: &str, bytes: &[u8], secret: bool) -> i32 {
        let op = if secret { CTL_WRITE_SECRET } else { CTL_WRITE };
        if bytes.is_empty() {
            return if one_shot(name, op, b"", false).is_some() {
                0
            } else {
                1
            };
        }
        for chunk in bytes.chunks(local_ipc::MAX_FRAME) {
            if one_shot(name, op, chunk, false).is_none() {
                return 1;
            }
        }
        0
    }

    fn cmd_resize(name: &str, rows: i32, cols: i32) -> i32 {
        if rows <= 0 || cols <= 0 {
            eprintln!("etctl resize: ROWS and COLS must be positive integers");
            return 2;
        }
        let info = TerminalInfo {
            row: Some(rows),
            column: Some(cols),
            width: Some(0),
            height: Some(0),
            ..Default::default()
        };
        if one_shot(name, CTL_RESIZE, &info.encode_to_vec(), false).is_some() {
            0
        } else {
            1
        }
    }

    fn cmd_kill(name: &str, wait_secs: f64, interrupted: &AtomicBool) -> i32 {
        if one_shot(name, CTL_KILL, b"", false).is_none() {
            return 1;
        }
        if wait_secs > 0.0 && !wait_session_gone(name, wait_secs, interrupted) {
            if interrupted.load(Ordering::Relaxed) {
                return 130;
            }
            eprintln!("etctl: session '{name}' still alive {wait_secs:.0}s after kill");
            return 1;
        }
        0
    }

    fn cmd_info(name: &str) -> i32 {
        let Some((_, payload)) = one_shot(name, CTL_INFO, b"", false) else {
            return 1;
        };
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(&payload);
        let _ = stdout.flush();
        0
    }

    fn cmd_sessions() -> i32 {
        struct Row {
            name: String,
            host: String,
            status: String,
            up: String,
            idle: String,
        }
        let names = local_control::list_session_names();
        let now = local_control::now() as i64;
        let driven: BTreeSet<String> = names.iter().cloned().collect();
        let mut rows = Vec::new();

        for name in names {
            let info = session_info(&name);
            if info.is_empty() {
                rows.push(Row {
                    name,
                    host: "-".to_owned(),
                    status: "dead".to_owned(),
                    up: "-".to_owned(),
                    idle: "-".to_owned(),
                });
                continue;
            }
            let connected = info.get("connected").map(String::as_str) == Some("1");
            let created = info
                .get("created")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(-1);
            let last = info
                .get("lastActivity")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(-1);
            let host = info
                .get("host")
                .filter(|h| !h.is_empty())
                .cloned()
                .unwrap_or_else(|| "-".to_owned());
            rows.push(Row {
                name,
                host,
                status: if connected {
                    "connected".to_owned()
                } else {
                    "disconnected".to_owned()
                },
                up: if created > 0 {
                    humanize_duration(now - created)
                } else {
                    "-".to_owned()
                },
                idle: if last > 0 {
                    humanize_duration(now - last)
                } else {
                    "-".to_owned()
                },
            });
        }

        if let Ok(saved_list) = crate::session_store::list() {
            for saved in saved_list {
                if driven.contains(&saved.name) {
                    continue;
                }
                rows.push(Row {
                    name: saved.name,
                    host: if saved.host.is_empty() {
                        "-".to_owned()
                    } else {
                        saved.host
                    },
                    status: "no-control".to_owned(),
                    up: "-".to_owned(),
                    idle: if saved.saved_at > 0 {
                        humanize_duration(now - saved.saved_at)
                    } else {
                        "-".to_owned()
                    },
                });
            }
        }

        rows.sort_by(|a, b| a.name.cmp(&b.name));
        if rows.is_empty() {
            return 0;
        }
        let mut w_n = 4usize;
        let mut w_h = 4usize;
        let mut w_s = 6usize;
        let mut w_u = 2usize;
        for r in &rows {
            w_n = w_n.max(r.name.len());
            w_h = w_h.max(r.host.len());
            w_s = w_s.max(r.status.len());
            w_u = w_u.max(r.up.len());
        }
        println!(
            "{:<w_n$}  {:<w_h$}  {:<w_s$}  {:<w_u$}  IDLE",
            "NAME", "HOST", "STATUS", "UP"
        );
        for r in &rows {
            println!(
                "{:<w_n$}  {:<w_h$}  {:<w_s$}  {:<w_u$}  {}",
                r.name, r.host, r.status, r.up, r.idle
            );
        }
        0
    }

    fn sweep_legacy_sidecars() {
        let Ok(sessions_dir) = crate::session_store::sessions_dir() else {
            return;
        };
        if local_ipc::verify_existing_private_dir(&sessions_dir).is_err() {
            return;
        }
        if let Ok(control_dir) = local_control::control_dir_path() {
            if sessions_dir == control_dir {
                return;
            }
        }
        let Ok(entries) = fs::read_dir(&sessions_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let is_sidecar = [".creds", ".framing", ".gone"]
                .iter()
                .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix));
            if !is_sidecar {
                continue;
            }
            if crate::session_store::load(name).is_ok() {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                println!("removed stale control file: {name}");
            }
        }
    }

    fn cmd_gc(args: &[OsString], interrupted: &AtomicBool) -> i32 {
        let mut idle = false;
        let mut force = false;
        let mut idle_secs: u64 = 8 * 3600;

        let mut i = 1usize;
        while i < args.len() {
            let Some(a) = args[i].to_str() else {
                eprintln!("etctl gc: invalid UTF-8 argument");
                return 2;
            };
            if a == "-h" || a == "--help" {
                print!("{GC_HELP}");
                return 0;
            } else if a == "--idle" {
                idle = true;
                if let Some(next) = args.get(i + 1).and_then(|s| s.to_str()) {
                    if !next.starts_with('-') {
                        match et_cli::client::parse_time_seconds(next) {
                            Ok(secs) => idle_secs = secs,
                            Err(_) => {
                                eprintln!("etctl gc: invalid --idle duration '{next}'");
                                return 2;
                            }
                        }
                        i += 1;
                    }
                }
            } else if let Some(raw) = a.strip_prefix("--idle=") {
                idle = true;
                match et_cli::client::parse_time_seconds(raw) {
                    Ok(secs) => idle_secs = secs,
                    Err(_) => {
                        eprintln!("etctl gc: invalid --idle duration '{raw}'");
                        return 2;
                    }
                }
            } else if a == "--force" {
                force = true;
            } else {
                eprintln!("etctl gc: unexpected argument '{a}'");
                return 2;
            }
            i += 1;
        }

        let control_dir = match local_control::existing_control_dir() {
            Ok(dir) => Some(dir),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                eprintln!("etctl gc: unsafe control directory ({err})");
                return 1;
            }
        };

        if idle && control_dir.is_some() {
            let now = local_control::now();
            for name in local_control::list_session_names() {
                if interrupted.load(Ordering::Relaxed) {
                    return 130;
                }
                if !session_alive(&name) {
                    continue;
                }
                let Some(last) = session_field(&name, "lastActivity") else {
                    continue;
                };
                if last <= 0 {
                    continue;
                }
                let elapsed = now.saturating_sub(last as u64);
                if elapsed < idle_secs {
                    continue;
                }
                if force {
                    println!("stopping idle session: {name}");
                    cmd_kill(&name, 3.0, interrupted);
                } else {
                    println!("ending idle session: {name}");
                    cmd_write(&name, b"\x04", false);
                    if !wait_session_gone(&name, 3.0, interrupted) {
                        if interrupted.load(Ordering::Relaxed) {
                            return 130;
                        }
                        cmd_kill(&name, 3.0, interrupted);
                    }
                }
                if interrupted.load(Ordering::Relaxed) {
                    return 130;
                }
            }
        }

        if let Some(dir) = control_dir {
            let _lock = match local_ipc::lock_directory(&dir) {
                Ok(lock) => lock,
                Err(err) => {
                    eprintln!("etctl gc: could not lock {}: {err}", dir.display());
                    return 1;
                }
            };
            let mut file_names: Vec<String> = fs::read_dir(&dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
                .collect();
            file_names.sort();

            for file_name in &file_names {
                let Some(stem) = file_name.strip_suffix(".sock") else {
                    continue;
                };
                if stem.is_empty() {
                    continue;
                }
                let path = dir.join(file_name);
                // Only unlink sockets confirmed stale (`ConnectionRefused`)
                // under the directory lock; never unlink live listeners,
                // symlinks, or sockets with transient/permission errors.
                if !matches!(local_ipc::probe_socket_stale(&path), Ok(true)) {
                    continue;
                }
                match fs::remove_file(&path) {
                    Ok(()) => println!("removed dead socket: {stem}"),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        eprintln!("etctl gc: could not remove {}: {err}", path.display());
                    }
                }
                let framing = dir.join(format!("{stem}.framing"));
                if fs::symlink_metadata(&framing).is_ok_and(|meta| meta.is_file()) {
                    let _ = fs::remove_file(&framing);
                }
            }

            // Sweep orphan `.framing` sidecars whose socket has already exited.
            for file_name in &file_names {
                let Some(stem) = file_name.strip_suffix(".framing") else {
                    continue;
                };
                if !local_control::valid_name(stem) {
                    continue;
                }
                let sock = dir.join(format!("{stem}.sock"));
                if fs::symlink_metadata(&sock).is_ok() {
                    continue;
                }
                let framing = dir.join(file_name);
                if fs::symlink_metadata(&framing).is_ok_and(|meta| meta.is_file()) {
                    let _ = fs::remove_file(&framing);
                }
            }
        }

        sweep_legacy_sidecars();
        0
    }

    /// Emit scrollback output to stdout; returns `false` if stdout hit `BrokenPipe`.
    fn emit_read(read: &ScrollbackRead, strip: bool) -> bool {
        if read.truncated {
            eprintln!("etctl: warning: cursor fell behind; output gap skipped");
        }
        let out = if strip {
            strip_ansi(&read.data)
        } else {
            read.data.clone()
        };
        if !out.is_empty() {
            if let Err(err) = write_stdout_all(&out) {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return false;
                }
            }
        }
        true
    }

    fn cmd_read(
        name: &str,
        mut cursor: i64,
        strip: bool,
        follow: bool,
        timeout_sec: f64,
        interrupted: &AtomicBool,
    ) -> i32 {
        if follow {
            let mut ever_connected = false;
            loop {
                if interrupted.load(Ordering::Relaxed) {
                    return 130;
                }
                if stdout_broken() {
                    return 0;
                }
                let Some((_, payload)) =
                    one_shot(name, CTL_READ, &encode_cursor(cursor), ever_connected)
                else {
                    if !ever_connected {
                        return 1;
                    }
                    eprintln!("[session ended]");
                    return 0;
                };
                ever_connected = true;
                let Some(read) = decode_read_resp(&payload) else {
                    return 1;
                };
                if !emit_read(&read, strip) || stdout_broken() {
                    return 0;
                }
                cursor = read.next_cursor;
                sleep_interruptible(Duration::from_millis(150), interrupted);
            }
        }

        if timeout_sec > 0.0 {
            let deadline = Instant::now() + duration_from_secs(timeout_sec);
            let mut last_data = Instant::now();
            let mut got = false;
            while Instant::now() < deadline {
                if interrupted.load(Ordering::Relaxed) {
                    return 130;
                }
                let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false)
                else {
                    return 1;
                };
                let Some(read) = decode_read_resp(&payload) else {
                    return 1;
                };
                cursor = read.next_cursor;
                if !read.data.is_empty() {
                    if !emit_read(&read, strip) {
                        return 0;
                    }
                    got = true;
                    last_data = Instant::now();
                } else if got && last_data.elapsed() > Duration::from_millis(300) {
                    break;
                }
                sleep_interruptible(Duration::from_millis(50), interrupted);
            }
            eprintln!("next-cursor: {cursor}");
            return 0;
        }

        let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
            return 1;
        };
        let Some(read) = decode_read_resp(&payload) else {
            return 1;
        };
        if !emit_read(&read, strip) {
            return 0;
        }
        eprintln!("next-cursor: {}", read.next_cursor);
        0
    }

    fn cmd_sniff(
        name: &str,
        follow: bool,
        start_cursor: i64,
        tail: bool,
        interrupted: &AtomicBool,
    ) -> i32 {
        let mut cursor = start_cursor;
        if tail {
            let Some((_, payload)) = one_shot(name, CTL_SNIFF, &encode_cursor(-1), false) else {
                return 1;
            };
            let Some(tr) = decode_transcript_resp(&payload) else {
                return 1;
            };
            cursor = tr.next_cursor;
        }
        let mut any = false;
        loop {
            if interrupted.load(Ordering::Relaxed) {
                return 130;
            }
            if follow && stdout_broken() {
                return 0;
            }
            let Some((_, payload)) = one_shot(name, CTL_SNIFF, &encode_cursor(cursor), false)
            else {
                return 1;
            };
            let Some(tr) = decode_transcript_resp(&payload) else {
                return 1;
            };
            if tr.truncated && !any {
                eprintln!("etctl: warning: sniff cursor fell behind; gap skipped");
            }
            {
                let mut stdout = io::stdout().lock();
                for rec in &tr.records {
                    any = true;
                    let mark = if rec.dir == b'>' { "»" } else { "«" };
                    if let Err(err) = writeln!(stdout, "{mark} {}", escape_bytes(&rec.bytes)) {
                        if err.kind() == io::ErrorKind::BrokenPipe {
                            return 0;
                        }
                    }
                }
                if let Err(err) = stdout.flush() {
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        return 0;
                    }
                }
            }
            cursor = tr.next_cursor;
            if !follow {
                break;
            }
            if stdout_broken() {
                return 0;
            }
            sleep_interruptible(Duration::from_millis(150), interrupted);
        }
        eprintln!("next-cursor: {cursor}");
        0
    }

    fn cmd_wait(name: &str, idle_sec: f64, timeout_sec: f64, interrupted: &AtomicBool) -> i32 {
        let Some(head) = session_head_cursor(name) else {
            return 2;
        };
        let mut cursor = head.max(0);
        let start = Instant::now();
        let timeout = duration_from_secs(timeout_sec);
        let idle = duration_from_secs(idle_sec);
        let mut last_data = start;
        loop {
            if interrupted.load(Ordering::Relaxed) {
                return 130;
            }
            let now = Instant::now();
            if now.saturating_duration_since(start) > timeout {
                eprintln!("etctl: wait timed out after {timeout_sec:.1}s");
                return 1;
            }
            let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
                return 2;
            };
            let Some(read) = decode_read_resp(&payload) else {
                return 2;
            };
            cursor = read.next_cursor;
            if !read.data.is_empty() {
                last_data = now;
            } else if now.saturating_duration_since(last_data) >= idle {
                return 0;
            }
            sleep_interruptible(Duration::from_millis(50), interrupted);
        }
    }

    fn cmd_expect(
        name: &str,
        pattern: &str,
        timeout_sec: f64,
        from_start: bool,
        exact: bool,
        start_cursor: i64,
        interrupted: &AtomicBool,
    ) -> i32 {
        let re = if !exact {
            match Regex::new(pattern) {
                Ok(re) => Some(re),
                Err(err) => {
                    eprintln!("etctl: bad pattern: {err}");
                    return 2;
                }
            }
        } else {
            None
        };
        let mut cursor = if start_cursor >= 0 {
            start_cursor
        } else if from_start {
            0
        } else {
            let Some(head) = session_head_cursor(name) else {
                return 2;
            };
            head.max(0)
        };

        let mut raw = Vec::new();
        let deadline = Instant::now() + duration_from_secs(timeout_sec);
        let needle = pattern.as_bytes();
        loop {
            if interrupted.load(Ordering::Relaxed) {
                return 130;
            }
            let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), false) else {
                return 2;
            };
            let Some(read) = decode_read_resp(&payload) else {
                return 2;
            };
            cursor = read.next_cursor;
            raw.extend_from_slice(&read.data);
            let acc = strip_ansi(&raw);
            let matched = if let Some(re) = &re {
                re.is_match(&acc)
            } else if needle.is_empty() {
                true
            } else {
                acc.windows(needle.len()).any(|w| w == needle)
            };
            if matched {
                let mut out = acc;
                if out.last() != Some(&b'\n') {
                    out.push(b'\n');
                }
                let _ = write_stdout_all(&out);
                eprintln!("next-cursor: {cursor}");
                return 0;
            }
            if Instant::now() >= deadline {
                break;
            }
            sleep_interruptible(Duration::from_millis(100), interrupted);
        }
        let delim = if exact { "\"" } else { "/" };
        eprintln!("etctl: timed out waiting for {delim}{pattern}{delim}");
        1
    }

    fn cmd_attach(name: &str, read_only: bool, start_cursor: i64, resize: bool) -> i32 {
        if one_shot(name, CTL_INFO, b"", false).is_none() {
            return 1;
        }
        let mut cursor = start_cursor;
        let stdin = io::stdin();

        struct RawGuard {
            orig: Option<rustix::termios::Termios>,
        }
        impl Drop for RawGuard {
            fn drop(&mut self) {
                if let Some(orig) = self.orig.take() {
                    let _ = tcsetattr(io::stdin(), OptionalActions::Now, &orig);
                }
            }
        }

        let mut raw_guard = RawGuard { orig: None };
        let mut raw = false;
        if stdin.is_terminal() {
            if let Ok(orig) = tcgetattr(&stdin) {
                let mut t = orig.clone();
                t.make_raw();
                if tcsetattr(&stdin, OptionalActions::Now, &t).is_ok() {
                    raw_guard.orig = Some(orig);
                    raw = true;
                }
            }
        }

        // EternalTerminal #947: on macOS `etctl attach </dev/tty`, poll() on
        // stdin returns POLLNVAL immediately; fall back to readable tty stdout
        // (or stderr when stdout is redirected, e.g. `| tee`).
        let fallback_input = fallback_tty_input(&stdin);
        let input_fd: BorrowedFd<'_> = match fallback_input.as_ref() {
            Some(file) => file.as_fd(),
            None => stdin.as_fd(),
        };

        let winch_pending = Arc::new(AtomicBool::new(false));
        let _winch_guard = if raw && resize {
            winch_pending.store(true, Ordering::Release);
            SigGuard(
                signal_hook::flag::register(signal_hook::consts::SIGWINCH, winch_pending.clone())
                    .ok(),
            )
        } else {
            SigGuard(None)
        };

        // Trap SIGTERM (and SIGHUP when in raw mode so `RawGuard::drop` restores
        // the terminal, plus SIGINT when stdin is not raw).
        let signals = SignalWatcher::install(!raw, true, raw);

        let mode = if read_only { "observe" } else { "attach" };
        let hint = if read_only {
            "Ctrl-C or Ctrl-]"
        } else {
            "Ctrl-]"
        };
        eprint!("[etctl {mode} '{name}' -- press {hint} to detach]\r\n");

        const DETACH: u8 = 0x1d;
        const INTR: u8 = 0x03;
        let timeout = Timespec::try_from(Duration::from_millis(100)).unwrap();

        let mut detached = false;
        let mut input_open = true;
        while !detached && !signals.triggered() {
            if winch_pending.swap(false, Ordering::AcqRel) {
                if let Ok(ws) = tcgetwinsize(&stdin) {
                    if ws.ws_row > 0 {
                        let info = TerminalInfo {
                            row: Some(i32::from(ws.ws_row)),
                            column: Some(i32::from(ws.ws_col)),
                            width: Some(i32::from(ws.ws_xpixel)),
                            height: Some(i32::from(ws.ws_ypixel)),
                            ..Default::default()
                        };
                        let _ = one_shot(name, CTL_RESIZE, &info.encode_to_vec(), true);
                    }
                }
            }

            let Some((_, payload)) = one_shot(name, CTL_READ, &encode_cursor(cursor), true) else {
                eprint!("\r\n[session ended]\r\n");
                break;
            };
            let Some(read) = decode_read_resp(&payload) else {
                break;
            };
            cursor = read.next_cursor;
            if !read.data.is_empty() {
                if let Err(err) = write_stdout_all(&read.data) {
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        break;
                    }
                }
            }
            if stdout_broken() {
                break;
            }

            if input_open {
                let mut fds = Vec::with_capacity(2);
                fds.push(PollFd::new(&input_fd, PollFlags::IN));
                if let Some(wake) = signals.wake_stream() {
                    fds.push(PollFd::new(wake, PollFlags::IN));
                }
                if matches!(poll(&mut fds, Some(&timeout)), Ok(n) if n > 0) {
                    if signals.triggered() {
                        break;
                    }
                    let revents = fds[0].revents();
                    if revents.intersects(PollFlags::NVAL | PollFlags::ERR) {
                        // Avoid a 100% CPU spin on an unpollable/closed stdin;
                        // if we were in raw mode with no pollable input fd,
                        // restore canonical mode immediately so Ctrl-C works.
                        if raw {
                            drop(raw_guard);
                            return 1;
                        }
                        input_open = false;
                        sleep_interruptible(Duration::from_millis(100), signals.flag());
                    } else if revents.intersects(PollFlags::IN | PollFlags::HUP) {
                        let mut buf = [0u8; 4096];
                        match rustix::io::read(input_fd, &mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let mut k = 0usize;
                                while k < n && buf[k] != DETACH && !(read_only && buf[k] == INTR) {
                                    k += 1;
                                }
                                if k > 0 && !read_only {
                                    let _ = cmd_write(name, &buf[..k], false);
                                }
                                if k < n {
                                    detached = true;
                                    eprint!("\r\n[detached]\r\n");
                                }
                            }
                            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
                            Err(_) => break,
                        }
                    }
                }
            } else if let Some(wake) = signals.wake_stream() {
                let mut fds = [PollFd::new(wake, PollFlags::IN)];
                let _ = poll(&mut fds, Some(&timeout));
            } else {
                sleep_interruptible(Duration::from_millis(100), signals.flag());
            }
        }
        drop(raw_guard);
        if signals.triggered() {
            signals.exit_code()
        } else {
            0
        }
    }

    fn cmd_open(args: &[OsString]) -> i32 {
        for arg in args.iter().skip(1) {
            if matches!(arg.to_str(), Some("-h" | "--help")) {
                print!("{OPEN_HELP}");
                return 0;
            }
        }
        let Some(name) = args.get(1).and_then(|s| s.to_str()) else {
            eprintln!("etctl open: NAME required (etctl open NAME [et-args...])");
            return 2;
        };

        let mut check_target = name.to_owned();
        let mut requested_dest = String::new();
        let mut dest_index: Option<usize> = None;
        if let Some(dest) = args.get(2).and_then(|s| s.to_str()) {
            if !dest.starts_with('-') {
                requested_dest = dest.to_owned();
                dest_index = Some(2);
            }
        }

        let mut user_command = String::new();
        let mut skip = vec![false; args.len()];
        let mut i = 2usize;
        while i < args.len() {
            if let Some(a) = args[i].to_str() {
                if a == "--ctl-socket" && i + 1 < args.len() {
                    if let Some(val) = args[i + 1].to_str() {
                        check_target = if val.contains('/') {
                            val.to_owned()
                        } else {
                            format!("./{val}")
                        };
                    }
                    i += 2;
                    continue;
                } else if let Some(val) = a.strip_prefix("--ctl-socket=") {
                    check_target = if val.contains('/') {
                        val.to_owned()
                    } else {
                        format!("./{val}")
                    };
                } else if a == "--ctl" {
                    skip[i] = true;
                } else if a == "--name" && i + 1 < args.len() {
                    skip[i] = true;
                    skip[i + 1] = true;
                    i += 2;
                    continue;
                } else if a.starts_with("--name=") {
                    skip[i] = true;
                } else if a == "--command" && i + 1 < args.len() {
                    if let Some(val) = args[i + 1].to_str() {
                        user_command = val.to_owned();
                    }
                    skip[i] = true;
                    skip[i + 1] = true;
                    i += 2;
                    continue;
                } else if let Some(val) = a.strip_prefix("--command=") {
                    user_command = val.to_owned();
                    skip[i] = true;
                }
            }
            i += 1;
        }

        if session_alive(&check_target) {
            let existing_host = session_info(&check_target)
                .get("host")
                .cloned()
                .unwrap_or_default();
            if !requested_dest.is_empty()
                && !existing_host.is_empty()
                && host_part(&requested_dest) != host_part(&existing_host)
            {
                eprintln!(
                    "etctl: session '{name}' is connected to {existing_host}, not {requested_dest} -- pick a different name (e.g. add a unique suffix)"
                );
                return 2;
            }
            eprintln!(
                "etctl: session '{name}' already running ({})",
                if existing_host.is_empty() {
                    "?"
                } else {
                    existing_host.as_str()
                }
            );
            return 0;
        }

        let Some(dest_idx) = dest_index else {
            eprintln!(
                "etctl open: HOST must come before any et options (etctl open {name} HOST [et-args...])"
            );
            return 2;
        };

        if !local_control::valid_name(name) {
            eprintln!(
                "etctl open: invalid session name '{name}' (must be 1-63 chars of [A-Za-z0-9._-] starting alphanumeric)"
            );
            return 2;
        }

        remove_framing_cache(name);

        let mut setup_command =
            format!("command set +o histexpand 2>/dev/null; export ETCTL_SESSION='{name}'");
        if !user_command.is_empty() {
            setup_command.push_str("; ");
            setup_command.push_str(&user_command);
        }
        setup_command.push_str("; echo \"ETCTL_EC=$status\"");

        let mut et_args = Vec::with_capacity(args.len() + 4);
        et_args.push(OsString::from("--ctl"));
        et_args.push(OsString::from("--name"));
        et_args.push(OsString::from(name));
        for (idx, arg) in args.iter().enumerate().skip(2) {
            if skip[idx] || idx == dest_idx {
                continue;
            }
            et_args.push(arg.clone());
        }
        et_args.push(OsString::from("--command"));
        et_args.push(OsString::from(setup_command));
        et_args.push(args[dest_idx].clone());

        match crate::client::run(&et_args) {
            Ok(code) => code,
            Err(err) => {
                eprint!("{err}");
                2
            }
        }
    }

    fn fallback_tty_input(stdin: &io::Stdin) -> Option<fs::File> {
        if crate::client_terminal_loop::probe_stdin_poll_fallback(
            stdin.as_fd(),
            io::stdout().as_fd(),
        ) {
            return rustix::io::dup(io::stdout()).ok().map(fs::File::from);
        }
        if crate::client_terminal_loop::probe_stdin_poll_fallback(
            stdin.as_fd(),
            io::stderr().as_fd(),
        ) {
            return rustix::io::dup(io::stderr()).ok().map(fs::File::from);
        }
        None
    }

    fn poll_stdin_ready(
        input_fd: BorrowedFd<'_>,
        signals: &SignalWatcher,
    ) -> io::Result<PollFlags> {
        loop {
            if signals.triggered() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
            }
            let mut fds = Vec::with_capacity(2);
            fds.push(PollFd::new(&input_fd, PollFlags::IN));
            if let Some(wake) = signals.wake_stream() {
                fds.push(PollFd::new(wake, PollFlags::IN));
            }
            match poll(&mut fds, None) {
                Ok(_) => {
                    if signals.triggered() {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
                    }
                    let revents = fds[0].revents();
                    if revents.intersects(PollFlags::NVAL) {
                        return Err(io::Error::from_raw_os_error(
                            rustix::io::Errno::BADF.raw_os_error(),
                        ));
                    }
                    if revents.intersects(PollFlags::ERR) {
                        return Err(io::Error::other("stdin I/O error"));
                    }
                    if revents.intersects(PollFlags::IN | PollFlags::HUP) {
                        return Ok(revents);
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    fn read_all_stdin(signals: &SignalWatcher) -> io::Result<Vec<u8>> {
        let stdin = io::stdin();
        let fallback_input = fallback_tty_input(&stdin);
        let input_fd: BorrowedFd<'_> = match fallback_input.as_ref() {
            Some(file) => file.as_fd(),
            None => stdin.as_fd(),
        };
        let mut data = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            poll_stdin_ready(input_fd, signals)?;
            match rustix::io::read(input_fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(err) => return Err(err.into()),
            }
        }
        if signals.triggered() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
        }
        Ok(data)
    }

    fn read_hidden_line(prompt: &str, signals: &SignalWatcher) -> io::Result<Vec<u8>> {
        let stdin = io::stdin();
        let is_tty = stdin.is_terminal();

        struct EchoGuard {
            orig: Option<rustix::termios::Termios>,
        }
        impl Drop for EchoGuard {
            fn drop(&mut self) {
                if let Some(orig) = self.orig.take() {
                    let _ = tcsetattr(io::stdin(), OptionalActions::Now, &orig);
                }
            }
        }

        let mut guard = EchoGuard { orig: None };
        if is_tty {
            // Disable ECHO before displaying the prompt so early keystrokes
            // cannot echo while the terminal mode is still transitioning.
            if let Ok(orig) = tcgetattr(&stdin) {
                let mut no_echo = orig.clone();
                no_echo.local_modes.remove(LocalModes::ECHO);
                if tcsetattr(&stdin, OptionalActions::Now, &no_echo).is_ok() {
                    guard.orig = Some(orig);
                }
            }
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(prompt.as_bytes());
            let _ = stderr.flush();
        }

        let fallback_input = if is_tty {
            fallback_tty_input(&stdin)
        } else {
            None
        };
        let input_fd: BorrowedFd<'_> = match fallback_input.as_ref() {
            Some(file) => file.as_fd(),
            None => stdin.as_fd(),
        };

        let mut line = Vec::new();
        let mut saw_any = false;
        let mut byte = [0u8; 1];
        let result: io::Result<()> = loop {
            if let Err(err) = poll_stdin_ready(input_fd, signals) {
                break Err(err);
            }
            match rustix::io::read(input_fd, &mut byte) {
                Ok(0) => {
                    if !saw_any {
                        break Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "no input received",
                        ));
                    }
                    break Ok(());
                }
                Ok(_) => {
                    saw_any = true;
                    if byte[0] == b'\n' {
                        break Ok(());
                    }
                    line.push(byte[0]);
                }
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(err) => break Err(err.into()),
            }
        };

        drop(guard);
        if is_tty {
            eprintln!();
        }
        result?;
        if signals.triggered() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
        }
        while line.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
            line.pop();
        }
        Ok(line)
    }
}
