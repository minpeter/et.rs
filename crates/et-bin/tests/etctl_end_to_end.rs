#![cfg(unix)]
//! End-to-end tests for `etctl` (CLI role dispatch, live ET server/client
//! control sessions, framing detection, OSC 133 + #931 slow-start/continuation
//! regressions, and `et1` wrapper scripts).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use wait_timeout::ChildExt;

const LIMIT: Duration = Duration::from_secs(20);

fn unique_dir(prefix: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

fn run_cmd(command: &mut Command, stdin_bytes: Option<&[u8]>) -> Output {
    let mut child = command
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(bytes).unwrap();
        drop(stdin);
    }
    let timed_out = child.wait_timeout(LIMIT).unwrap().is_none();
    if timed_out {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    let output = Output {
        status,
        stdout: stdout_handle.join().unwrap_or_default(),
        stderr: stderr_handle.join().unwrap_or_default(),
    };
    assert!(!timed_out, "command timed out: {output:?}");
    output
}

fn create_etctl_symlink(dir: &Path) -> PathBuf {
    let link = dir.join("etctl");
    symlink(env!("CARGO_BIN_EXE_et"), &link).unwrap();
    link
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct LiveStack {
    root: PathBuf,
    router: PathBuf,
    terminal: PathBuf,
    etctl: PathBuf,
    port: u16,
    server: Child,
}

impl LiveStack {
    fn start() -> Self {
        let root = unique_dir("et-etctl-live");
        let router = root.join("router");
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let config = root.join("config");
        fs::write(
            &config,
            format!(
                "[Networking]\nport={port}\nbind_ip=127.0.0.1\n[Debug]\nserverfifo={}\n",
                router.display()
            ),
        )
        .unwrap();
        let mut server = Command::new(env!("CARGO_BIN_EXE_et"))
            .args(["server", "--cfgfile"])
            .arg(&config)
            .env("HOME", &root)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = server.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        assert!(rx
            .recv_timeout(LIMIT)
            .unwrap()
            .starts_with("ETSERVER_READY"));

        let ssh = root.join("ssh");
        fs::write(
            &ssh,
            "#!/bin/sh\nif [ \"$1\" = -G ]; then printf 'hostname 127.0.0.1\\nuser tester\\nport 22\\n'; exit 0; fi\nif [ \"$1\" = -O ] || [ \"$1\" = -MNf ]; then exit 255; fi\nprintf 'bootstrap\\n' >> \"$HOME/ssh-count\"\nfor last do :; done\nexec /bin/sh -c \"$last\"\n",
        )
        .unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();

        let terminal = root.join("etterminal");
        symlink(env!("CARGO_BIN_EXE_et"), &terminal).unwrap();
        let etctl = create_etctl_symlink(&root);

        Self {
            root,
            router,
            terminal,
            etctl,
            port,
            server,
        }
    }

    fn etctl(&self) -> Command {
        let shell = if Path::new("/bin/bash").exists() {
            "/bin/bash"
        } else {
            "/bin/sh"
        };
        let mut command = Command::new(&self.etctl);
        command
            .env("HOME", &self.root)
            .env("SHELL", shell)
            .env_remove("ET_SHELL")
            .env(
                "PATH",
                format!("{}:{}", self.root.display(), std::env::var("PATH").unwrap()),
            )
            .env("TERM", "xterm")
            .env_remove("ET_DEBUG");
        command
    }

    fn open_args(&self, name: &str, host: &str) -> Vec<String> {
        vec![
            "open".to_owned(),
            name.to_owned(),
            host.to_owned(),
            "--no-ssh-config".to_owned(),
            "--remote-shell".to_owned(),
            "posix".to_owned(),
            "--terminal-path".to_owned(),
            self.terminal.display().to_string(),
            "--serverfifo".to_owned(),
            self.router.display().to_string(),
            "--port".to_owned(),
            self.port.to_string(),
        ]
    }

    fn ssh_count(&self) -> usize {
        fs::read_to_string(self.root.join("ssh-count"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for LiveStack {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(self.root.join(".et/control")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("sock") {
                    let _ = run_cmd(
                        self.etctl()
                            .args(["kill", &path.display().to_string(), "--wait=3"]),
                        None,
                    );
                }
            }
        }
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.server.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        if self.server.wait_timeout(LIMIT).ok().flatten().is_none() {
            let _ = self.server.kill();
            let _ = self.server.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn etctl_cli_dispatch_help_version_and_validation() {
    let root = unique_dir("et-etctl-cli");
    let etctl = create_etctl_symlink(&root);

    // Busybox symlink dispatch (`argv[0] == "etctl"`)
    let v_sym = run_cmd(
        Command::new(&etctl).arg("--version").env("HOME", &root),
        None,
    );
    assert!(v_sym.status.success(), "{v_sym:?}");
    let v_sym_out = String::from_utf8_lossy(&v_sym.stdout);
    assert!(
        v_sym_out.starts_with("etctl version ") && v_sym_out.contains("(et.rs)"),
        "unexpected version: {v_sym_out}"
    );

    // Subcommand fallback (`et etctl --version`)
    let v_sub = run_cmd(
        Command::new(env!("CARGO_BIN_EXE_et"))
            .args(["etctl", "--version"])
            .env("HOME", &root),
        None,
    );
    assert!(v_sub.status.success(), "{v_sub:?}");
    assert_eq!(v_sub.stdout, v_sym.stdout);

    // Overview and per-verb help
    for args in [
        &["--help"][..],
        &["help"][..],
        &["help", "open"][..],
        &["help", "run"][..],
        &["help", "gc"][..],
        &["open", "--help"][..],
        &["gc", "--help"][..],
    ] {
        let out = run_cmd(Command::new(&etctl).args(args).env("HOME", &root), None);
        assert!(out.status.success(), "help {args:?} failed: {out:?}");
    }

    // Usage errors exit 2
    for args in [
        &[][..],
        &["not-a-verb"][..],
        &["open"][..],
        &["open", "bad/name", "127.0.0.1"][..],
        &["open", "okname", "--port", "2022"][..],
        &["key", "sess", "not-a-key"][..],
        &["resize", "sess", "0", "80"][..],
        &["gc", "--idle", "bogus"][..],
        &["gc", "--idle=nope"][..],
        &["run", "sess", "echo hi", "--framing=bogus"][..],
        &["expect", "sess", "[unclosed"][..],
    ] {
        let out = run_cmd(Command::new(&etctl).args(args).env("HOME", &root), None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {out:?}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn etctl_live_open_drive_run_secret_resize_and_gc() {
    let stack = LiveStack::start();

    // 1. Open control session via `etctl open`, merging `--command` and stripping stray `--name`.
    let mut open_args = stack.open_args("work", "127.0.0.1");
    open_args.extend([
        "--name".to_owned(),
        "hijack".to_owned(),
        "--command".to_owned(),
        "export OPEN_MARKER=hello_open".to_owned(),
    ]);
    let open_out = run_cmd(stack.etctl().args(&open_args), None);
    assert!(open_out.status.success(), "{open_out:?}");
    assert!(
        String::from_utf8_lossy(&open_out.stdout).contains("et control session: work"),
        "{open_out:?}"
    );
    assert!(stack.root.join(".et/control/work.sock").exists());
    assert!(!stack.root.join(".et/control/hijack.sock").exists());
    assert_eq!(stack.ssh_count(), 1);

    // 2. Idempotent second open on same host must not re-bootstrap SSH.
    let reopen = run_cmd(
        stack.etctl().args(stack.open_args("work", "127.0.0.1")),
        None,
    );
    assert!(reopen.status.success(), "{reopen:?}");
    assert!(
        String::from_utf8_lossy(&reopen.stderr).contains("already running"),
        "{reopen:?}"
    );
    assert_eq!(stack.ssh_count(), 1);

    // 3. Open same name against a different host fails with exit 2 and preserves the session.
    let conflict = run_cmd(
        stack
            .etctl()
            .args(stack.open_args("work", "other.example.com")),
        None,
    );
    assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("other.example.com"),
        "{conflict:?}"
    );

    // 4. `info` reports live session metadata.
    let info = run_cmd(stack.etctl().args(["info", "work"]), None);
    assert!(info.status.success(), "{info:?}");
    let info_text = String::from_utf8_lossy(&info.stdout);
    assert!(info_text.contains("alive=1\n"), "{info_text}");
    assert!(info_text.contains("connected=1\n"), "{info_text}");
    assert!(info_text.contains("host=127.0.0.1\n"), "{info_text}");
    assert!(info_text.contains("rows=24\n"), "{info_text}");
    assert!(info_text.contains("cols=132\n"), "{info_text}");

    // 5. `sessions` displays live, dead socket, and saved-only (`no-control`) rows.
    let dead_sock = stack.root.join(".et/control/stale.sock");
    {
        let _dead_listener = UnixListener::bind(&dead_sock).unwrap();
    }
    assert!(dead_sock.exists());
    let stale_framing = stack.root.join(".et/control/stale.framing");
    fs::write(&stale_framing, "0 0 0\n").unwrap();

    let sessions_dir = stack.root.join(".et/sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    fs::set_permissions(stack.root.join(".et"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let saved_file = sessions_dir.join("savedonly");
    fs::write(
        &saved_file,
        format!(
            "version=1\nname=savedonly\nhost=saved.example.com\nport=2022\nid=0123456789abcdef\npasskey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nsavedat={}\ntitle=\nuser=alice\n",
            now_secs()
        ),
    )
    .unwrap();
    fs::set_permissions(&saved_file, fs::Permissions::from_mode(0o600)).unwrap();
    // Legacy sidecar files in ~/.et/sessions/ that `gc` should sweep.
    let legacy_creds = sessions_dir.join("orphan.creds");
    let legacy_framing = sessions_dir.join("orphan.framing");
    let legacy_gone = sessions_dir.join("orphan.gone");
    fs::write(&legacy_creds, "old").unwrap();
    fs::write(&legacy_framing, "0 0 0\n").unwrap();
    fs::write(&legacy_gone, "123 ended\n").unwrap();

    let sessions_out = run_cmd(stack.etctl().arg("sessions"), None);
    assert!(sessions_out.status.success(), "{sessions_out:?}");
    let sessions_text = String::from_utf8_lossy(&sessions_out.stdout);
    assert!(sessions_text.contains("NAME"), "{sessions_text}");
    assert!(
        sessions_text.contains("work") && sessions_text.contains("connected"),
        "{sessions_text}"
    );
    assert!(
        sessions_text.contains("stale") && sessions_text.contains("dead"),
        "{sessions_text}"
    );
    assert!(
        sessions_text.contains("savedonly") && sessions_text.contains("no-control"),
        "{sessions_text}"
    );

    // 6. `run` commands: echo, preamble env + merged `--command`, multiline, exit codes, syntax error, metachars.
    let r_echo = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "echo hello_etctl_run", "--timeout", "10"]),
        None,
    );
    assert_eq!(r_echo.status.code(), Some(0), "{r_echo:?}");
    let out_echo = String::from_utf8_lossy(&r_echo.stdout);
    assert!(out_echo.contains("hello_etctl_run"), "{out_echo}");
    assert!(!out_echo.contains("ETCTL_"), "marker leaked: {out_echo}");
    assert!(
        stack.root.join(".et/control/work.framing").exists(),
        "framing cache should be written after conclusive detection"
    );

    let r_env = run_cmd(
        stack.etctl().args([
            "run",
            "work",
            "printf '%s:%s' \"$ETCTL_SESSION\" \"$OPEN_MARKER\"",
            "--timeout",
            "10",
        ]),
        None,
    );
    assert_eq!(r_env.status.code(), Some(0), "{r_env:?}");
    assert!(
        String::from_utf8_lossy(&r_env.stdout).contains("work:hello_open"),
        "{r_env:?}"
    );

    let r_multi = run_cmd(
        stack.etctl().args([
            "run",
            "work",
            "a=2\necho row1\necho row2\necho n=$a",
            "--timeout",
            "10",
        ]),
        None,
    );
    assert_eq!(r_multi.status.code(), Some(0), "{r_multi:?}");
    let multi_out = String::from_utf8_lossy(&r_multi.stdout);
    assert!(
        multi_out.contains("row1") && multi_out.contains("row2") && multi_out.contains("n=2"),
        "{multi_out}"
    );

    let r_exit7 = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "(exit 7)", "--timeout", "10"]),
        None,
    );
    assert_eq!(r_exit7.status.code(), Some(7), "{r_exit7:?}");

    let r_exit137 = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "(exit 137)", "--timeout", "10"]),
        None,
    );
    assert_eq!(r_exit137.status.code(), Some(137), "{r_exit137:?}");

    let r_false = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "false", "--timeout", "10"]),
        None,
    );
    assert_eq!(r_false.status.code(), Some(1), "{r_false:?}");

    let r_parse = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "echo before; for", "--timeout", "10"]),
        None,
    );
    let parse_code = r_parse.status.code().unwrap_or(0);
    let parse_out = String::from_utf8_lossy(&r_parse.stdout);
    // Modern bash/zsh returns a non-zero exit code on eval parse errors; macOS's
    // interactive /bin/bash 3.2 prints the syntax error and leaves $? == 0.
    // Either way the parse error must surface cleanly without timing out (124)
    // or desyncing the frame for subsequent commands.
    assert!(
        parse_code != 124
            && (parse_code != 0 || parse_out.to_ascii_lowercase().contains("syntax error")),
        "syntax error should surface without desyncing frame: {r_parse:?}"
    );
    assert!(!parse_out.contains("ETCTL_"));

    let r_meta = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "echo \"a!b{c}d\"", "--timeout", "10"]),
        None,
    );
    assert_eq!(r_meta.status.code(), Some(0), "{r_meta:?}");
    assert!(
        String::from_utf8_lossy(&r_meta.stdout).contains("a!b{c}d"),
        "{r_meta:?}"
    );

    let r_mark = run_cmd(
        stack.etctl().args([
            "run",
            "work",
            "printf forced_mark",
            "--framing=mark",
            "--timeout",
            "10",
        ]),
        None,
    );
    assert_eq!(r_mark.status.code(), Some(0), "{r_mark:?}");
    assert_eq!(r_mark.stdout, b"forced_mark");

    let r_blank = run_cmd(stack.etctl().args(["run", "work", "   \n\t "]), None);
    assert_eq!(r_blank.status.code(), Some(0));
    assert!(r_blank.stdout.is_empty());

    // 7. `resize` updates reported terminal size and PTY `stty size`.
    let resize_out = run_cmd(stack.etctl().args(["resize", "work", "33", "105"]), None);
    assert!(resize_out.status.success(), "{resize_out:?}");
    let info_after = run_cmd(stack.etctl().args(["info", "work"]), None);
    let info_after_text = String::from_utf8_lossy(&info_after.stdout);
    assert!(info_after_text.contains("rows=33\n"), "{info_after_text}");
    assert!(info_after_text.contains("cols=105\n"), "{info_after_text}");
    let stty = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "stty size", "--timeout", "10"]),
        None,
    );
    assert_eq!(stty.status.code(), Some(0), "{stty:?}");
    assert!(
        String::from_utf8_lossy(&stty.stdout).contains("33 105"),
        "{stty:?}"
    );

    // 8. `write`, `writeln --secret` (redacted in `sniff`), `key`, `read`, `wait`, `expect`.
    assert!(run_cmd(
        stack.etctl().args(["write", "work", "export MY_SEC="]),
        None
    )
    .status
    .success());
    let secret_out = run_cmd(
        stack.etctl().args(["writeln", "work", "--secret"]),
        Some(b"hunter2_secret_xyz\n"),
    );
    assert!(secret_out.status.success(), "{secret_out:?}");
    let verify_sec = run_cmd(
        stack
            .etctl()
            .args(["run", "work", "printf '%s' \"$MY_SEC\"", "--timeout", "10"]),
        None,
    );
    assert_eq!(verify_sec.status.code(), Some(0), "{verify_sec:?}");
    assert!(
        String::from_utf8_lossy(&verify_sec.stdout).contains("hunter2_secret_xyz"),
        "secret bytes must still reach the shell: {verify_sec:?}"
    );

    // Capture sniff tail before injecting a key sequence so we check exact bytes cleanly.
    let sniff_all = run_cmd(stack.etctl().args(["sniff", "work"]), None);
    assert!(sniff_all.status.success(), "{sniff_all:?}");
    let sniff_text = String::from_utf8_lossy(&sniff_all.stdout);
    assert!(
        sniff_text.contains("» <secret>"),
        "secret must be redacted in sniff: {sniff_text}"
    );
    // Secret must never appear on an input (`»`) line.
    for line in sniff_text.lines() {
        if line.starts_with('»') {
            assert!(
                !line.contains("hunter2_secret_xyz"),
                "secret leaked on input sniff line: {line}"
            );
        }
    }
    let sniff_cursor = String::from_utf8_lossy(&sniff_all.stderr)
        .lines()
        .find_map(|l| l.strip_prefix("next-cursor: "))
        .unwrap()
        .trim()
        .to_owned();

    assert!(
        run_cmd(stack.etctl().args(["key", "work", "up", "enter"]), None)
            .status
            .success()
    );
    let sniff_key = run_cmd(
        stack
            .etctl()
            .args(["sniff", "work", "--cursor", &sniff_cursor]),
        None,
    );
    assert!(sniff_key.status.success(), "{sniff_key:?}");
    let key_sniff = String::from_utf8_lossy(&sniff_key.stdout);
    assert!(
        key_sniff.contains(r"\x1b[A\r"),
        "key translation missing from sniff: {key_sniff}"
    );

    // `observe` and `attach` over pipes: Ctrl-C detaches observe cleanly without forwarding,
    // and Ctrl-] detaches attach cleanly.
    let observe_out = run_cmd(
        stack
            .etctl()
            .args(["observe", "work", "--tail", "--no-resize"]),
        Some(b"ignored-in-observe\x03"),
    );
    assert_eq!(observe_out.status.code(), Some(0), "{observe_out:?}");
    assert!(
        String::from_utf8_lossy(&observe_out.stderr).contains("[detached]"),
        "{observe_out:?}"
    );
    let attach_out = run_cmd(
        stack
            .etctl()
            .args(["attach", "work", "--tail", "--no-resize"]),
        Some(b"\x1d"),
    );
    assert_eq!(attach_out.status.code(), Some(0), "{attach_out:?}");
    assert!(
        String::from_utf8_lossy(&attach_out.stderr).contains("[detached]"),
        "{attach_out:?}"
    );

    // `write` from stdin + `expect` + `read --cursor` + `wait`.
    let read_before = run_cmd(stack.etctl().args(["read", "work", "--strip"]), None);
    assert!(read_before.status.success());
    let head_cursor = String::from_utf8_lossy(&read_before.stderr)
        .lines()
        .find_map(|l| l.strip_prefix("next-cursor: "))
        .unwrap()
        .trim()
        .to_owned();

    assert!(run_cmd(
        stack.etctl().args(["write", "work"]),
        Some(b"echo EXPECT_NEEDLE_77\n")
    )
    .status
    .success());

    let exp = run_cmd(
        stack.etctl().args([
            "expect",
            "work",
            "EXPECT_NEEDLE_77",
            "--exact",
            "--cursor",
            &head_cursor,
            "--timeout",
            "8",
        ]),
        None,
    );
    assert_eq!(exp.status.code(), Some(0), "{exp:?}");
    assert!(String::from_utf8_lossy(&exp.stdout).contains("EXPECT_NEEDLE_77"));

    let exp_re = run_cmd(
        stack.etctl().args([
            "expect",
            "work",
            "EXPECT_[A-Z]+_77",
            "--from-start",
            "--timeout",
            "5",
        ]),
        None,
    );
    assert_eq!(exp_re.status.code(), Some(0), "{exp_re:?}");

    let exp_timeout = run_cmd(
        stack.etctl().args([
            "expect",
            "work",
            "WILL_NEVER_APPEAR_999",
            "--timeout",
            "0.25",
        ]),
        None,
    );
    assert_eq!(exp_timeout.status.code(), Some(1), "{exp_timeout:?}");

    let wait_out = run_cmd(
        stack
            .etctl()
            .args(["wait", "work", "--idle", "0.15", "--timeout", "5"]),
        None,
    );
    assert_eq!(wait_out.status.code(), Some(0), "{wait_out:?}");

    // 9. `gc` without `--idle` sweeps dead sockets + framing cache + legacy sidecars, leaves live `work`.
    let gc_dead = run_cmd(stack.etctl().arg("gc"), None);
    assert!(gc_dead.status.success(), "{gc_dead:?}");
    let gc_dead_out = String::from_utf8_lossy(&gc_dead.stdout);
    assert!(
        gc_dead_out.contains("removed dead socket: stale"),
        "{gc_dead_out}"
    );
    assert!(!dead_sock.exists());
    assert!(!stale_framing.exists());
    assert!(!legacy_creds.exists());
    assert!(!legacy_framing.exists());
    assert!(!legacy_gone.exists());
    assert!(
        saved_file.exists(),
        "valid saved session must not be removed"
    );
    assert!(
        stack.root.join(".et/control/work.sock").exists(),
        "live session must not be killed without --idle"
    );

    // 10. `gc --idle 0s --force` reaps live idle session and leaves tombstone visible to `info`.
    let gc_idle = run_cmd(stack.etctl().args(["gc", "--idle", "0s", "--force"]), None);
    assert!(gc_idle.status.success(), "{gc_idle:?}");
    let gc_idle_out = String::from_utf8_lossy(&gc_idle.stdout);
    assert!(
        gc_idle_out.contains("stopping idle session: work"),
        "{gc_idle_out}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while stack.root.join(".et/control/work.sock").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!stack.root.join(".et/control/work.sock").exists());
    let dead_info = run_cmd(stack.etctl().args(["info", "work"]), None);
    assert_eq!(dead_info.status.code(), Some(1), "{dead_info:?}");
    assert!(
        String::from_utf8_lossy(&dead_info.stderr).contains("ended:"),
        "expected tombstone message: {dead_info:?}"
    );
}

// ---------------------------------------------------------------------------
// Deterministic mock control listener for OSC 133 + #931 regression coverage
// ---------------------------------------------------------------------------

type OnWrite = Box<dyn FnMut(&[u8], &mut Vec<u8>) + Send>;

struct MockControlState {
    scrollback: Vec<u8>,
    writes: Vec<Vec<u8>>,
    on_write: Option<OnWrite>,
    killed: bool,
    host: String,
    connected: bool,
}

struct MockControlServer {
    state: Arc<Mutex<MockControlState>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    socket_path: PathBuf,
}

impl MockControlServer {
    fn start(
        home: &Path,
        name: &str,
        initial_scrollback: Vec<u8>,
        on_write: impl FnMut(&[u8], &mut Vec<u8>) + Send + 'static,
    ) -> Self {
        let ctl_dir = home.join(".et/control");
        fs::create_dir_all(&ctl_dir).unwrap();
        fs::set_permissions(home.join(".et"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&ctl_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket_path = ctl_dir.join(format!("{name}.sock"));
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();

        let state = Arc::new(Mutex::new(MockControlState {
            scrollback: initial_scrollback,
            writes: Vec::new(),
            on_write: Some(Box::new(on_write)),
            killed: false,
            host: "mock.test".to_owned(),
            connected: true,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st = state.clone();
        let st_stop = stop.clone();

        let handle = std::thread::spawn(move || {
            let created = now_secs();
            while !st_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut hdr = [0u8; 5];
                        if stream.read_exact(&mut hdr).is_err() {
                            continue;
                        }
                        let op = hdr[0];
                        let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
                        let mut payload = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut payload).is_err() {
                            continue;
                        }
                        let mut guard = st.lock().unwrap();
                        let (resp_op, resp_body) = match op {
                            1 | 7 => {
                                guard.writes.push(payload.clone());
                                let mut cb = guard.on_write.take();
                                if let Some(ref mut f) = cb {
                                    f(&payload, &mut guard.scrollback);
                                }
                                guard.on_write = cb;
                                (64u8, Vec::new())
                            }
                            3 => {
                                let cursor = i64::from_be_bytes(payload[..8].try_into().unwrap());
                                let head = guard.scrollback.len() as i64;
                                let start = if cursor < 0 { 0 } else { cursor as usize }
                                    .min(guard.scrollback.len());
                                let mut out = head.to_be_bytes().to_vec();
                                out.push(0);
                                out.extend_from_slice(&guard.scrollback[start..]);
                                (66u8, out)
                            }
                            4 => {
                                let head = guard.scrollback.len();
                                let connected = u8::from(guard.connected);
                                let info = format!(
                                    "alive=1\nconnected={connected}\nhost={}\npid=1\nrows=24\ncols=132\nheadCursor={head}\ncreated={created}\nlastActivity={created}\n",
                                    guard.host
                                );
                                (67u8, info.into_bytes())
                            }
                            5 => {
                                guard.killed = true;
                                st_stop.store(true, Ordering::Relaxed);
                                (64u8, Vec::new())
                            }
                            6 => {
                                let cursor = i64::from_be_bytes(payload[..8].try_into().unwrap());
                                let has_rec = !guard.scrollback.is_empty();
                                let head = i64::from(has_rec);
                                let mut out = head.to_be_bytes().to_vec();
                                out.push(0);
                                if has_rec && cursor <= 0 {
                                    out.push(b'<');
                                    out.extend_from_slice(
                                        &(guard.scrollback.len() as u32).to_be_bytes(),
                                    );
                                    out.extend_from_slice(&guard.scrollback);
                                }
                                (68u8, out)
                            }
                            _ => (65u8, b"unsupported".to_vec()),
                        };
                        drop(guard);
                        let _ = write_frame(&mut stream, resp_op, &resp_body);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            state,
            stop,
            handle: Some(handle),
            socket_path,
        }
    }

    fn writes(&self) -> Vec<Vec<u8>> {
        self.state.lock().unwrap().writes.clone()
    }
}

impl Drop for MockControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn write_frame(stream: &mut UnixStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    stream.write_all(&[opcode])?;
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

#[test]
fn etctl_osc133_framings_and_issue_931_regressions() {
    let root = unique_dir("et-etctl-mock");
    let etctl = create_etctl_symlink(&root);

    // Case A: bracket+osc133 auto-detection from connect handshake, exact output + exit code.
    {
        let _mock = MockControlServer::start(
            &root,
            "osc_bracket",
            b"ETCTL_EC=0\r\n\x1b[?2004h\x1b]133;D;0\x07$ ".to_vec(),
            |input, scrollback| {
                if input == b"\x1b[200~printf hi\x1b[201~\r" {
                    scrollback.extend_from_slice(
                        b"\x1b[?2004l\x1b]133;C\x07hi\x1b]133;D;42\x07\x1b[?2004h$ ",
                    );
                }
            },
        );
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "osc_bracket", "printf hi", "--timeout", "5"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(out.status.code(), Some(42), "{out:?}");
        assert_eq!(out.stdout, b"hi");
        let cache = fs::read_to_string(root.join(".et/control/osc_bracket.framing")).unwrap();
        assert_eq!(cache.trim(), "1 1 1");
    }

    // Case B: eval+osc133 auto-detection when bracketed paste is absent.
    {
        let _mock = MockControlServer::start(
            &root,
            "osc_eval",
            b"ETCTL_EC=\r\n\x1b]133;D;0\x07$ ".to_vec(),
            |input, scrollback| {
                let s = String::from_utf8_lossy(input);
                if s.starts_with("eval \"$(cat <<'ETCTL_BODY_") {
                    scrollback.extend_from_slice(b"\x1b]133;C\x07eval_out\x1b]133;D;3\x07$ ");
                }
            },
        );
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "osc_eval", "printf eval_out", "--timeout", "5"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert_eq!(out.stdout, b"eval_out");
        let cache = fs::read_to_string(root.join(".et/control/osc_eval.framing")).unwrap();
        assert_eq!(cache.trim(), "0 1 0");
    }

    // Case C (#931): slow-start shell where echoed `ETCTL_EC=$status` appears immediately
    // but the answer lands after the 3.0s initial window. `detect_framing` must wait
    // instead of firing a fallback probe.
    {
        let mock = MockControlServer::start(
            &root,
            "slow_rc",
            b"set +o histexpand 2>/dev/null; export ETCTL_SESSION='slow_rc'; echo \"ETCTL_EC=$status\""
                .to_vec(),
            |input, scrollback| {
                if input == b"\x1b[200~echo ready\x1b[201~\r" {
                    scrollback.extend_from_slice(
                        b"\x1b[?2004l\x1b]133;C\x07ready\n\x1b]133;D;0\x07\x1b[?2004h$ ",
                    );
                }
            },
        );
        let state_ref = mock.state.clone();
        let delayed = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(3300));
            state_ref
                .lock()
                .unwrap()
                .scrollback
                .extend_from_slice(b"\r\nETCTL_EC=0\r\n\x1b[?2004h\x1b]133;D;0\x07$ ");
        });
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "slow_rc", "echo ready", "--timeout", "10"])
                .env("HOME", &root),
            None,
        );
        delayed.join().unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert_eq!(out.stdout, b"ready\n");
        let cache = fs::read_to_string(root.join(".et/control/slow_rc.framing")).unwrap();
        assert_eq!(cache.trim(), "1 1 1");
        let writes = mock.writes();
        assert!(
            writes
                .iter()
                .all(|w| !String::from_utf8_lossy(w).contains("ETCTL_OSCPROBE_")),
            "must wait for slow handshake instead of firing fallback probe: {writes:?}"
        );
    }

    // Case D (#931): inconclusive probe must NOT persist a `.framing` cache file.
    {
        let _mock = MockControlServer::start(&root, "quiet_probe", Vec::new(), |_, _| {});
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "quiet_probe", "echo x", "--timeout", "0.4"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(out.status.code(), Some(124), "{out:?}");
        assert!(
            !root.join(".et/control/quiet_probe.framing").exists(),
            "inconclusive detection must not write framing cache"
        );
    }

    // Case E1 (#931): malformed body parks on continuation prompt -> paste turns off and
    // re-arms WITHOUT OSC 133 C -> abort promptly with 125 and send Ctrl-C (`\x03`).
    {
        let mock = MockControlServer::start(
            &root,
            "parked",
            b"ETCTL_EC=0\r\n\x1b[?2004h\x1b]133;D;0\x07$ ".to_vec(),
            |input, scrollback| {
                if input == b"\x1b[200~echo \"oops\x1b[201~\r" {
                    scrollback.extend_from_slice(b"\x1b[?2004l\r\ndquote> \x1b[?2004h");
                } else if input == b"\x03" {
                    scrollback.extend_from_slice(b"^C\r\n\x1b]133;D;130\x07\x1b[?2004h$ ");
                }
            },
        );
        let started = Instant::now();
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "parked", "echo \"oops", "--timeout", "15"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(out.status.code(), Some(125), "{out:?}");
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "continuation guard should abort promptly, took {:?}",
            started.elapsed()
        );
        assert!(
            mock.writes().iter().any(|w| w.as_slice() == b"\x03"),
            "continuation abort must send Ctrl-C"
        );
    }

    // Case E2 (#931): running command (already emitted OSC 133 C) that toggles
    // bracketed paste mid-run (e.g. nested TUI/editor) MUST NOT false-fire exit 125.
    {
        let mock = MockControlServer::start(
            &root,
            "nested_tui",
            b"ETCTL_EC=0\r\n\x1b[?2004h\x1b]133;D;0\x07$ ".to_vec(),
            |input, scrollback| {
                if input == b"\x1b[200~run_tui\x1b[201~\r" {
                    scrollback
                        .extend_from_slice(b"\x1b[?2004l\x1b]133;C\x07\x1b[?2004h\x1b[?2004l");
                }
            },
        );
        let state_ref = mock.state.clone();
        let finisher = std::thread::spawn(move || {
            // Wait until etctl sends the command, then stay quiet past the 2.0s grace
            // before finishing with D;0.
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if !state_ref.lock().unwrap().writes.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(2400));
            state_ref
                .lock()
                .unwrap()
                .scrollback
                .extend_from_slice(b"tui_done\x1b]133;D;0\x07\x1b[?2004h$ ");
        });
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "nested_tui", "run_tui", "--timeout", "10"])
                .env("HOME", &root),
            None,
        );
        finisher.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "accepted command toggling bracketed paste must not be aborted: {out:?}"
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("tui_done"),
            "{out:?}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn et1_wrappers_preserve_flags_and_arguments() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let unix_wrapper = fs::read_to_string(repo_root.join("scripts/et1")).unwrap();
    assert!(unix_wrapper.starts_with("#!/bin/sh\n"));
    assert!(unix_wrapper.contains("exec et --close-on-hangup --disconnect-timeout=10080 \"$@\""));

    let win_wrapper = fs::read_to_string(repo_root.join("scripts/et1.cmd")).unwrap();
    assert!(win_wrapper.contains("et --close-on-hangup --disconnect-timeout=10080 %*"));

    let tmp = unique_dir("et-et1-stub");
    let stub = tmp.join("et");
    fs::write(&stub, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let out = run_cmd(
        Command::new(repo_root.join("scripts/et1"))
            .args(["-p", "2222", "alice@dev.example.com", "echo two words"])
            .env(
                "PATH",
                format!("{}:{}", tmp.display(), std::env::var("PATH").unwrap()),
            ),
        None,
    );
    assert!(out.status.success(), "{out:?}");
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(
        lines,
        vec![
            "--close-on-hangup",
            "--disconnect-timeout=10080",
            "-p",
            "2222",
            "alice@dev.example.com",
            "echo two words",
        ]
    );

    // Sibling fallback when PATH omits et's directory (e.g. macOS GUI Remote-SSH);
    // empty PATH ensures a host `/usr/bin/et` cannot mask the sibling stub.
    let sibling_dir = tmp.join("portable");
    fs::create_dir(&sibling_dir).unwrap();
    fs::copy(repo_root.join("scripts/et1"), sibling_dir.join("et1")).unwrap();
    fs::set_permissions(sibling_dir.join("et1"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::copy(&stub, sibling_dir.join("et")).unwrap();
    let fallback = run_cmd(
        Command::new(sibling_dir.join("et1"))
            .args(["-T", "host", "two words"])
            .env("PATH", ""),
        None,
    );
    assert!(fallback.status.success(), "{fallback:?}");
    let fb_lines: Vec<&str> = std::str::from_utf8(&fallback.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(
        fb_lines,
        vec![
            "--close-on-hangup",
            "--disconnect-timeout=10080",
            "-T",
            "host",
            "two words",
        ]
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn etctl_council_round1_regressions() {
    let root = unique_dir("et-etctl-r1");
    let etctl = create_etctl_symlink(&root);

    // 1. CWD shadowing, gc locking/liveness (_live.sock, 0755 sock, orphan .framing),
    //    and symlinked ~/.et/control rejection.
    {
        let mock = MockControlServer::start(&root, "work", b"READY\n".to_vec(), |_, _| {});
        mock.state.lock().unwrap().host = "alpha".to_owned();

        let ctl_dir = root.join(".et/control");
        let cwd = root.join("cwd");
        fs::create_dir(&cwd).unwrap();
        // Dead `./work` socket in CWD must NOT shadow `~/.et/control/work.sock`.
        let cwd_sock = cwd.join("work");
        drop(UnixListener::bind(&cwd_sock).unwrap());

        // Live sockets with invalid name (`_live.sock`) or wide mode (`0755`) must survive `gc`.
        let live_invalid = UnixListener::bind(ctl_dir.join("_live.sock")).unwrap();
        let live_wide_path = ctl_dir.join("wide.sock");
        let _live_wide = UnixListener::bind(&live_wide_path).unwrap();
        fs::set_permissions(&live_wide_path, fs::Permissions::from_mode(0o755)).unwrap();

        // Confirmed dead socket + orphan `.framing` sidecar must be cleaned up.
        let dead_sock = ctl_dir.join("dead.sock");
        drop(UnixListener::bind(&dead_sock).unwrap());
        let orphan_framing = ctl_dir.join("orphan.framing");
        fs::write(&orphan_framing, "1 1 0\n").unwrap();

        let gc_out = run_cmd(
            Command::new(&etctl)
                .arg("gc")
                .current_dir(&cwd)
                .env("HOME", &root),
            None,
        );
        assert!(gc_out.status.success(), "{gc_out:?}");
        assert!(ctl_dir.join("work.sock").exists(), "live work.sock deleted");
        assert!(
            ctl_dir.join("_live.sock").exists(),
            "live _live.sock deleted"
        );
        assert!(live_wide_path.exists(), "live 0755 socket deleted");
        assert!(!dead_sock.exists(), "stale dead.sock not cleaned");
        assert!(!orphan_framing.exists(), "orphan .framing not cleaned");
        drop(live_invalid);

        // 2. `open` rejects destination mismatch for bare hostnames and IPv6 literals.
        for mismatched in ["beta", "[2001:db8::2]"] {
            let open_bad = run_cmd(
                Command::new(&etctl)
                    .args(["open", "work", mismatched])
                    .env("HOME", &root),
                None,
            );
            assert_eq!(
                open_bad.status.code(),
                Some(2),
                "{mismatched}: {open_bad:?}"
            );
        }
        let open_same = run_cmd(
            Command::new(&etctl)
                .args(["open", "work", "alpha"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(open_same.status.code(), Some(0), "{open_same:?}");

        // 3. Large/non-finite timeouts return CLI error exit 2 (no panic); `--timeout 0`
        //    still performs one scan; unreachable `run` prints error once.
        for bad in ["1e20", "1e300", "inf", "nan", "-1"] {
            let out = run_cmd(
                Command::new(&etctl)
                    .args(["expect", "work", "READY", "--timeout", bad])
                    .env("HOME", &root),
                None,
            );
            assert_eq!(out.status.code(), Some(2), "--timeout {bad}: {out:?}");
        }
        let exp0 = run_cmd(
            Command::new(&etctl)
                .args([
                    "expect",
                    "work",
                    "READY",
                    "--from-start",
                    "--exact",
                    "--timeout",
                    "0",
                ])
                .env("HOME", &root),
            None,
        );
        assert_eq!(exp0.status.code(), Some(0), "{exp0:?}");

        let run_missing = run_cmd(
            Command::new(&etctl)
                .args(["run", "nonexistent", "echo hi"])
                .env("HOME", &root),
            None,
        );
        assert_eq!(run_missing.status.code(), Some(2), "{run_missing:?}");
        let missing_err = String::from_utf8_lossy(&run_missing.stderr);
        assert_eq!(
            missing_err.matches("cannot reach session").count(),
            1,
            "expected single error line, got: {missing_err}"
        );

        // 4. `write` chunks payloads larger than 256 KiB instead of failing with Broken pipe.
        let big = vec![b'A'; 300 * 1024];
        let big_out = run_cmd(
            Command::new(&etctl)
                .args(["write", "work"])
                .env("HOME", &root),
            Some(&big),
        );
        assert_eq!(big_out.status.code(), Some(0), "{big_out:?}");
        let total_received: usize = mock.writes().iter().map(Vec::len).sum();
        assert_eq!(total_received, big.len());

        // 5. `read --follow` and `sniff --follow` exit promptly when the pipe reader closes.
        for args in [
            vec!["read", "work", "--follow"],
            vec!["sniff", "work", "--follow"],
        ] {
            let mut child = Command::new(&etctl)
                .args(&args)
                .env("HOME", &root)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let mut one = [0u8; 4];
            let _ = stdout.read(&mut one);
            drop(stdout);
            let exited = child.wait_timeout(Duration::from_secs(3)).unwrap();
            if exited.is_none() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("etctl {args:?} hung after stdout pipe closed");
            }
        }
    }

    // 6. Symlinked `~/.et/control` must be rejected by `gc` without deleting target sockets.
    {
        let sym_home = unique_dir("et-etctl-symhome");
        let outside = unique_dir("et-etctl-outside");
        let outside_sock = outside.join("victim.sock");
        drop(UnixListener::bind(&outside_sock).unwrap());
        fs::create_dir(sym_home.join(".et")).unwrap();
        fs::set_permissions(sym_home.join(".et"), fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&outside, sym_home.join(".et/control")).unwrap();

        let out = run_cmd(Command::new(&etctl).arg("gc").env("HOME", &sym_home), None);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            outside_sock.exists(),
            "gc followed symlinked control dir and deleted outside socket"
        );
        let _ = fs::remove_dir_all(&sym_home);
        let _ = fs::remove_dir_all(&outside);
    }

    // 7. Real PTY signal safety: Ctrl-C cancels `writeln --secret` & `write` without
    //    transmitting input and restores ECHO; SIGTERM on `attach` restores ICANON.
    {
        let mock = MockControlServer::start(&root, "ptysec", b"hi\r\n".to_vec(), |_, _| {});

        // Continuously drain the PTY master until EOF so macOS XNU's
        // `exit1() -> ttywait()` cannot block an exiting session leader on
        // unread bytes (`^C`, `\n`, banners) in the TTY output queue.
        let spawn_pty_drainer = |pair: &portable_pty::PtyPair| {
            let mut reader = pair.master.try_clone_reader().unwrap();
            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
            let handle = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            (rx, handle)
        };

        let wait_marker = |rx: &std::sync::mpsc::Receiver<Vec<u8>>,
                           marker: &[u8],
                           timeout: Duration|
         -> Result<Vec<u8>, Vec<u8>> {
            let deadline = Instant::now() + timeout;
            let mut acc = Vec::new();
            while !acc.windows(marker.len()).any(|w| w == marker) {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(acc);
                };
                match rx.recv_timeout(rem) {
                    Ok(chunk) => acc.extend_from_slice(&chunk),
                    Err(_) => return Err(acc),
                }
            }
            Ok(acc)
        };

        let collect_stty = |pair: portable_pty::PtyPair,
                            rx: std::sync::mpsc::Receiver<Vec<u8>>,
                            drainer: std::thread::JoinHandle<()>|
         -> String {
            while rx.try_recv().is_ok() {}
            let mut stty_cmd = CommandBuilder::new("stty");
            stty_cmd.arg("-a");
            let mut stty_child = pair.slave.spawn_command(stty_cmd).unwrap();
            drop(pair.slave);
            let _ = stty_child.wait();
            let mut out = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(3);
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                match rx.recv_timeout(rem) {
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(_) => break,
                }
            }
            drop(pair.master);
            let _ = drainer.join();
            String::from_utf8_lossy(&out).into_owned()
        };

        // 7a. `writeln --secret` + Ctrl-C -> exits 130, restores ECHO, sends nothing.
        {
            let pair = native_pty_system().openpty(PtySize::default()).unwrap();
            let mut cmd = CommandBuilder::new(&etctl);
            cmd.args(["writeln", "ptysec", "--secret"]);
            cmd.env("HOME", &root);
            let mut child = pair.slave.spawn_command(cmd).unwrap();
            let (out_rx, drainer) = spawn_pty_drainer(&pair);
            wait_marker(&out_rx, b"input (hidden):", Duration::from_secs(3))
                .expect("secret prompt did not appear");
            let mut writer = pair.master.take_writer().unwrap();
            writer.write_all(b"hunt\x03").unwrap();
            writer.flush().unwrap();

            let deadline = Instant::now() + Duration::from_secs(3);
            let status = loop {
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                assert!(
                    Instant::now() < deadline,
                    "hidden writeln did not cancel on Ctrl-C"
                );
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.exit_code(), 130);
            assert!(
                mock.writes().is_empty(),
                "cancelled secret prompt transmitted bytes: {:?}",
                mock.writes()
            );
            drop(writer);
            let stty = collect_stty(pair, out_rx, drainer);
            assert!(
                stty.split_whitespace().any(|t| t == "echo"),
                "ECHO was not restored after Ctrl-C: {stty}"
            );
            assert!(
                !stty.split_whitespace().any(|t| t == "-echo"),
                "ECHO stayed disabled after Ctrl-C: {stty}"
            );

            // Closed stdin (`<&-`) must fail with a read error instead of sending `\n`.
            let closed_out = run_cmd(
                Command::new("sh")
                    .args([
                        "-c",
                        "\"$1\" writeln ptysec --secret <&-",
                        "_",
                        etctl.to_str().unwrap(),
                    ])
                    .env("HOME", &root),
                None,
            );
            assert_eq!(closed_out.status.code(), Some(1), "{closed_out:?}");
            assert!(
                String::from_utf8_lossy(&closed_out.stderr).contains("failed reading hidden input"),
                "{closed_out:?}"
            );
            assert!(mock.writes().is_empty(), "closed stdin transmitted bytes");
        }

        // 7b. `write` from stdin + Ctrl-C -> exits 130, sends nothing.
        {
            let pair = native_pty_system().openpty(PtySize::default()).unwrap();
            let mut cmd = CommandBuilder::new(&etctl);
            cmd.args(["write", "ptysec"]);
            cmd.env("HOME", &root);
            let mut child = pair.slave.spawn_command(cmd).unwrap();
            let (out_rx, drainer) = spawn_pty_drainer(&pair);
            drop(pair.slave);
            let mut writer = pair.master.take_writer().unwrap();
            std::thread::sleep(Duration::from_millis(250));
            writer.write_all(b"rm -rf x\n").unwrap();
            writer.flush().unwrap();
            std::thread::sleep(Duration::from_millis(150));
            writer.write_all(b"\x03").unwrap();
            writer.flush().unwrap();

            let deadline = Instant::now() + Duration::from_secs(3);
            let status = loop {
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                assert!(Instant::now() < deadline, "stdin write ignored Ctrl-C");
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.exit_code(), 130);
            assert!(
                mock.writes().is_empty(),
                "cancelled stdin write transmitted bytes: {:?}",
                mock.writes()
            );
            drop(writer);
            drop(out_rx);
            drop(pair.master);
            let _ = drainer.join();
        }

        // 7c. `attach` + SIGTERM -> exits 143 and restores canonical mode (`icanon`).
        {
            let pair = native_pty_system().openpty(PtySize::default()).unwrap();
            let mut cmd = CommandBuilder::new(&etctl);
            cmd.args(["attach", "ptysec", "--no-resize"]);
            cmd.env("HOME", &root);
            let mut child = pair.slave.spawn_command(cmd).unwrap();
            let (out_rx, drainer) = spawn_pty_drainer(&pair);
            wait_marker(&out_rx, b"etctl attach", Duration::from_secs(3))
                .expect("attach banner did not appear");
            let pid = child.process_id().expect("child pid") as i32;
            kill(Pid::from_raw(pid), Signal::SIGTERM).unwrap();

            let deadline = Instant::now() + Duration::from_secs(3);
            let status = loop {
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                assert!(Instant::now() < deadline, "attach ignored SIGTERM");
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(status.exit_code(), 143);
            let stty = collect_stty(pair, out_rx, drainer);
            assert!(
                stty.split_whitespace().any(|t| t == "icanon"),
                "PTY did not restore canonical mode after SIGTERM: {stty}"
            );
            assert!(
                !stty.split_whitespace().any(|t| t == "-icanon"),
                "PTY left in raw mode after SIGTERM: {stty}"
            );
        }
    }

    // 8. Disconnected ET link (`connected=0`) must not false-fire continuation exit 125.
    {
        let mock = MockControlServer::start(
            &root,
            "stalled_link",
            b"ETCTL_EC=\r\n\x1b[?2004h$ ".to_vec(),
            |_, _| {},
        );
        mock.state.lock().unwrap().connected = false;
        let state_ref = mock.state.clone();
        let reconnector = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let tag = loop {
                if let Some(w) = state_ref.lock().unwrap().writes.last() {
                    let s = String::from_utf8_lossy(w);
                    if let Some(pos) = s.find("ETCTL_") {
                        let rest = &s[pos..];
                        let end = rest
                            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .unwrap_or(rest.len());
                        break rest[..end].to_owned();
                    }
                }
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            // Stay disconnected past the 2.0s continuation fallback grace, then reconnect.
            std::thread::sleep(Duration::from_millis(2500));
            let mut g = state_ref.lock().unwrap();
            g.connected = true;
            g.scrollback
                .extend_from_slice(format!("\r\n{tag}\r\nok\r\n{tag}:0\r\n").as_bytes());
        });
        let out = run_cmd(
            Command::new(&etctl)
                .args(["run", "stalled_link", "echo ok", "--timeout", "10"])
                .env("HOME", &root),
            None,
        );
        reconnector.join().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "disconnected link should not false-fire exit 125: {out:?}"
        );
        assert_eq!(out.stdout, b"ok\r\n");
    }

    let _ = fs::remove_dir_all(&root);
}
