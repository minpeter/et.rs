//! Named sessions leave the local list and the server registry when the shell exits.
#![cfg(unix)]
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod reconnect_stack;

use std::fs;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use reconnect_stack::{shell_quote, Stack};
use wait_timeout::ChildExt;

const TIMEOUT: Duration = Duration::from_secs(20);

#[test]
fn ended_named_session_leaves_the_list_and_attach_says_it_ended() {
    let mut stack = Stack::start();
    let name = "work";
    let stop = stack.directory.join("stop");
    let command = format!(
        "printf 'LIVE\\n'; while [ ! -f {} ]; do sleep 0.05; done; printf 'ENDED\\n'",
        shell_quote(stop.to_str().unwrap())
    );
    let mut client = et(&stack)
        .args(["--name", name, "--command", &command, "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout_pipe = client.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut output = String::new();
        let mut pipe = stdout_pipe;
        pipe.read_to_string(&mut output).unwrap();
        output
    });
    let session = stack.directory.join(".et/sessions").join(name);
    wait_until("named session is listed while the shell is running", || {
        session.is_file() && list(&stack, "127.0.0.1").contains(name)
    });
    fs::write(&stop, b"1").unwrap();
    let status = client
        .wait_timeout(TIMEOUT)
        .unwrap()
        .unwrap_or_else(|| panic!("named client did not exit"));
    let stdout = reader.join().unwrap();
    let mut stderr = String::new();
    client
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(status.success(), "stdout={stdout:?} stderr={stderr:?}");
    assert!(stdout.contains("ENDED"), "{stdout:?}");
    assert!(
        !list(&stack, "127.0.0.1").contains(name),
        "ended session still listed: {}",
        list(&stack, "127.0.0.1")
    );
    assert!(!session.exists(), "ended session file is still present");
    expect_attach_missing(&stack, name);
    assert!(
        !list(&stack, "127.0.0.1").contains(name),
        "stale session returned to the list"
    );
    stack.shutdown();
}

#[test]
fn attach_unknown_name_says_the_session_ended() {
    let mut stack = Stack::start();
    expect_attach_missing(&stack, "missing");
    stack.shutdown();
}

#[test]
fn auto_named_session_tracks_title_lists_table_resolves_substring_and_touches_savedat() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let mut stack = Stack::start();
    let sessions_dir = stack.directory.join(".et/sessions");

    // 1. Bare interactive session auto-generates YYYYMMDD-xxxx and tracks OSC 2 title.
    let mut client = et(&stack)
        .arg("127.0.0.1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = client.stdin.take().unwrap();
    let stdout_pipe = client.stdout.take().unwrap();
    let drain_stdout = std::thread::spawn(move || {
        let mut out = String::new();
        let mut pipe = stdout_pipe;
        let _ = pipe.read_to_string(&mut out);
        out
    });
    let mut auto_name = String::new();
    wait_until("auto-generated session file appears", || {
        let Ok(entries) = fs::read_dir(&sessions_dir) else {
            return false;
        };
        let names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        if names.len() == 1 {
            auto_name = names[0].clone();
            true
        } else {
            false
        }
    });
    let (date_part, suffix_part) = auto_name
        .split_once('-')
        .unwrap_or_else(|| panic!("expected YYYYMMDD-xxxx, got {auto_name:?}"));
    assert_eq!(date_part.len(), 8, "{auto_name}");
    assert!(date_part.bytes().all(|b| b.is_ascii_digit()), "{auto_name}");
    assert_eq!(suffix_part.len(), 4, "{auto_name}");
    assert!(
        suffix_part.bytes().all(|b| b.is_ascii_alphanumeric()),
        "{auto_name}"
    );

    stdin
        .write_all(b"printf '\\033]2;Deploy Backend\\007'; echo TITLE_DONE\n")
        .unwrap();
    stdin.flush().unwrap();

    wait_until("list table displays persisted title", || {
        let table = list(&stack, "127.0.0.1");
        let Some(header) = table.lines().next() else {
            return false;
        };
        header.contains("NAME")
            && header.contains("TITLE")
            && header.contains("HOST")
            && header.contains("PORT")
            && header.contains("LAST SEEN")
            && table.contains(&auto_name)
            && table.contains("Deploy Backend")
    });

    // Detach the client without closing the remote shell.
    drop(stdin);
    let _ = client.kill();
    let _ = client.wait();
    let _ = drain_stdout.join();

    // Backdate savedat so we can verify --attach touches it.
    let session_path = sessions_dir.join(&auto_name);
    let original = fs::read_to_string(&session_path).unwrap();
    let backdated = original
        .lines()
        .map(|line| {
            if line.starts_with("savedat=") {
                "savedat=100"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&session_path, &backdated).unwrap();
    fs::set_permissions(&session_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Ambiguous substring query lists matching candidates and exits non-zero.
    let decoy = sessions_dir.join("deploy-decoy");
    let decoy_body = format!(
        "version=1\nname=deploy-decoy\nhost=127.0.0.1\nport={}\nid=0000000000000001\npasskey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nsavedat=200\ntitle=Deploy Staging\nuser=\n",
        stack.port
    );
    fs::write(&decoy, decoy_body).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
    let ambiguous = et(&stack)
        .args(["--attach", "deploy", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(!ambiguous.status.success(), "{ambiguous:?}");
    let ambig_err = String::from_utf8(ambiguous.stderr).unwrap();
    assert!(
        ambig_err.contains("multiple saved sessions match"),
        "{ambig_err}"
    );
    assert!(ambig_err.contains(&auto_name), "{ambig_err}");
    assert!(ambig_err.contains("deploy-decoy"), "{ambig_err}");
    fs::remove_file(&decoy).unwrap();

    // 3. Case-insensitive title substring reattaches and touches savedat.
    let mut attached = et(&stack)
        .args(["--attach", "deploy back", "127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut attach_in = attached.stdin.take().unwrap();
    let attach_out = attached.stdout.take().unwrap();
    let attach_reader = std::thread::spawn(move || {
        let mut out = String::new();
        let mut pipe = attach_out;
        pipe.read_to_string(&mut out).unwrap();
        out
    });
    wait_until("attach touches savedat timestamp", || {
        fs::read_to_string(&session_path)
            .ok()
            .and_then(|body| {
                body.lines()
                    .find_map(|line| line.strip_prefix("savedat="))
                    .and_then(|value| value.parse::<i64>().ok())
            })
            .is_some_and(|ts| ts > 1_000_000_000)
    });
    attach_in.write_all(b"echo REATTACH_OK; exit\n").unwrap();
    attach_in.flush().unwrap();
    let status = attached
        .wait_timeout(TIMEOUT)
        .unwrap()
        .unwrap_or_else(|| panic!("attached session did not exit"));
    let out = attach_reader.join().unwrap();
    assert!(status.success(), "out={out:?}");
    assert!(out.contains("REATTACH_OK"), "out={out:?}");
    assert!(
        !session_path.exists(),
        "auto-named session file survived clean remote exit"
    );

    // 4. Case-insensitive title substring works on --kill too.
    let mut killable = et(&stack)
        .args(["--name", "canary-box", "127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut kill_in = killable.stdin.take().unwrap();
    let kill_out = killable.stdout.take().unwrap();
    let kill_drain = std::thread::spawn(move || {
        let mut out = String::new();
        let mut pipe = kill_out;
        let _ = pipe.read_to_string(&mut out);
    });
    let canary_path = sessions_dir.join("canary-box");
    wait_until("canary-box saved", || canary_path.is_file());
    kill_in
        .write_all(b"printf '\\033]0;Release Canary\\007'\n")
        .unwrap();
    kill_in.flush().unwrap();
    wait_until("canary title persisted", || {
        list(&stack, "127.0.0.1").contains("Release Canary")
    });
    drop(kill_in);
    let _ = killable.kill();
    let _ = killable.wait();
    let _ = kill_drain.join();

    let killed = et(&stack)
        .args(["--kill", "release can", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(killed.status.success(), "{killed:?}");
    assert!(!canary_path.exists(), "killed session file still exists");

    stack.shutdown();
}

fn et(stack: &Stack) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_et"));
    command
        .env(
            "PATH",
            format!(
                "{}:{}",
                stack.directory.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("HOME", &stack.directory)
        .env("ET_SSH_COUNT", &stack.ssh_count)
        .env("TMPDIR", &stack.tmp)
        .env("ET_SHELL", "/bin/sh")
        .env("TERM", "xterm-256color")
        .args(["--terminal-path"])
        .arg(&stack.terminal)
        .args(["--serverfifo"])
        .arg(&stack.router)
        .args(["--port", &stack.port.to_string()]);
    command
}

fn list(stack: &Stack, host: &str) -> String {
    let output = et(stack).args(["--list", host]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn expect_attach_missing(stack: &Stack, name: &str) {
    let mut attach = et(stack)
        .args(["--attach", name, "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let status = match attach.wait_timeout(TIMEOUT).unwrap() {
        Some(status) => status,
        None => {
            let _ = attach.kill();
            let _ = attach.wait();
            panic!("attach to {name} did not exit");
        }
    };
    let mut attach_error = String::new();
    attach
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut attach_error)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{attach_error:?}");
    assert!(
        attach_error.contains("session not found or ended"),
        "{attach_error:?}"
    );
    assert!(
        !attach_error.contains("could not open the session file"),
        "{attach_error:?}"
    );
    assert!(
        !attach_error.contains("client is not registered"),
        "{attach_error:?}"
    );
    assert!(
        !attach_error.contains("rejected the session key"),
        "{attach_error:?}"
    );
}

fn wait_until(description: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        if ready() {
            return;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("timed out waiting until {description}");
}
