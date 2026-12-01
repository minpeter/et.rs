use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use wait_timeout::ChildExt;

const TIMEOUT: Duration = Duration::from_secs(10);
static NEXT_STACK: AtomicU64 = AtomicU64::new(1);

pub struct Stack {
    pub directory: std::path::PathBuf,
    /// A private, short `TMPDIR` for clients of this stack. `et` keeps its
    /// SSH control master under `$TMPDIR/et-ssh-<uid>`, falling back to the
    /// shared `/tmp/et-ssh-<uid>` when that path is too long for a socket, so
    /// parallel tests aiming at the same fake destination would otherwise
    /// race on one master and its startup lock.
    pub tmp: std::path::PathBuf,
    pub router: std::path::PathBuf,
    pub terminal: std::path::PathBuf,
    pub ssh_count: std::path::PathBuf,
    pub port: u16,
    server: Option<std::process::Child>,
}

impl Stack {
    pub fn start() -> Self {
        // Darwin TMPDIR is already long. Leave sockaddr_un room for tests
        // that use this directory as TMPDIR and append an agent proxy path.
        let directory = std::env::temp_dir().join(format!(
            "etr-{}-{}",
            std::process::id(),
            NEXT_STACK.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let router = directory.join("router.sock");
        // Short on every platform (Darwin's TMPDIR is long), so `et` never
        // falls back to the shared control directory.
        let tmp = std::path::Path::new("/tmp").join(format!(
            "etk-{}-{}",
            std::process::id(),
            NEXT_STACK.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
        let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let config = directory.join("et.cfg");
        fs::write(
            &config,
            format!(
                "[Networking]\nport={port}\nbind_ip=127.0.0.1\n\
                 [Debug]\nserverfifo={}\n",
                router.display()
            ),
        )
        .unwrap();
        let mut server = Command::new(env!("CARGO_BIN_EXE_et"))
            .args(["server", "--cfgfile"])
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_ready(&mut server, port, &router);
        let ssh_count = directory.join("ssh-count");
        fs::write(&ssh_count, "").unwrap();
        let ssh = directory.join("ssh");
        fs::write(
            &ssh,
            "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then\n\
             if [ -n \"$ET_SSH_CONFIG\" ]; then printf '%s' \"$ET_SSH_CONFIG\"; exit 0; fi\n\
             printf 'hostname 127.0.0.1\\nuser tester\\n'; exit 0; fi\n\
             printf x >> \"$ET_SSH_COUNT\"\nfor last do :; done\n\
             output=\"${ET_SSH_COUNT}.output.$$\"\ntrap '/bin/rm -f \"$output\"' EXIT\n\
             trap 'exit 129' HUP\ntrap 'exit 130' INT\ntrap 'exit 143' TERM\n\
             /bin/sh -c \"$last\" > \"$output\"\nstatus=$?\n/bin/cat \"$output\" || exit $?\n\
             exit \"$status\"\n",
        )
        .unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
        let terminal = directory.join("etterminal");
        symlink(env!("CARGO_BIN_EXE_et"), &terminal).unwrap();
        Self {
            directory,
            tmp,
            router,
            terminal,
            ssh_count,
            port,
            server: Some(server),
        }
    }

    pub fn shutdown(&mut self) {
        let mut server = self.server.take().unwrap();
        let pid = Pid::from_raw(i32::try_from(server.id()).unwrap());
        kill(pid, Signal::SIGTERM).unwrap();
        assert!(server.wait_timeout(TIMEOUT).unwrap().unwrap().success());
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        if let Some(server) = self.server.as_mut() {
            let pid = Pid::from_raw(i32::try_from(server.id()).unwrap());
            let _ = kill(pid, Signal::SIGTERM);
            let _ = server.wait_timeout(TIMEOUT);
        }
        let _ = fs::remove_dir_all(&self.directory);
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

pub fn mkfifo(path: &std::path::Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn wait_ready(server: &mut std::process::Child, port: u16, router: &std::path::Path) {
    let stdout = server.stdout.take().unwrap();
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    assert_eq!(
        receiver.recv_timeout(TIMEOUT).unwrap().unwrap(),
        format!(
            "ETSERVER_READY tcp=127.0.0.1:{port} router={}\n",
            router.display()
        )
    );
}
