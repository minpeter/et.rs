use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use wait_timeout::ChildExt;

use crate::bootstrap::{
    append_ssh_config_flag, is_forced_operational_option, parse_id_passkey, parse_shell_probe,
    Credentials, InvocationCompletion, RemoteShell, SshInvocation,
};
use crate::deadline::Deadline;
use crate::error::ClientError;

pub const MAX_SSH_STDOUT: usize = 1024 * 1024;
// The remote registration phase is bounded at 45 seconds. Leave explicit
// budget for SSH configuration, authentication, propagation of a structured
// remote timeout, and cancellation cleanup.
pub const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
// Darwin's sockaddr_un limit is 104 bytes and Linux's is 108. Keep room for
// OpenSSH's trailing NUL and platform-specific handling.
#[cfg(unix)]
const MAX_CONTROL_PATH_BYTES: usize = 90;

#[derive(Debug)]
pub struct SshOutput {
    /// Exit status, or `None` when an invocation-specific completion marker
    /// arrived before the SSH process exited.
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
}

pub trait SshRunner {
    fn run(&self, invocation: &SshInvocation, deadline: Deadline)
        -> Result<SshOutput, ClientError>;
}

#[derive(Debug, Clone, Copy)]
pub struct SystemSsh {
    timeout: Duration,
}

impl Default for SystemSsh {
    fn default() -> Self {
        Self::with_timeout(DEFAULT_BOOTSTRAP_TIMEOUT)
    }
}

impl SystemSsh {
    pub const fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }

    pub fn deadline(self) -> Deadline {
        Deadline::after(self.timeout)
    }
}

const CONTROL_MODE_NONE: u8 = 0;
const CONTROL_MODE_AUTO_PERSIST: u8 = 1;
const CONTROL_MODE_REUSE: u8 = 2;
const CONTROL_MODE_USER_REUSE: u8 = 3;
const REMOTE_SHELL_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// User-configured SSH `ControlPath` status discovered from `ssh -G`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserControlPath<'a> {
    /// `ssh -G` confirmed no user ControlPath is configured (or `none`).
    None,
    /// `ssh -G` reported a configured user ControlPath (literal or tokenized).
    Configured(&'a str),
    /// `ssh -G` did not emit control directives or CLI options shadowed `ControlPath`.
    Unknown,
}

/// SSH runner scoped to one ET bootstrap. It first preserves any working
/// user-configured master, then converges on ET's destination-wide master.
pub struct SshSession<'a> {
    runner: &'a dyn SshRunner,
    control_path: Option<PathBuf>,
    mode: AtomicU8,
    shell_cache_path: Option<PathBuf>,
}

pub struct SshMasterTarget<'a> {
    pub host_alias: &'a str,
    pub user: Option<&'a str>,
    pub resolved_host: &'a str,
    pub resolved_port: u16,
    pub jumphost: Option<&'a str>,
    pub user_control_path: UserControlPath<'a>,
}

impl<'a> SshSession<'a> {
    pub fn start(
        runner: &'a dyn SshRunner,
        target: SshMasterTarget<'_>,
        ssh_options: &[String],
        ssh_config: Option<&str>,
        deadline: Deadline,
    ) -> Self {
        let destination = target.user.map_or_else(
            || target.host_alias.to_owned(),
            |user| format!("{user}@{}", target.host_alias),
        );
        let jumphost = target.jumphost;
        let dest_hash = destination_hash(
            target.user.unwrap_or(""),
            target.resolved_host,
            target.resolved_port,
            jumphost,
        );
        let directory = ensure_control_directory();
        let shell_cache_path = directory
            .as_ref()
            .map(|dir| dir.join(format!("{dest_hash}.shell")));

        if should_check_user_control_master(target.user_control_path)
            && check_master(
                runner,
                &destination,
                jumphost,
                ssh_options,
                ssh_config,
                None,
                deadline,
            )
        {
            return Self {
                runner,
                control_path: None,
                mode: AtomicU8::new(CONTROL_MODE_USER_REUSE),
                shell_cache_path,
            };
        }

        #[cfg(not(unix))]
        {
            let _ = (&destination, ssh_options, ssh_config, deadline);
            return Self {
                runner,
                control_path: None,
                mode: AtomicU8::new(CONTROL_MODE_NONE),
                shell_cache_path,
            };
        }

        #[cfg(unix)]
        {
            let Some(directory) = directory else {
                et_cli::logging::warn("could not create private SSH control directory; continuing without ET multiplexing");
                return Self {
                    runner,
                    control_path: None,
                    mode: AtomicU8::new(CONTROL_MODE_NONE),
                    shell_cache_path: None,
                };
            };
            let path = directory.join(dest_hash);
            // Never hand ssh a path that already exists as something other than a
            // socket, or as a symlink: fall back rather than "repairing" it, since
            // removing another party's file is itself an attack primitive.
            match inspect_control_socket(&path) {
                ControlSocketState::Refused => {
                    et_cli::logging::warn(
                        "SSH control socket path is not a private socket; continuing without ET multiplexing",
                    );
                    Self {
                        runner,
                        control_path: None,
                        mode: AtomicU8::new(CONTROL_MODE_NONE),
                        shell_cache_path,
                    }
                }
                ControlSocketState::Absent => {
                    // Cold connect: skip pre-check and `-MNf` subprocesses and let
                    // the first remote command establish the ControlPersist master
                    // via `-oControlMaster=auto -oControlPersist=15`.
                    Self {
                        runner,
                        control_path: Some(path),
                        mode: AtomicU8::new(CONTROL_MODE_AUTO_PERSIST),
                        shell_cache_path,
                    }
                }
                ControlSocketState::Socket => {
                    // Warm socket on disk: verify liveness once. If stale, fall
                    // back unmultiplexed rather than unlinking the socket file.
                    if check_master(
                        runner,
                        &destination,
                        jumphost,
                        ssh_options,
                        ssh_config,
                        Some(&path),
                        deadline,
                    ) {
                        Self {
                            runner,
                            control_path: Some(path),
                            mode: AtomicU8::new(CONTROL_MODE_REUSE),
                            shell_cache_path,
                        }
                    } else {
                        et_cli::logging::warn(
                            "private SSH control socket is not responding; continuing without ET multiplexing",
                        );
                        Self {
                            runner,
                            control_path: None,
                            mode: AtomicU8::new(CONTROL_MODE_NONE),
                            shell_cache_path,
                        }
                    }
                }
            }
        }
    }

    pub fn cached_remote_shell(&self) -> Option<RemoteShell> {
        read_shell_cache(self.shell_cache_path.as_deref()?)
    }

    pub fn cache_remote_shell(&self, shell: RemoteShell) {
        if let Some(path) = self.shell_cache_path.as_deref() {
            write_shell_cache(path, shell);
        }
    }

    pub fn clear_cached_remote_shell(&self) {
        if let Some(path) = self.shell_cache_path.as_deref() {
            clear_shell_cache(path);
        }
    }

    /// True when this session has an established SSH ControlMaster (either ET's
    /// private socket or a user-configured master), proving transport/auth
    /// already succeeded.
    pub fn has_active_master(&self) -> bool {
        matches!(
            self.mode.load(Ordering::Acquire),
            CONTROL_MODE_REUSE | CONTROL_MODE_USER_REUSE
        )
    }
}

impl SshRunner for SshSession<'_> {
    fn run(
        &self,
        invocation: &SshInvocation,
        deadline: Deadline,
    ) -> Result<SshOutput, ClientError> {
        let mode = self.mode.load(Ordering::Acquire);
        let Some(path) = self.control_path.as_ref() else {
            return self.runner.run(invocation, deadline);
        };
        match mode {
            CONTROL_MODE_REUSE => {
                let mut invocation = invocation.clone();
                invocation.args.splice(
                    0..0,
                    [
                        "-oControlMaster=no".to_owned(),
                        format!("-oControlPath={}", path.display()),
                    ],
                );
                invocation.control_path = Some(path.clone());
                self.runner.run(&invocation, deadline)
            }
            CONTROL_MODE_AUTO_PERSIST => {
                let lock_path = path.with_extension("lock");
                let _lock = match StartupLock::acquire(lock_path.clone()) {
                    Some(lock) => Some(lock),
                    None => {
                        let wait_started = std::time::Instant::now();
                        while lock_path.exists()
                            && !control_socket_exists(path)
                            && wait_started.elapsed() < Duration::from_secs(5)
                        {
                            let Some(remaining) = deadline.remaining() else {
                                break;
                            };
                            let race_remaining =
                                Duration::from_secs(5).saturating_sub(wait_started.elapsed());
                            thread::sleep(
                                remaining.min(race_remaining).min(Duration::from_millis(25)),
                            );
                        }
                        None
                    }
                };
                if !usable_control_socket(path) {
                    self.mode.store(CONTROL_MODE_NONE, Ordering::Release);
                    return self.runner.run(invocation, deadline);
                }
                let mut invocation = invocation.clone();
                invocation.args.splice(
                    0..0,
                    [
                        "-oControlMaster=auto".to_owned(),
                        "-oControlPersist=15".to_owned(),
                        format!("-oControlPath={}", path.display()),
                    ],
                );
                invocation.control_path = Some(path.clone());
                let result = self.runner.run(&invocation, deadline);
                if control_socket_exists(path) {
                    self.mode.store(CONTROL_MODE_REUSE, Ordering::Release);
                } else {
                    self.mode.store(CONTROL_MODE_NONE, Ordering::Release);
                }
                result
            }
            _ => self.runner.run(invocation, deadline),
        }
    }
}

fn should_check_user_control_master(user_control_path: UserControlPath<'_>) -> bool {
    match user_control_path {
        UserControlPath::None => false,
        UserControlPath::Unknown => true,
        UserControlPath::Configured(path) => {
            if path.is_empty() || path.eq_ignore_ascii_case("none") {
                return false;
            }
            if path.contains('%') || path.starts_with('~') {
                return true;
            }
            !matches!(
                std::fs::symlink_metadata(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        }
    }
}

fn check_master(
    runner: &dyn SshRunner,
    destination: &str,
    jumphost: Option<&str>,
    ssh_options: &[String],
    ssh_config: Option<&str>,
    control_path: Option<&Path>,
    deadline: Deadline,
) -> bool {
    let mut args = vec!["-O".to_owned(), "check".to_owned()];
    append_ssh_config_flag(&mut args, ssh_config);
    if let Some(jumphost) = jumphost {
        args.extend(["-J".to_owned(), jumphost.to_owned()]);
    }
    if let Some(path) = control_path {
        args.extend([
            "-oControlMaster=no".to_owned(),
            format!("-oControlPath={}", path.display()),
        ]);
    }
    append_master_options(&mut args, ssh_options);
    args.push("-oLogLevel=QUIET".to_owned());
    args.push(destination.to_owned());
    run_checked(
        runner,
        &SshInvocation {
            program: "ssh".to_owned(),
            args,
            operation: "checking for an SSH control master",
            completion: InvocationCompletion::Exit,
            control_path: control_path.map(Path::to_owned),
        },
        deadline,
    )
    .is_ok()
}

fn append_master_options(args: &mut Vec<String>, ssh_options: &[String]) {
    args.extend([
        "-oClearAllForwardings=yes".to_owned(),
        "-oRemoteCommand=none".to_owned(),
        "-oPermitLocalCommand=no".to_owned(),
        "-oSessionType=default".to_owned(),
    ]);
    args.extend(
        ssh_options
            .iter()
            .filter(|option| !is_forced_operational_option(option))
            .map(|option| format!("-o{option}")),
    );
}

struct StartupLock(PathBuf);

impl StartupLock {
    fn acquire(path: PathBuf) -> Option<Self> {
        std::fs::create_dir(&path).ok().map(|()| Self(path))
    }
}

impl Drop for StartupLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn ensure_control_directory() -> Option<PathBuf> {
    let path = control_directory_root(&std::env::temp_dir());
    match create_private_directory(&path) {
        Ok(()) => Some(path),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && private_directory(&path) => {
            Some(path)
        }
        Err(_) => None,
    }
}

fn control_directory_root(temp: &Path) -> PathBuf {
    #[cfg(unix)]
    let suffix = format!("et-ssh-{}", rustix::process::getuid().as_raw());
    #[cfg(not(unix))]
    let suffix = "et-ssh";
    #[cfg(unix)]
    let path = temp.join(&suffix);
    #[cfg(not(unix))]
    let path = temp.join(suffix);
    #[cfg(unix)]
    if control_path_len(&path.join("0".repeat(32))) > MAX_CONTROL_PATH_BYTES {
        return PathBuf::from("/tmp").join(suffix);
    }
    path
}

fn destination_hash(user: &str, host: &str, port: u16, jumphost: Option<&str>) -> String {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET;
    for value in [
        user,
        &host.to_ascii_lowercase(),
        &port.to_string(),
        jumphost.unwrap_or(""),
    ] {
        for byte in value.len().to_be_bytes().into_iter().chain(value.bytes()) {
            hash ^= u128::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    format!("{hash:032x}")
}

#[cfg(unix)]
fn control_path_len(path: &Path) -> usize {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().len()
}

#[cfg(unix)]
fn create_private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700).create(path)
}

#[cfg(unix)]
fn private_directory(path: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // symlink_metadata, never metadata: the control root can live in a
    // world-writable /tmp, where another user may plant a symlink under the
    // name we expect. Following it would validate their target, not our path.
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_dir()
            && metadata.uid() == rustix::process::getuid().as_raw()
            && metadata.permissions().mode() & 0o777 == 0o700
    })
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlSocketState {
    Absent,
    Socket,
    Refused,
}

#[cfg(unix)]
fn inspect_control_socket(path: &Path) -> ControlSocketState {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => ControlSocketState::Socket,
        Ok(_) => ControlSocketState::Refused,
        Err(error) if error.kind() == io::ErrorKind::NotFound => ControlSocketState::Absent,
        Err(_) => ControlSocketState::Refused,
    }
}

#[cfg(unix)]
fn control_socket_exists(path: &Path) -> bool {
    inspect_control_socket(path) == ControlSocketState::Socket
}

#[cfg(not(unix))]
fn control_socket_exists(_path: &Path) -> bool {
    false
}

/// Whether the multiplexing socket path is safe to hand to ssh.
///
/// An absent path is fine: ssh's own master creates it. Anything that already
/// exists must be a real Unix socket and must not be a symlink, so a planted
/// file, directory, or link cannot redirect our sessions. The parent directory
/// is separately proven to be a uid-owned 0700 real directory, which is what
/// keeps another *user* out; a same-uid process is inside our trust boundary
/// either way (it can ptrace us), exactly as OpenSSH's own predictable
/// `~/.ssh/cm-%r@%h:%p` ControlPaths already assume.
#[cfg(unix)]
fn usable_control_socket(path: &Path) -> bool {
    inspect_control_socket(path) != ControlSocketState::Refused
}

#[cfg(not(unix))]
fn usable_control_socket(_path: &Path) -> bool {
    true
}

fn read_shell_cache(path: &Path) -> Option<RemoteShell> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > 16 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::getuid().as_raw() {
            return None;
        }
    }
    let modified = metadata.modified().ok()?;
    if modified.elapsed().ok()? > REMOTE_SHELL_CACHE_TTL {
        return None;
    }
    match std::fs::read_to_string(path).ok()?.trim() {
        "cmd" => Some(RemoteShell::Cmd),
        "posix" => Some(RemoteShell::Posix),
        _ => None,
    }
}

fn write_shell_cache(path: &Path, shell: RemoteShell) {
    let value = match shell {
        RemoteShell::Posix => "posix\n",
        RemoteShell::Cmd => "cmd\n",
    };
    let tmp = path.with_extension(format!("shell.{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let Ok(mut file) = options.open(&tmp) else {
        return;
    };
    use std::io::Write;
    if file.write_all(value.as_bytes()).is_ok() {
        drop(file);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
    }
}

fn clear_shell_cache(path: &Path) {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.file_type().is_file() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::getuid().as_raw() {
            return;
        }
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(not(unix))]
fn create_private_directory(path: &Path) -> io::Result<()> {
    std::fs::create_dir(path)
}

#[cfg(not(unix))]
fn private_directory(path: &Path) -> bool {
    path.is_dir()
}

impl SshRunner for SystemSsh {
    fn run(
        &self,
        invocation: &SshInvocation,
        deadline: Deadline,
    ) -> Result<SshOutput, ClientError> {
        if deadline.remaining().is_none() {
            return Err(ClientError::SshTimeout(invocation.operation));
        }
        let mut command = Command::new(&invocation.program);
        let checks_control_master = invocation
            .args
            .first()
            .is_some_and(|argument| argument == "-O")
            && invocation
                .args
                .get(1)
                .is_some_and(|argument| argument == "check");
        // Do not inherit the client's stdin: OpenSSH would forward it to the
        // bootstrap session and consume the remote command stream (e.g. piped
        // `et -T` input or VS Code's install script). ssh stays in our process
        // group so it can still prompt on the controlling terminal (/dev/tty)
        // for passwords, passphrases, and host-key confirmations, matching
        // upstream `SubprocessToStringInteractive`.
        command
            .args(&invocation.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if checks_control_master {
                Stdio::null()
            } else {
                Stdio::inherit()
            });
        let mut child = command.spawn().map_err(ClientError::SshSpawn)?;
        let child_pid = process_id(child.id());
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                terminate_and_reap(&mut child, child_pid, None)?;
                return Err(ClientError::SshStdout(io::Error::other(
                    "ssh stdout pipe was not created",
                )));
            }
        };
        // Identify the stdout pipe so descendants that outlive ssh while still
        // holding it can be found even after they re-parent to init.
        let pipe = invocation
            .control_path
            .is_none()
            .then(|| pipe_identity(&stdout))
            .flatten();
        let (receiver, reader) = match spawn_reader(stdout, invocation.completion) {
            Ok(reader) => reader,
            Err(error) => {
                terminate_and_reap(&mut child, child_pid, pipe)?;
                return Err(ClientError::SshStdout(error));
            }
        };

        let remaining = match deadline.remaining() {
            Some(remaining) => remaining,
            None => {
                stop_child(&mut child, child_pid, pipe, reader)?;
                return Err(ClientError::SshTimeout(invocation.operation));
            }
        };
        match receiver.recv_timeout(remaining) {
            Ok(Capture::Complete(stdout)) => {
                // EOF proves zero processes still hold the stdout pipe write end,
                // so no `/proc` pipe-holder scan is needed even if exit waits fail.
                if let Err(error) = join_reader(reader) {
                    terminate_and_reap(&mut child, child_pid, None)?;
                    return Err(error);
                }
                let status =
                    wait_for_exit(&mut child, child_pid, None, deadline, invocation.operation)?;
                Ok(SshOutput {
                    status: Some(status),
                    stdout,
                })
            }
            Ok(Capture::Marker { stdout, eof }) => {
                if eof {
                    if let Ok(Some(status)) = child.wait_timeout(Duration::from_millis(50)) {
                        let _ = join_reader(reader);
                        return Ok(SshOutput {
                            status: Some(status),
                            stdout,
                        });
                    }
                }
                let cleanup_pipe = (!eof).then_some(pipe).flatten();
                // Preserve a direct child's status when it exited before a
                // pipe-holding descendant emitted the completion marker.
                let status = match child.try_wait() {
                    Ok(status) => status,
                    Err(error) => {
                        stop_child(&mut child, child_pid, cleanup_pipe, reader)?;
                        return Err(ClientError::SshWait(error));
                    }
                };
                // The remote terminal is registered and detached; stop waiting
                // on a channel a detached child may keep open.
                stop_child(&mut child, child_pid, cleanup_pipe, reader)?;
                Ok(SshOutput { status, stdout })
            }
            Ok(Capture::TooLarge) => {
                stop_child(&mut child, child_pid, pipe, reader)?;
                Err(ClientError::SshOutputTooLarge(MAX_SSH_STDOUT))
            }
            Ok(Capture::Failed(error)) => {
                stop_child(&mut child, child_pid, pipe, reader)?;
                Err(ClientError::SshStdout(error))
            }
            Err(RecvTimeoutError::Timeout) => {
                stop_child(&mut child, child_pid, pipe, reader)?;
                Err(ClientError::SshTimeout(invocation.operation))
            }
            Err(RecvTimeoutError::Disconnected) => {
                stop_child(&mut child, child_pid, pipe, reader)?;
                Err(ClientError::SshStdout(io::Error::other(
                    "ssh stdout reader stopped unexpectedly",
                )))
            }
        }
    }
}

pub fn run_checked<R: SshRunner + ?Sized>(
    runner: &R,
    invocation: &SshInvocation,
    deadline: Deadline,
) -> Result<Vec<u8>, ClientError> {
    let output = runner.run(invocation, deadline)?;
    // A bootstrap that stopped at the marker has no meaningful status.
    if let Some(status) = output.status {
        if !status.success() {
            return Err(ClientError::SshNonZero(status.code()));
        }
    }
    Ok(output.stdout)
}

pub fn run_shell_probe<R: SshRunner + ?Sized>(
    runner: &R,
    invocation: &SshInvocation,
    deadline: Deadline,
) -> Result<RemoteShell, ClientError> {
    let output = runner.run(invocation, deadline)?;
    if let Some(status) = output.status {
        if !status.success() {
            return Err(ClientError::SshNonZero(status.code()));
        }
    }
    parse_shell_probe(&output.stdout)
}

pub fn run_bootstrap<R: SshRunner + ?Sized>(
    runner: &R,
    invocation: &SshInvocation,
    deadline: Deadline,
) -> Result<Credentials, ClientError> {
    parse_id_passkey(&run_checked(runner, invocation, deadline)?)
}

enum Capture {
    Complete(Vec<u8>),
    /// The invocation-specific completion marker arrived, so a descendant
    /// holding stdout open cannot delay completion.
    Marker {
        stdout: Vec<u8>,
        eof: bool,
    },
    TooLarge,
    Failed(io::Error),
}

/// `IDPASSKEY:` plus `<16 id>/<32 passkey>`.
const MARKER: &[u8] = b"IDPASSKEY:";
const MARKER_TOTAL: usize = 10 + 16 + 1 + 32;

/// Position just past a complete marker, if one is present.
fn marker_end(captured: &[u8]) -> Option<usize> {
    captured
        .windows(MARKER.len())
        .position(|window| window == MARKER)
        .map(|start| start + MARKER_TOTAL)
        .filter(|end| *end <= captured.len())
}

fn shell_probe_end(captured: &[u8]) -> Option<usize> {
    let mut line_start = 0;
    for line_end in captured
        .iter()
        .enumerate()
        .filter_map(|(index, byte)| (*byte == b'\n').then_some(index + 1))
    {
        if parse_shell_probe(&captured[line_start..line_end]).is_ok() {
            return Some(line_end);
        }
        line_start = line_end;
    }
    None
}

fn completion_end(captured: &[u8], completion: InvocationCompletion) -> Option<usize> {
    match completion {
        InvocationCompletion::Exit => None,
        InvocationCompletion::Credentials => marker_end(captured),
        InvocationCompletion::ShellProbe => shell_probe_end(captured),
    }
}

fn spawn_reader(
    mut stdout: ChildStdout,
    completion: InvocationCompletion,
) -> io::Result<(mpsc::Receiver<Capture>, JoinHandle<()>)> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let reader = thread::Builder::new()
        .name("ssh-stdout".to_string())
        .spawn(move || {
            let capture = capture_bounded(&mut stdout, completion);
            drop(stdout);
            let _ = sender.send(capture);
        })?;
    Ok((receiver, reader))
}

fn capture_bounded(reader: &mut ChildStdout, completion: InvocationCompletion) -> Capture {
    let mut captured = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let available = MAX_SSH_STDOUT.saturating_sub(captured.len());
        let read_len = buffer.len().min(available.saturating_add(1));
        match reader.read(&mut buffer[..read_len]) {
            Ok(0) => return Capture::Complete(captured),
            Ok(count) if count > available => return Capture::TooLarge,
            Ok(count) => {
                captured.extend_from_slice(&buffer[..count]);
                // Waiting for EOF is not reliable everywhere: on Windows the
                // detached session process can inherit this pipe, so the
                // channel never closes even though the session is ready.
                if completion_end(&captured, completion).is_some() {
                    let eof = wait_stdout_eof(reader, &mut captured);
                    return Capture::Marker {
                        stdout: captured,
                        eof,
                    };
                }
            }
            Err(error) => return Capture::Failed(error),
        }
    }
}

#[cfg(unix)]
fn wait_stdout_eof(reader: &mut ChildStdout, captured: &mut Vec<u8>) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::time::Timespec;
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 5_000_000,
    };
    let mut scratch = [0u8; 256];
    loop {
        let mut fds = [PollFd::new(&*reader, PollFlags::IN | PollFlags::HUP)];
        if !matches!(poll(&mut fds, Some(&timeout)), Ok(n) if n > 0) {
            return false;
        }
        match reader.read(&mut scratch) {
            Ok(0) => return true,
            Ok(count) => {
                if captured.len().saturating_add(count) > MAX_SSH_STDOUT {
                    return false;
                }
                captured.extend_from_slice(&scratch[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

#[cfg(not(unix))]
fn wait_stdout_eof(_reader: &mut ChildStdout, _captured: &mut Vec<u8>) -> bool {
    false
}

fn wait_for_exit(
    child: &mut Child,
    child_pid: ProcessId,
    pipe: Option<PipeIdentity>,
    deadline: Deadline,
    operation: &'static str,
) -> Result<ExitStatus, ClientError> {
    let remaining = match deadline.remaining() {
        Some(remaining) => remaining,
        None => {
            terminate_and_reap(child, child_pid, pipe)?;
            return Err(ClientError::SshTimeout(operation));
        }
    };
    match child.wait_timeout(remaining) {
        Ok(Some(status)) => Ok(status),
        Ok(None) => {
            terminate_and_reap(child, child_pid, pipe)?;
            Err(ClientError::SshTimeout(operation))
        }
        Err(error) => {
            terminate_and_reap(child, child_pid, pipe)?;
            Err(ClientError::SshWait(error))
        }
    }
}

fn stop_child(
    child: &mut Child,
    child_pid: ProcessId,
    pipe: Option<PipeIdentity>,
    reader: JoinHandle<()>,
) -> Result<(), ClientError> {
    drop(reader);
    terminate_and_reap(child, child_pid, pipe)
}

/// Identity of the captured stdout pipe, used to find every process that still
/// holds it. Only Linux exposes this through `/proc`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PipeIdentity {
    #[cfg(target_os = "linux")]
    device: u64,
    #[cfg(target_os = "linux")]
    inode: u64,
}

#[cfg(target_os = "linux")]
fn pipe_identity(stdout: &ChildStdout) -> Option<PipeIdentity> {
    use std::os::fd::AsFd;
    let stat = rustix::fs::fstat(stdout.as_fd()).ok()?;
    Some(PipeIdentity {
        device: stat.st_dev,
        inode: stat.st_ino,
    })
}

#[cfg(not(target_os = "linux"))]
fn pipe_identity(_stdout: &ChildStdout) -> Option<PipeIdentity> {
    None
}

fn terminate_and_reap(
    child: &mut Child,
    child_pid: ProcessId,
    pipe: Option<PipeIdentity>,
) -> Result<(), ClientError> {
    // ssh may leave descendants (ProxyJump helpers, remote-command wrappers)
    // that outlive it and keep the captured stdout pipe open, so kill the
    // subtree and anything still holding that pipe. A descendant that started
    // its own session detached on purpose (a ControlPersist master, or the
    // terminal daemon a local bootstrap command leaves behind) and is spared:
    // the subtree scan can catch it while its parent is still exiting.
    let mut targets = attached_descendants(child_pid);
    if let Some(pipe) = pipe {
        for holder in pipe_holders(pipe) {
            if !targets.contains(&holder) {
                targets.push(holder);
            }
        }
    }
    targets.push(child_pid);
    let mut failure = None;
    for pid in targets {
        if let Err(error) = kill_process(pid) {
            failure = Some(error);
        }
    }
    let waited = child.wait();
    match (failure, waited) {
        (None, Ok(_)) => Ok(()),
        (Some(error), _) => Err(ClientError::SshTerminate(error)),
        (_, Err(error)) => Err(ClientError::SshTerminate(error)),
    }
}

/// Process identifier used for subtree cleanup.
#[cfg(unix)]
pub(crate) type ProcessId = nix::unistd::Pid;
#[cfg(windows)]
pub(crate) type ProcessId = u32;

#[cfg(unix)]
fn process_id(raw: u32) -> ProcessId {
    nix::unistd::Pid::from_raw(raw.cast_signed())
}

#[cfg(windows)]
fn process_id(raw: u32) -> ProcessId {
    raw
}

#[cfg(unix)]
fn kill_process(pid: ProcessId) -> io::Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{kill, Signal};
    match kill(pid, Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(io::Error::from(error)),
    }
}

#[cfg(windows)]
fn kill_process(pid: ProcessId) -> io::Result<()> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    let pid = Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    match system.process(pid) {
        // Already gone is success, like ESRCH on Unix.
        None => Ok(()),
        Some(process) if process.kill() => Ok(()),
        Some(_) => Err(io::Error::other("could not terminate the ssh process")),
    }
}

/// Descendants of `root` still in its session, deepest first.
#[cfg(unix)]
fn attached_descendants(root: ProcessId) -> Vec<ProcessId> {
    let session = |pid: ProcessId| {
        rustix::process::Pid::from_raw(pid.as_raw())
            .and_then(|pid| rustix::process::getsid(Some(pid)).ok())
    };
    let Some(root_session) = session(root) else {
        return descendants(root);
    };
    descendants(root)
        .into_iter()
        .filter(|pid| session(*pid) == Some(root_session))
        .collect()
}

#[cfg(windows)]
fn attached_descendants(root: ProcessId) -> Vec<ProcessId> {
    descendants(root)
}

/// Descendants of `root`, deepest first.
#[cfg(target_os = "linux")]
fn descendants(root: ProcessId) -> Vec<ProcessId> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::from([raw_pid(root)]);
    let mut queue = std::collections::VecDeque::from([raw_pid(root)]);
    while let Some(current) = queue.pop_front() {
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{current}/task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for token in children.split_whitespace() {
                if let Ok(child) = token.parse::<u32>() {
                    if seen.insert(child) {
                        found.push(child);
                        queue.push_back(child);
                    }
                }
            }
        }
    }
    found.reverse();
    found.into_iter().map(process_id).collect()
}

#[cfg(not(target_os = "linux"))]
fn descendants(root: ProcessId) -> Vec<ProcessId> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let mut children_of: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for (pid, process) in system.processes() {
        if let Some(parent) = process.parent() {
            children_of
                .entry(parent.as_u32())
                .or_default()
                .push(pid.as_u32());
        }
    }
    let mut found = Vec::new();
    let mut queue = std::collections::VecDeque::from([raw_pid(root)]);
    while let Some(current) = queue.pop_front() {
        for child in children_of.remove(&current).unwrap_or_default() {
            found.push(child);
            queue.push_back(child);
        }
    }
    // Signal children before parents so nothing re-parents mid-cleanup.
    found.reverse();
    found.into_iter().map(process_id).collect()
}

#[cfg(unix)]
fn raw_pid(pid: ProcessId) -> u32 {
    u32::try_from(pid.as_raw()).unwrap_or(0)
}

#[cfg(windows)]
fn raw_pid(pid: ProcessId) -> u32 {
    pid
}

/// Processes (other than us) holding an open descriptor on `pipe`.
#[cfg(target_os = "linux")]
fn pipe_holders(pipe: PipeIdentity) -> Vec<ProcessId> {
    use std::os::unix::fs::MetadataExt;
    let mut holders = Vec::new();
    let me = std::process::id();
    let my_uid = rustix::process::getuid().as_raw();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return holders;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let proc_dir = entry.path();
        let Ok(proc_meta) = std::fs::metadata(&proc_dir) else {
            continue;
        };
        if proc_meta.uid() != my_uid {
            continue;
        }
        let Ok(descriptors) = std::fs::read_dir(proc_dir.join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            let Ok(stat) = std::fs::metadata(descriptor.path()) else {
                continue;
            };
            if stat.dev() == pipe.device && stat.ino() == pipe.inode {
                holders.push(process_id(pid));
                break;
            }
        }
    }
    holders
}

#[cfg(not(target_os = "linux"))]
fn pipe_holders(_pipe: PipeIdentity) -> Vec<ProcessId> {
    Vec::new()
}

fn join_reader(reader: JoinHandle<()>) -> Result<(), ClientError> {
    reader
        .join()
        .map_err(|_| ClientError::SshStdout(io::Error::other("ssh stdout reader panicked")))
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use std::{
        fs::{self, File, OpenOptions},
        io::{BufRead, BufReader, Write},
        os::fd::AsFd,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[cfg(target_os = "linux")]
    use nix::{
        poll::{poll, PollFd, PollFlags},
        sys::stat::Mode,
        unistd::mkfifo,
    };
    #[cfg(target_os = "linux")]
    use rustix::process::{
        pidfd_open, pidfd_send_signal, Pid as RustixPid, PidfdFlags, Signal as RustixSignal,
    };

    use super::*;

    #[cfg(unix)]
    fn exit_status(code: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(code << 8)
    }

    #[cfg(windows)]
    fn exit_status(code: i32) -> ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(code as u32)
    }

    #[cfg(unix)]
    #[test]
    fn private_control_directory_is_restrictive_and_socket_path_is_short() {
        use std::os::unix::fs::PermissionsExt;

        let temp = std::env::temp_dir().join(format!("et-control-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir(&temp).unwrap();
        let directory = control_directory_root(&temp);
        // `control_directory_root` falls back to the SHARED `/tmp/et-ssh-<uid>`
        // when the temp path is too long for a socket, so this directory may
        // already exist from another test or an earlier run. Only the resulting
        // ownership and mode matter here, not who created it.
        match create_private_directory(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                assert!(private_directory(&directory), "{directory:?}");
            }
            Err(error) => panic!("{directory:?}: {error}"),
        }
        let path = directory.join(destination_hash("user", "host", 22, None));
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(
            control_path_len(&path) <= MAX_CONTROL_PATH_BYTES,
            "{path:?}"
        );
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_control_root_is_refused() {
        let temp = std::env::temp_dir().join(format!("et-symlink-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir(&temp).unwrap();
        // A directory the attacker owns, reached through a name we would trust.
        let elsewhere = temp.join("elsewhere");
        create_private_directory(&elsewhere).unwrap();
        let link = temp.join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        // The symlink target is a perfectly good private directory, so any
        // check that follows links is satisfied. It must still be refused.
        assert!(
            !private_directory(&link),
            "a symlink must never be accepted as the control root"
        );
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn control_socket_must_be_a_socket_and_not_a_symlink() {
        let temp = std::env::temp_dir().join(format!("et-socket-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        create_private_directory(&temp).unwrap();

        // Nothing there yet: usable, because ssh is the one that creates it.
        let absent = temp.join("a".repeat(32));
        assert!(usable_control_socket(&absent), "absent path must be usable");

        // A planted regular file must not be handed to ssh.
        let regular = temp.join("b".repeat(32));
        std::fs::write(&regular, b"not a socket").unwrap();
        assert!(
            !usable_control_socket(&regular),
            "a regular file must be refused"
        );

        // A directory must not be handed to ssh either.
        let directory = temp.join("c".repeat(32));
        std::fs::create_dir(&directory).unwrap();
        assert!(
            !usable_control_socket(&directory),
            "a directory must be refused"
        );

        // A dangling symlink resolves to nothing, but must be refused on its
        // own type rather than treated as an absent (creatable) path.
        let dangling = temp.join("d".repeat(32));
        std::os::unix::fs::symlink(temp.join("nowhere"), &dangling).unwrap();
        assert!(
            !usable_control_socket(&dangling),
            "a dangling symlink must be refused"
        );

        // A symlink pointing at a real socket is the interesting case: the
        // target passes every type check, so only symlink_metadata catches it.
        let real = temp.join("e".repeat(32));
        let _listener = std::os::unix::net::UnixListener::bind(&real).unwrap();
        assert!(usable_control_socket(&real), "a real socket must be usable");
        let to_socket = temp.join("f".repeat(32));
        std::os::unix::fs::symlink(&real, &to_socket).unwrap();
        assert!(
            !usable_control_socket(&to_socket),
            "a symlink to a socket must still be refused"
        );

        std::fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn long_temporary_directory_uses_short_control_root() {
        let long_temp = PathBuf::from("/").join("x".repeat(MAX_CONTROL_PATH_BYTES + 1));
        assert_eq!(
            control_directory_root(&long_temp),
            Path::new("/tmp").join(format!("et-ssh-{}", rustix::process::getuid().as_raw()))
        );
    }

    struct ProbeRunner {
        status: i32,
        stdout: &'static [u8],
    }

    impl SshRunner for ProbeRunner {
        fn run(
            &self,
            _invocation: &SshInvocation,
            _deadline: Deadline,
        ) -> Result<SshOutput, ClientError> {
            Ok(SshOutput {
                status: Some(exit_status(self.status)),
                stdout: self.stdout.to_vec(),
            })
        }
    }

    #[test]
    fn shell_probe_detects_windows_cmd() {
        let runner = ProbeRunner {
            status: 0,
            stdout: b"__ET_COMSPEC__C:\\WINDOWS\\system32\\cmd.exe\r\n",
        };
        let invocation = SshInvocation {
            program: "ssh".into(),
            args: Vec::new(),
            operation: "probe",
            completion: InvocationCompletion::ShellProbe,
            control_path: None,
        };
        assert_eq!(
            run_shell_probe(
                &runner,
                &invocation,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap(),
            RemoteShell::Cmd
        );
    }

    #[test]
    fn shell_probe_detects_posix_literal() {
        let runner = ProbeRunner {
            status: 0,
            stdout: b"__ET_COMSPEC__%ComSpec%\n",
        };
        let invocation = SshInvocation {
            program: "ssh".into(),
            args: Vec::new(),
            operation: "probe",
            completion: InvocationCompletion::ShellProbe,
            control_path: None,
        };
        assert_eq!(
            run_shell_probe(
                &runner,
                &invocation,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap(),
            RemoteShell::Posix
        );
    }

    #[test]
    fn shell_probe_propagates_ssh_255() {
        let runner = ProbeRunner {
            status: 255,
            stdout: b"",
        };
        let invocation = SshInvocation {
            program: "ssh".into(),
            args: Vec::new(),
            operation: "probe",
            completion: InvocationCompletion::ShellProbe,
            control_path: None,
        };
        assert!(matches!(
            run_shell_probe(
                &runner,
                &invocation,
                Deadline::after(Duration::from_secs(1))
            ),
            Err(ClientError::SshNonZero(Some(255)))
        ));
    }

    #[cfg(target_os = "linux")]
    const EVENT_WAIT_MILLIS: u16 = 1_000;

    #[cfg(target_os = "linux")]
    struct ProcessGroupTestDir(PathBuf);

    #[cfg(target_os = "linux")]
    impl ProcessGroupTestDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "et-rs-ssh-process-group-{}-{n}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn fifo(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
            path
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for ProcessGroupTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    fn poll_readable(fd: &impl AsFd) -> bool {
        poll_readable_with(fd, EVENT_WAIT_MILLIS)
    }

    #[cfg(target_os = "linux")]
    fn poll_readable_with(fd: &impl AsFd, timeout_millis: u16) -> bool {
        let mut events = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        let ready = poll(&mut events, timeout_millis).unwrap();
        ready == 1 && events[0].revents().unwrap().contains(PollFlags::POLLIN)
    }

    struct FakeRunner(Result<SshOutput, io::Error>);

    impl SshRunner for FakeRunner {
        fn run(&self, _: &SshInvocation, _: Deadline) -> Result<SshOutput, ClientError> {
            match &self.0 {
                Ok(output) => Ok(SshOutput {
                    status: output.status,
                    stdout: output.stdout.clone(),
                }),
                Err(error) => Err(ClientError::SshSpawn(io::Error::new(
                    error.kind(),
                    error.to_string(),
                ))),
            }
        }
    }

    fn invocation(program: &str, args: &[&str]) -> SshInvocation {
        SshInvocation {
            program: program.into(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            operation: "testing bootstrap",
            completion: InvocationCompletion::Exit,
            control_path: None,
        }
    }

    fn status(program: &str) -> ExitStatus {
        Command::new(program).status().unwrap()
    }

    #[test]
    fn runner_seam_returns_credentials() {
        let runner = FakeRunner(Ok(SshOutput {
            status: Some(status("true")),
            stdout: b"IDPASSKEY:abcdefghijklmnop/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef".to_vec(),
        }));
        let invocation = invocation("ssh", &[]);
        assert_eq!(
            run_bootstrap(
                &runner,
                &invocation,
                Deadline::after(Duration::from_secs(1))
            )
            .unwrap()
            .id,
            "abcdefghijklmnop"
        );
    }

    #[test]
    fn nonzero_output_is_typed() {
        let runner = FakeRunner(Ok(SshOutput {
            status: Some(status("false")),
            stdout: Vec::new(),
        }));
        let invocation = invocation("ssh", &[]);
        assert!(matches!(
            run_bootstrap(
                &runner,
                &invocation,
                Deadline::after(Duration::from_secs(1))
            ),
            Err(ClientError::SshNonZero(_))
        ));
    }

    #[test]
    fn system_runner_terminates_on_deadline() {
        let (sender, receiver) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let runner = SystemSsh::with_timeout(Duration::from_millis(50));
            let invocation = invocation("/bin/sh", &["-c", "exec /bin/sleep 30"]);
            let _ = sender.send(runner.run(&invocation, runner.deadline()));
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("SSH deadline did not terminate its process within the test bound");
        assert!(matches!(result, Err(ClientError::SshTimeout(_))));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_runner_times_out_and_kills_stdout_holding_descendant() {
        const SSH_TIMEOUT: Duration = Duration::from_secs(2);
        const CLEANUP_WATCHDOG_MILLIS: u16 = 15_000;
        const SCRIPT: &str = r#"
(IFS= read -r _ < "$2") &
descendant=$!
printf '%s %s\n' "$$" "$descendant" > "$1"
exit 0
"#;

        let dir = ProcessGroupTestDir::new();
        let pid_fifo = dir.fifo("pid");
        let hold_fifo = dir.fifo("hold");

        let _pid_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pid_fifo)
            .unwrap();
        let pid_pipe = File::open(&pid_fifo).unwrap();
        let hold_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&hold_fifo)
            .unwrap();

        let runner = SystemSsh::with_timeout(SSH_TIMEOUT);
        let invocation = invocation(
            "/bin/sh",
            &[
                "-c",
                SCRIPT,
                "ssh-process-group-test",
                pid_fifo.to_str().unwrap(),
                hold_fifo.to_str().unwrap(),
            ],
        );
        let observer = thread::spawn(move || {
            assert!(
                poll_readable(&pid_pipe),
                "SSH child did not report its process IDs"
            );
            let mut process_ids = String::new();
            assert_ne!(
                BufReader::new(pid_pipe)
                    .read_line(&mut process_ids)
                    .unwrap(),
                0
            );
            let mut process_ids = process_ids.split_whitespace();
            let direct_pid = process_ids.next().unwrap().parse::<i32>().unwrap();
            let descendant_pid = process_ids.next().unwrap().parse::<i32>().unwrap();
            assert_eq!(process_ids.next(), None);
            let direct_pidfd = pidfd_open(
                RustixPid::from_raw(direct_pid).unwrap(),
                PidfdFlags::empty(),
            )
            .unwrap();
            let descendant_pidfd = pidfd_open(
                RustixPid::from_raw(descendant_pid).unwrap(),
                PidfdFlags::empty(),
            )
            .unwrap();
            assert!(
                poll_readable_with(&direct_pidfd, CLEANUP_WATCHDOG_MILLIS),
                "direct SSH child did not exit"
            );
            let descendant_exited = poll_readable_with(&descendant_pidfd, CLEANUP_WATCHDOG_MILLIS);
            if !descendant_exited {
                // Release the stdout reader so a broken implementation returns
                // and the assertion below fails instead of hanging the suite.
                pidfd_send_signal(&descendant_pidfd, RustixSignal::KILL).unwrap();
            }
            drop(hold_control);
            descendant_exited
        });

        // Run synchronously: completion is no longer inferred from whether a
        // separately scheduled runner thread manages to send within one second.
        let result = runner.run(&invocation, runner.deadline());
        // The observer has its own bounded pidfd watchdog, so this join waits
        // for an exact process-exit result rather than another wall-clock race.
        let descendant_exited = observer.join().unwrap();

        assert!(matches!(result, Err(ClientError::SshTimeout(_))));
        assert!(
            descendant_exited,
            "SSH descendant survived stdout-holder cleanup"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_probe_preserves_naturally_completed_nonzero_status() {
        const SCRIPT: &str = r#"
(IFS= read -r _ < "$3"; printf '__ET_COMSPEC__C:\\Windows\\System32\\cmd.exe\n') &
descendant=$!
printf '%s %s\n' "$$" "$descendant" > "$1"
IFS= read -r _ < "$2"
exit 255
"#;

        let dir = ProcessGroupTestDir::new();
        let pid_fifo = dir.fifo("probe-status-pid");
        let exit_fifo = dir.fifo("probe-status-exit");
        let release_fifo = dir.fifo("probe-status-release");
        let _pid_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pid_fifo)
            .unwrap();
        let pid_pipe = File::open(&pid_fifo).unwrap();
        let _exit_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&exit_fifo)
            .unwrap();
        let mut exit_pipe = OpenOptions::new().write(true).open(&exit_fifo).unwrap();
        let _release_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&release_fifo)
            .unwrap();
        let mut release_pipe = OpenOptions::new().write(true).open(&release_fifo).unwrap();
        let runner = SystemSsh::with_timeout(Duration::from_secs(3));
        let mut invocation = invocation(
            "/bin/sh",
            &[
                "-c",
                SCRIPT,
                "shell-probe-status-test",
                pid_fifo.to_str().unwrap(),
                exit_fifo.to_str().unwrap(),
                release_fifo.to_str().unwrap(),
            ],
        );
        invocation.completion = InvocationCompletion::ShellProbe;
        let (result_sender, result_receiver) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let result = run_shell_probe(&runner, &invocation, runner.deadline());
            let _ = result_sender.send(result);
        });

        assert!(
            poll_readable(&pid_pipe),
            "probe processes were not reported"
        );
        let mut process_ids = String::new();
        assert_ne!(
            BufReader::new(pid_pipe)
                .read_line(&mut process_ids)
                .unwrap(),
            0
        );
        let mut process_ids = process_ids.split_whitespace();
        let direct_pid = process_ids.next().unwrap().parse::<i32>().unwrap();
        let descendant_pid = process_ids.next().unwrap().parse::<i32>().unwrap();
        assert_eq!(process_ids.next(), None);
        let direct_pidfd = pidfd_open(
            RustixPid::from_raw(direct_pid).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let descendant_pidfd = pidfd_open(
            RustixPid::from_raw(descendant_pid).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();

        exit_pipe.write_all(b"exit\n").unwrap();
        drop(exit_pipe);
        assert!(
            poll_readable(&direct_pidfd),
            "direct SSH child did not exit before the sentinel"
        );
        release_pipe.write_all(b"emit\n").unwrap();
        drop(release_pipe);
        let result = result_receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("probe did not complete after the descendant sentinel");
        worker.join().unwrap();
        let descendant_exited = poll_readable(&descendant_pidfd);
        if !descendant_exited {
            pidfd_send_signal(&descendant_pidfd, RustixSignal::KILL).unwrap();
        }

        assert!(
            descendant_exited,
            "stdout-holding descendant survived cleanup"
        );
        assert!(matches!(result, Err(ClientError::SshNonZero(Some(255)))));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shell_probe_completes_when_descendant_holds_stdout_open() {
        const SCRIPT: &str = r#"
(IFS= read -r _ < "$1") &
printf '__ET_COMSPEC__C:\\Windows\\System32\\cmd.exe\n'
exit 0
"#;

        let dir = ProcessGroupTestDir::new();
        let hold_fifo = dir.fifo("probe-hold");
        let hold_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&hold_fifo)
            .unwrap();
        let runner = SystemSsh::with_timeout(Duration::from_secs(2));
        let mut invocation = invocation(
            "/bin/sh",
            &[
                "-c",
                SCRIPT,
                "shell-probe-test",
                hold_fifo.to_str().unwrap(),
            ],
        );
        invocation.completion = InvocationCompletion::ShellProbe;

        let result = run_shell_probe(&runner, &invocation, runner.deadline());
        drop(hold_control);

        assert_eq!(result.unwrap(), RemoteShell::Cmd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bootstrap_cleanup_spares_descendant_that_started_its_own_session() {
        // Like a local bootstrap's terminal daemon: setsid() before the marker,
        // yet still a descendant while its launcher keeps running.
        const SCRIPT: &str = r#"
setsid sh -c 'echo $$ > "$1"; exec sleep 30' detached "$1" </dev/null >/dev/null 2>&1 &
(IFS= read -r _ < "$2") &
echo $! > "$3"
while [ ! -s "$1" ]; do sleep 0.01; done
printf 'IDPASSKEY:abcdefghijklmnop/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\n'
IFS= read -r _ < "$2"
"#;

        let dir = ProcessGroupTestDir::new();
        let detached_file = dir.0.join("detached.pid");
        let attached_file = dir.0.join("attached.pid");
        let hold_fifo = dir.fifo("bootstrap-hold");
        let hold_control = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&hold_fifo)
            .unwrap();
        let runner = SystemSsh::with_timeout(Duration::from_secs(5));
        let mut invocation = invocation(
            "/bin/sh",
            &[
                "-c",
                SCRIPT,
                "bootstrap-test",
                detached_file.to_str().unwrap(),
                hold_fifo.to_str().unwrap(),
                attached_file.to_str().unwrap(),
            ],
        );
        invocation.completion = InvocationCompletion::Credentials;

        let result = run_bootstrap(&runner, &invocation, runner.deadline());
        let pid_in = |path: &PathBuf| {
            RustixPid::from_raw(fs::read_to_string(path).unwrap().trim().parse().unwrap()).unwrap()
        };
        // Checked while the fifo is still held, so only cleanup can end it.
        let attached_gone = pidfd_open(pid_in(&attached_file), PidfdFlags::empty())
            .map_or(true, |attached| poll_readable(&attached));
        let detached = pidfd_open(pid_in(&detached_file), PidfdFlags::empty());
        let detached_alive = detached
            .as_ref()
            .is_ok_and(|detached| !poll_readable_with(detached, 100));
        if let Ok(detached) = &detached {
            pidfd_send_signal(detached, RustixSignal::KILL).unwrap();
        }
        drop(hold_control);

        assert!(result.is_ok(), "{result:?}");
        assert!(
            attached_gone,
            "attached stdout-holding descendant survived cleanup"
        );
        assert!(
            detached_alive,
            "ssh cleanup killed a descendant in its own session"
        );
    }

    #[test]
    fn shell_probe_matcher_ignores_complete_decoy_line() {
        let captured = b"audit: echo __ET_COMSPEC__%ComSpec%\n";

        assert_eq!(shell_probe_end(captured), None);
    }

    #[test]
    fn shell_probe_matcher_returns_end_of_valid_line_after_decoy() {
        let captured = b"audit: echo __ET_COMSPEC__%ComSpec%\n\
                         __ET_COMSPEC__C:\\Windows\\System32\\cmd.exe\n";

        assert_eq!(shell_probe_end(captured), Some(captured.len()));
    }

    #[test]
    fn shell_probe_matcher_rejects_partial_valid_line() {
        let captured = b"__ET_COMSPEC__C:\\Windows\\System32\\cmd.exe";

        assert_eq!(shell_probe_end(captured), None);
    }

    #[test]
    fn system_runner_stops_output_flood_at_limit() {
        let runner = SystemSsh::with_timeout(Duration::from_secs(10));
        let invocation = invocation("/bin/cat", &["/dev/zero"]);
        let result = runner.run(&invocation, runner.deadline());
        assert!(matches!(result, Err(ClientError::SshOutputTooLarge(_))));
    }

    #[cfg(unix)]
    #[test]
    fn system_runner_does_not_inherit_stdin() {
        use std::io::Write;

        const CHILD_ENV: &str = "ET_RS_SSH_RUNNER_STDIN_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let runner = SystemSsh::with_timeout(Duration::from_secs(2));
            let invocation = invocation("/bin/cat", &[]);
            let output = runner.run(&invocation, runner.deadline()).unwrap();
            assert!(output.status.unwrap().success());
            assert!(output.stdout.is_empty());
            return;
        }

        let mut child = Command::new(std::env::current_exe().unwrap())
            .env(CHILD_ENV, "1")
            .args([
                "--exact",
                "ssh_process::tests::system_runner_does_not_inherit_stdin",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"SECRET_STDIN\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
