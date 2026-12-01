use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use et_core::proto::FlowControlMode;
use et_net::local::LocalStream;
use et_net::local_packet::{
    status_packet, write_local_packet, RouterFraming, RouterStreamDecoder, STARTUP_STATUS,
};
#[cfg(unix)]
use nix::sys::signal::{kill, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
#[cfg(unix)]
use rustix::event::{poll, PollFd, PollFlags};
#[cfg(all(unix, not(target_os = "linux")))]
use sysinfo::{
    Pid as SystemPid, ProcessRefreshKind, ProcessesToUpdate, Signal as SystemSignal, System,
};

/// Terminal output per router packet, upstream's `BUF_SIZE`
/// (`UserTerminalHandlerUnix.cpp`). etserver sends each packet as one frame
/// once the client transport has room, below the 32 KiB unsent low-water
/// mark, so the kernel takes the whole frame and Ctrl+C can drop the rest.
const MAX_OUTPUT_CHUNK: usize = 16 * 1024;
const FINAL_OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

#[path = "terminal_tmux_filter.rs"]
mod terminal_tmux_filter;
use terminal_tmux_filter::TmuxCcFilter;
#[cfg(target_os = "linux")]
#[path = "terminal_pty_poll.rs"]
mod terminal_pty_poll;

use crate::terminal_protocol::{
    handle_packet, read_initialization, read_ready_packet, write_terminal_exit_status,
    LocalPacketEffect, TerminalPacketError,
};

/// Enough state to re-register a live pty after the router socket dies.
///
/// Whether the router acknowledges registrations is probed again on every
/// re-registration: the etserver behind the path may have been swapped
/// between et.rs and upstream while the session ran.
#[derive(Clone)]
pub struct RouterResume {
    pub path: PathBuf,
    pub id: String,
    pub passkey: String,
    pub had_reverse_tunnels: bool,
    pub disconnect_timeout_seconds: Option<i32>,
}

enum WorkerEvent {
    Output(Result<(), String>),
    Child(Result<u32, String>),
}

#[allow(dead_code)] // pipe and unit tests; interactive sessions use `run_resuming`
pub fn run_with_startup<F>(
    router: LocalStream,
    term: &str,
    framing: RouterFraming,
    started: F,
) -> Result<i32, String>
where
    F: FnOnce(&mut LocalStream) -> Result<(), String>,
{
    let command = CommandBuilder::new(default_shell());
    #[cfg(unix)]
    let command = {
        let mut command = command;
        command.arg("-l");
        command
    };
    run_with_command(
        router,
        term,
        command,
        Duration::ZERO,
        framing,
        None,
        started,
    )
}

/// Run the session `framing` describes. The framing applies from
/// `TERMINAL_INIT` on; every re-registration negotiates its own.
pub fn run_resuming<F>(
    router: LocalStream,
    term: &str,
    framing: RouterFraming,
    resume: RouterResume,
    started: F,
) -> Result<i32, String>
where
    F: FnOnce(&mut LocalStream) -> Result<(), String>,
{
    let command = CommandBuilder::new(default_shell());
    #[cfg(unix)]
    let command = {
        let mut command = command;
        command.arg("-l");
        command
    };
    run_with_command(
        router,
        term,
        command,
        Duration::ZERO,
        framing,
        Some(resume),
        started,
    )
}

fn run_with_command<F>(
    mut router: LocalStream,
    term: &str,
    mut command: CommandBuilder,
    output_delay: Duration,
    framing: RouterFraming,
    mut resume: Option<RouterResume>,
    started: F,
) -> Result<i32, String>
where
    F: FnOnce(&mut LocalStream) -> Result<(), String>,
{
    let initialization = read_initialization(&mut router)?;
    if let Some(resume) = resume.as_mut() {
        resume.had_reverse_tunnels = initialization.had_reverse_tunnels;
        resume.disconnect_timeout_seconds = initialization.disconnect_timeout_seconds;
    }
    if initialization.no_shell {
        return run_idle(router, framing, started);
    }
    if initialization.no_pty {
        return crate::terminal_pipe::run(router, term, framing, initialization, started);
    }
    // Default sessions now also retain interruptible output in userspace.
    match initialization.flow_control {
        FlowControlMode::None | FlowControlMode::Backpressure | FlowControlMode::Discard => {
            et_net::local::minimize_terminal_output_buffering(&router)
                .map_err(|error| format!("could not bound terminal output buffering: {error}"))?
        }
    }
    #[cfg(unix)]
    let motd = crate::terminal_motd::load_startup_prefix();
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| format!("could not open PTY: {error}"))?;
    command.env("TERM", term);
    for (name, value) in initialization.environment {
        #[cfg(windows)]
        if name.eq_ignore_ascii_case("TERM") {
            command.env_remove("TERM");
        }
        command.env(name, value);
    }
    // The bootstrap SSH tty (or client-provided SSH_TTY) is not this session's
    // tty. portable-pty caches the allocated slave name behind a safe Unix API.
    #[cfg(unix)]
    {
        command.env_remove("SSH_TTY");
        if let Some(name) = pair.master.tty_name() {
            command.env("SSH_TTY", name);
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(pty) = terminal_pty_poll::PollPty::open(pair.master.as_ref()) {
        let child = pair
            .slave
            .spawn_command(command)
            .map_err(|error| format!("could not spawn terminal shell: {error}"))?;
        drop(pair.slave);
        return terminal_pty_poll::run(
            router,
            pair.master,
            pty,
            child,
            motd,
            output_delay,
            framing,
            resume,
            started,
        );
    }
    // Complete every fallible descriptor allocation before creating the shell.
    // Once the process exists, all returns below pass through one cleanup path.
    let mut pty_reader = pair
        .master
        .try_clone_reader()
        .map_err(|error| format!("could not clone PTY reader: {error}"))?;
    let mut pty_writer = pair
        .master
        .take_writer()
        .map_err(|error| format!("could not open PTY writer: {error}"))?;
    let router_writer =
        Arc::new(Mutex::new(router.try_clone().map_err(|error| {
            format!("could not clone terminal router: {error}")
        })?));
    let output_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let cancelled = Arc::new(AtomicBool::new(false));
    let (wake_reader, wake_writer) = et_net::local::wake_pair()
        .map_err(|error| format!("could not create PTY wakeup: {error}"))?;
    let output_wake = wake_writer
        .try_clone()
        .map_err(|error| format!("could not clone PTY wakeup: {error}"))?;

    let mut child = pair
        .slave
        .spawn_command(command)
        .map_err(|error| format!("could not spawn terminal shell: {error}"))?;
    let child_pid = child.process_id();
    drop(pair.slave);
    let mut killer = child.clone_killer();
    let (events_tx, events_rx) = mpsc::channel();
    let output_tx = events_tx.clone();
    let worker_writer = router_writer.clone();
    let worker_gate = output_gate.clone();
    let worker_cancelled = cancelled.clone();
    let output_progress = Arc::new(AtomicUsize::new(0));
    let worker_progress = output_progress.clone();
    let can_resume = resume.is_some();
    let output_worker = match spawn_worker("et-pty-output", move || {
        let result = wait_for_output_gate(&worker_gate, &worker_cancelled).and_then(|()| {
            if !output_delay.is_zero() {
                thread::sleep(output_delay);
            }
            #[cfg(unix)]
            let prefix = motd.as_deref();
            #[cfg(not(unix))]
            let prefix = None;
            forward_output_with_progress(
                &mut pty_reader,
                &worker_writer,
                &worker_cancelled,
                prefix,
                Some(&worker_progress),
                can_resume,
            )
        });
        let _ = output_tx.send(WorkerEvent::Output(result));
        signal(output_wake);
    }) {
        Ok(worker) => worker,
        Err(error) => {
            kill_process_group(child_pid);
            let _ = killer.kill();
            // As in the main cleanup path: macOS cannot finish the shell's
            // exit while its unread output sits behind an open master.
            #[cfg(unix)]
            {
                drop(pty_writer);
                drop(pair.master);
            }
            let _ = child.wait();
            return Err(format!("could not start PTY output worker: {error}"));
        }
    };
    let child_owner = Arc::new(Mutex::new(Some(child)));
    let waiter_owner = child_owner.clone();
    let child_worker = match spawn_worker("et-pty-child", move || {
        let result = waiter_owner
            .lock()
            .map_err(|_| "terminal shell owner is unavailable".to_owned())
            .and_then(|mut owner| {
                owner
                    .take()
                    .ok_or_else(|| "terminal shell is not owned".to_owned())
            })
            .and_then(reap_shell);
        let _ = events_tx.send(WorkerEvent::Child(result));
        signal(wake_writer);
    }) {
        Ok(worker) => worker,
        Err(error) => {
            kill_process_group(child_pid);
            let _ = killer.kill();
            #[cfg(not(unix))]
            if let Ok(mut owner) = child_owner.lock() {
                if let Some(mut child) = owner.take() {
                    let _ = child.wait();
                }
            }
            cancelled.store(true, Ordering::Release);
            let (ready, changed) = &*output_gate;
            if let Ok(mut ready) = ready.lock() {
                *ready = true;
                changed.notify_all();
            }
            drop(pty_writer);
            let _ = output_worker.join();
            // Reap only after the output worker's reader and the master are
            // closed, as in the main cleanup path.
            #[cfg(unix)]
            {
                drop(pair.master);
                if let Ok(mut owner) = child_owner.lock() {
                    if let Some(mut child) = owner.take() {
                        let _ = child.wait();
                    }
                }
            }
            return Err(format!("could not start PTY child worker: {error}"));
        }
    };

    let setup = router
        .set_nonblocking(true)
        .map_err(|error| format!("could not configure terminal router: {error}"))
        .and_then(|()| {
            wake_reader
                .set_nonblocking(true)
                .map_err(|error| format!("could not configure PTY wakeup: {error}"))
        })
        .and_then(|()| {
            let mut writer = router_writer
                .lock()
                .map_err(|_| "terminal router writer is unavailable".to_owned())?;
            started(&mut writer)?;
            Ok(())
        });
    let output_started = setup.is_ok();
    if output_started {
        let (ready, changed) = &*output_gate;
        if let Ok(mut ready) = ready.lock() {
            *ready = true;
            changed.notify_all();
        }
    }
    let result = setup.and_then(|()| {
        pump(
            &mut router,
            framing,
            wake_reader,
            pair.master.as_ref(),
            &mut pty_writer,
            &events_rx,
            resume.as_ref(),
            &router_writer,
            &output_progress,
        )
    });
    let graceful_drain = result.as_ref().is_ok_and(|completion| completion.drained);
    kill_process_group(child_pid);
    // Preserve normal output through PTY EOF. If the bounded fallback elapsed,
    // cancel the output worker before writing exit status so it releases
    // router_writer instead of blocking forever on a full socket buffer.
    cancelled.store(!graceful_drain, Ordering::Release);
    if let Ok(completion) = result.as_ref() {
        if completion.reaped {
            if let Ok(mut writer) = router_writer.lock() {
                if let Err(error) = write_terminal_exit_status(
                    &mut writer,
                    i32::try_from(completion.status).unwrap_or(1),
                ) {
                    et_cli::logging::info(format!("terminal exit status was not sent: {error}"));
                }
            }
        }
    }
    let (ready, changed) = &*output_gate;
    if let Ok(mut ready) = ready.lock() {
        *ready = true;
        changed.notify_all();
    }
    if output_started && !graceful_drain {
        let _ = router.shutdown(Shutdown::Both);
        if let Ok(writer) = router_writer.lock() {
            let _ = writer.shutdown(Shutdown::Both);
        }
    }
    if result.is_err() {
        let _ = killer.kill();
    }
    drop(pty_writer);
    let output_join = output_worker
        .join()
        .map_err(|_| "PTY output worker panicked".to_owned());
    // Close the last master descriptor before reaping. macOS keeps an exiting
    // shell in tty close until its unread output drains, so holding the master
    // here would leave waitpid blocked forever after a setup failure. ConPTY
    // keeps its existing close order.
    #[cfg(unix)]
    drop(pair.master);
    let child_join = child_worker
        .join()
        .map_err(|_| "PTY child worker panicked".to_owned());
    let completion = result?;
    output_join?;
    child_join?;
    i32::try_from(completion.status)
        .map_err(|_| "terminal shell exit status is out of range".to_owned())
}

/// Shell the session hosts.
///
/// Unix follows upstream and uses `$SHELL`. Windows uses ConPTY (through
/// `portable-pty`) with `%COMSPEC%`, so an `et` session lands in a native
/// `cmd.exe`/PowerShell instead of requiring a WSL distribution. `ET_SHELL`
/// overrides the choice on both platforms.
fn default_shell() -> String {
    if let Some(shell) = std::env::var("ET_SHELL")
        .ok()
        .filter(|value| !value.trim().is_empty() && !value.contains('\0'))
    {
        return shell;
    }
    #[cfg(unix)]
    {
        std::env::var("SHELL")
            .ok()
            .filter(|value| value.starts_with('/') && !value.contains('\0'))
            .unwrap_or_else(|| "/bin/sh".to_owned())
    }
    #[cfg(windows)]
    {
        std::env::var("COMSPEC")
            .ok()
            .filter(|value| !value.trim().is_empty() && !value.contains('\0'))
            .unwrap_or_else(|| "cmd.exe".to_owned())
    }
}

#[cfg(test)]
type WorkerSpawnFailure = (&'static str, Box<dyn FnOnce()>);

#[cfg(test)]
thread_local! {
    /// Fails the named PTY worker's spawn on this thread after running the hook.
    static INJECTED_WORKER_SPAWN_FAILURE: std::cell::RefCell<Option<WorkerSpawnFailure>> =
        const { std::cell::RefCell::new(None) };
}

fn spawn_worker<F>(name: &'static str, worker: F) -> io::Result<thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    {
        let injected = INJECTED_WORKER_SPAWN_FAILURE.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_some_and(|(target, _)| *target == name) {
                slot.take()
            } else {
                None
            }
        });
        if let Some((_, before_failure)) = injected {
            drop(worker);
            before_failure();
            return Err(io::Error::other("injected worker spawn failure"));
        }
    }
    thread::Builder::new().name(name.to_owned()).spawn(worker)
}

fn wait_for_output_gate(
    gate: &(Mutex<bool>, Condvar),
    cancelled: &AtomicBool,
) -> Result<(), String> {
    let (ready, changed) = gate;
    let mut ready = ready
        .lock()
        .map_err(|_| "terminal output gate is unavailable".to_owned())?;
    while !*ready && !cancelled.load(Ordering::Acquire) {
        ready = changed
            .wait(ready)
            .map_err(|_| "terminal output gate is unavailable".to_owned())?;
    }
    if cancelled.load(Ordering::Acquire) {
        Err("terminal output cancelled before startup".to_owned())
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn forward_output(
    reader: &mut dyn Read,
    router: &Mutex<LocalStream>,
    cancelled: &AtomicBool,
    prefix: Option<&[u8]>,
) -> Result<(), String> {
    forward_output_with_progress(reader, router, cancelled, prefix, None, false)
}

/// PTY output shaping shared by every runtime: after a startup motd the
/// shell's first newline (`\n`, `\r\n` or `\r\r\n`) is elided, independent of
/// PTY read boundaries, and tmux control-mode protocol lines are filtered.
struct OutputShaper {
    /// Bytes held while the stream start may still be an elided newline;
    /// `None` once decided, or from the start without a motd.
    startup: Option<Vec<u8>>,
    filter: TmuxCcFilter,
}

impl OutputShaper {
    fn new(after_prefix: bool) -> Self {
        Self {
            startup: after_prefix.then(|| Vec::with_capacity(3)),
            filter: TmuxCcFilter::default(),
        }
    }

    /// Shape one PTY read. Plain output is returned as `input` itself; only
    /// a held newline prefix or filtered control-mode bytes use `scratch`.
    fn shape<'a>(&mut self, input: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        if self.startup.is_none() {
            return match self.filter.apply_slice(input) {
                std::borrow::Cow::Borrowed(bytes) => bytes,
                std::borrow::Cow::Owned(bytes) => {
                    *scratch = bytes;
                    scratch
                }
            };
        }
        scratch.clear();
        self.push(input, scratch);
        scratch
    }

    /// Shape one PTY read and append the result to `out`.
    fn push(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        if let Some(mut pending) = self.startup.take() {
            let mut consumed = 0;
            while consumed < input.len() && pending.len() < 3 {
                pending.push(input[consumed]);
                consumed += 1;
                if pending == b"\n" || pending == b"\r\n" || pending == b"\r\r\n" {
                    pending.clear();
                    break;
                }
                if !b"\r\r\n".starts_with(&pending) && !b"\r\n".starts_with(&pending) {
                    break;
                }
            }
            if !pending.is_empty()
                && (b"\r\r\n".starts_with(&pending) || b"\r\n".starts_with(&pending))
                && pending.len() < 3
            {
                // The whole read is still a possible newline prefix.
                self.startup = Some(pending);
                return;
            }
            out.extend_from_slice(&self.filter.apply_slice(&pending));
            input = &input[consumed..];
        }
        out.extend_from_slice(&self.filter.apply_slice(input));
    }

    /// PTY EOF: release everything still held.
    fn finish(&mut self, out: &mut Vec<u8>) {
        if let Some(startup) = self.startup.take() {
            out.extend(self.filter.apply(&startup));
        }
        out.extend(self.filter.finish());
    }
}

fn forward_output_with_progress(
    reader: &mut dyn Read,
    router: &Mutex<LocalStream>,
    cancelled: &AtomicBool,
    prefix: Option<&[u8]>,
    progress: Option<&AtomicUsize>,
    can_resume: bool,
) -> Result<(), String> {
    if let Some(prefix) = prefix {
        write_output(router, cancelled, prefix, progress, can_resume)?;
    }
    let mut buffer = [0u8; MAX_OUTPUT_CHUNK];
    let mut scratch = Vec::new();
    let mut shaper = OutputShaper::new(prefix.is_some());
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| format!("could not read PTY output: {error}"))?;
        if count == 0 {
            scratch.clear();
            shaper.finish(&mut scratch);
            return write_output(router, cancelled, &scratch, progress, can_resume);
        }
        let shaped = shaper.shape(&buffer[..count], &mut scratch);
        write_output(router, cancelled, shaped, progress, can_resume)?;
    }
}

fn write_output(
    router: &Mutex<LocalStream>,
    cancelled: &AtomicBool,
    output: &[u8],
    progress: Option<&AtomicUsize>,
    can_resume: bool,
) -> Result<(), String> {
    // A filtered protocol line can span several reads. Keep local packets
    // bounded even when releasing a previously incomplete line.
    for chunk in output.chunks(MAX_OUTPUT_CHUNK) {
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut guard = router
                .lock()
                .map_err(|_| "terminal router writer is unavailable".to_owned())?;
            match et_net::local_packet::write_local_terminal_buffer_until_cancelled(
                &mut guard, chunk, false, cancelled, progress,
            ) {
                Ok(()) => break,
                Err(error)
                    if can_resume
                        && matches!(
                            error.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::NotConnected
                        ) =>
                {
                    drop(guard);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(format!("could not forward PTY output: {error}")),
            }
        }
    }
    Ok(())
}

struct PumpCompletion {
    status: u32,
    drained: bool,
    /// The child was reaped. `TERMINAL_CLOSE` before that leaves this false
    /// so a placeholder 0 is not reported as the command status.
    reaped: bool,
}

#[derive(Default)]
struct CompletionState {
    child_status: Option<u32>,
    output_done: bool,
    drain_deadline: Option<Instant>,
    max_drain_deadline: Option<Instant>,
    last_progress: usize,
}

impl CompletionState {
    fn observe(&mut self, event: WorkerEvent) -> Result<Option<PumpCompletion>, String> {
        match event {
            WorkerEvent::Output(Err(error)) | WorkerEvent::Child(Err(error)) => Err(error),
            WorkerEvent::Child(Ok(status)) => {
                self.child_status = Some(status);
                let now = Instant::now();
                self.drain_deadline = Some(now + FINAL_OUTPUT_DRAIN_TIMEOUT);
                self.max_drain_deadline = Some(now + Duration::from_secs(30));
                Ok(self.output_done.then_some(PumpCompletion {
                    status,
                    drained: true,
                    reaped: true,
                }))
            }
            WorkerEvent::Output(Ok(())) => {
                self.output_done = true;
                Ok(self.child_status.map(|status| PumpCompletion {
                    status,
                    drained: true,
                    reaped: true,
                }))
            }
        }
    }

    fn expired_status(&mut self, cur_progress: usize) -> Option<PumpCompletion> {
        let status = self.child_status?;
        let deadline = self.drain_deadline?;
        let max_deadline = self.max_drain_deadline.unwrap_or(deadline);
        let now = Instant::now();
        if now >= max_deadline {
            return Some(PumpCompletion {
                status,
                drained: false,
                reaped: true,
            });
        }
        if cur_progress != self.last_progress {
            self.last_progress = cur_progress;
            self.drain_deadline = Some((now + FINAL_OUTPUT_DRAIN_TIMEOUT).min(max_deadline));
            return None;
        }
        if now >= deadline {
            Some(PumpCompletion {
                status,
                drained: false,
                reaped: true,
            })
        } else {
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pump(
    router: &mut LocalStream,
    framing: RouterFraming,
    wake_reader: LocalStream,
    master: &dyn portable_pty::MasterPty,
    pty_writer: &mut dyn Write,
    events: &mpsc::Receiver<WorkerEvent>,
    resume: Option<&RouterResume>,
    router_writer: &Arc<Mutex<LocalStream>>,
    progress: &AtomicUsize,
) -> Result<PumpCompletion, String> {
    #[cfg(unix)]
    return pump_poll(
        router,
        framing,
        wake_reader,
        master,
        pty_writer,
        events,
        resume,
        router_writer,
        progress,
    );
    #[cfg(windows)]
    return pump_windows(
        router,
        framing,
        wake_reader,
        master,
        pty_writer,
        events,
        resume,
        router_writer,
        progress,
    );
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn pump_poll(
    router: &mut LocalStream,
    framing: RouterFraming,
    mut wake_reader: LocalStream,
    master: &dyn portable_pty::MasterPty,
    pty_writer: &mut dyn Write,
    events: &mpsc::Receiver<WorkerEvent>,
    resume: Option<&RouterResume>,
    router_writer: &Arc<Mutex<LocalStream>>,
    progress: &AtomicUsize,
) -> Result<PumpCompletion, String> {
    let mut decoder = RouterStreamDecoder::new(framing);
    let mut completion = CompletionState {
        last_progress: progress.load(Ordering::Acquire),
        ..CompletionState::default()
    };
    loop {
        let (router_events, wake_events) = {
            let mut descriptors = [
                PollFd::new(&*router, PollFlags::IN | PollFlags::HUP | PollFlags::ERR),
                PollFd::new(&wake_reader, PollFlags::IN | PollFlags::HUP),
            ];
            // poll() is never restarted by SA_RESTART; retry on EINTR so a
            // stray signal cannot kill the terminal session.
            loop {
                let timeout = completion.drain_deadline.map(|deadline| {
                    rustix::time::Timespec::try_from(
                        deadline.saturating_duration_since(Instant::now()),
                    )
                    .expect("two-second PTY drain timeout fits timespec")
                });
                match poll(&mut descriptors, timeout.as_ref()) {
                    Ok(_) => break,
                    Err(error) if error == rustix::io::Errno::INTR => {}
                    Err(error) => {
                        return Err(format!("could not poll terminal session: {error}"));
                    }
                }
            }
            (descriptors[0].revents(), descriptors[1].revents())
        };
        if router_events.intersects(PollFlags::HUP | PollFlags::ERR) {
            if let Some(resume) = resume {
                let (recovered, framing) = reconnect_router(resume, router_writer)?;
                *router = recovered;
                decoder = RouterStreamDecoder::new(framing);
                continue;
            }
            return Err("terminal router disconnected".to_owned());
        }
        if wake_events.intersects(PollFlags::IN | PollFlags::HUP) {
            while let Ok(event) = events.try_recv() {
                if let Some(status) = completion.observe(event)? {
                    return Ok(status);
                }
                completion.last_progress = progress.load(Ordering::Acquire);
            }
            drain_wakeup(&mut wake_reader)?;
        }
        if let Some(status) = completion.expired_status(progress.load(Ordering::Acquire)) {
            return Ok(status);
        }
        if router_events.contains(PollFlags::IN) {
            while let Some(packet) = read_ready_packet(router, &mut decoder)? {
                match handle_packet(packet, master, pty_writer) {
                    Ok(LocalPacketEffect::Close) => return Ok(terminal_close_completion()),
                    Ok(LocalPacketEffect::Continue) => {}
                    Err(TerminalPacketError::Pty(_)) => {}
                    Err(TerminalPacketError::Protocol(error)) => return Err(error),
                }
            }
        }
    }
}

/// Windows session pump: the router channel and the worker wake handle cannot
/// be polled together, so both are checked without blocking on the same 10ms
/// cadence upstream's `select()` timeout uses.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn pump_windows(
    router: &mut LocalStream,
    framing: RouterFraming,
    mut wake_reader: LocalStream,
    master: &dyn portable_pty::MasterPty,
    pty_writer: &mut dyn Write,
    events: &mpsc::Receiver<WorkerEvent>,
    resume: Option<&RouterResume>,
    router_writer: &Arc<Mutex<LocalStream>>,
    progress: &AtomicUsize,
) -> Result<PumpCompletion, String> {
    const IDLE: std::time::Duration = std::time::Duration::from_millis(10);
    let mut decoder = RouterStreamDecoder::new(framing);
    let mut completion = CompletionState {
        last_progress: progress.load(Ordering::Acquire),
        ..CompletionState::default()
    };
    loop {
        let mut progressed = false;
        while let Ok(event) = events.try_recv() {
            progressed = true;
            if let Some(status) = completion.observe(event)? {
                return Ok(status);
            }
            completion.last_progress = progress.load(Ordering::Acquire);
        }
        if let Some(status) = completion.expired_status(progress.load(Ordering::Acquire)) {
            return Ok(status);
        }
        drain_wakeup(&mut wake_reader)?;
        match read_ready_packet(router, &mut decoder) {
            Ok(Some(packet)) => {
                progressed = true;
                match handle_packet(packet, master, pty_writer) {
                    Ok(LocalPacketEffect::Close) => return Ok(terminal_close_completion()),
                    Ok(LocalPacketEffect::Continue) => {}
                    Err(TerminalPacketError::Pty(_)) => {}
                    Err(TerminalPacketError::Protocol(error)) => return Err(error),
                }
            }
            Ok(None) => {}
            Err(error) if error == "terminal router disconnected" => {
                if let Some(resume) = resume {
                    let (recovered, framing) = reconnect_router(resume, router_writer)?;
                    *router = recovered;
                    decoder = RouterStreamDecoder::new(framing);
                    continue;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        if !progressed {
            std::thread::sleep(IDLE);
        }
    }
}

fn reconnect_router(
    resume: &RouterResume,
    router_writer: &Arc<Mutex<LocalStream>>,
) -> Result<(LocalStream, RouterFraming), String> {
    let (stream, framing) = reconnect_router_stream(resume)?;
    let cloned = stream
        .try_clone()
        .map_err(|error| format!("could not clone the recovered router: {error}"))?;
    let mut writer = router_writer
        .lock()
        .map_err(|_| "terminal router writer is unavailable".to_owned())?;
    *writer = cloned;
    Ok((stream, framing))
}

/// Re-register with the router, backing off between attempts, and return the
/// recovered non-blocking stream with the framing that registration chose.
fn reconnect_router_stream(resume: &RouterResume) -> Result<(LocalStream, RouterFraming), String> {
    let mut delay = Duration::from_secs(1);
    loop {
        match try_reconnect(resume) {
            Ok((stream, framing)) => {
                stream.set_nonblocking(true).map_err(|error| {
                    format!("could not configure the recovered router: {error}")
                })?;
                return Ok((stream, framing));
            }
            Err(error) => {
                et_cli::logging::info(format!("terminal router reconnect failed: {error}"));
                thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

fn try_reconnect(resume: &RouterResume) -> Result<(LocalStream, RouterFraming), String> {
    // Probe before connecting, like the first registration: a replacement
    // etserver writes its sidecar before it accepts terminals.
    let registration_ack = et_net::local::supports_registration_ack(&resume.path);
    let mut router = et_net::local::connect(&resume.path)
        .map_err(|error| format!("could not connect terminal router: {error}"))?;
    let framing = crate::terminal::register(
        &mut router,
        &crate::terminal_credentials::CredentialInput {
            id: resume.id.clone(),
            passkey: resume.passkey.clone(),
            term: String::new(),
        },
        registration_ack,
        true,
        resume.had_reverse_tunnels,
        resume.disconnect_timeout_seconds,
    )?;
    if framing == RouterFraming::Packets {
        // Only et.rs 0.0.43 and older answer with the bare success byte. They
        // wait for a STARTUP_STATUS after every `fd = -6` registration, a
        // resumed live pty included, and would swallow the session's first
        // output while waiting. Answer before anything else is written. A
        // current etserver (`RouterFraming::Upstream`) does not wait for one
        // on resume and would reject it.
        write_local_packet(&mut router, &status_packet(STARTUP_STATUS, Ok(())))
            .map_err(|error| format!("could not report resumed terminal startup: {error}"))?;
    }
    Ok((router, framing))
}

/// `TERMINAL_CLOSE` ends the PTY session successfully.
///
/// `drained` stays false so cleanup cancels output and shuts the router
/// writer down. A peer that has already stopped reading (the server just
/// ended `runTerminal`) must not leave the output worker blocked, and the
/// exit is still success rather than an unsupported-packet error.
fn terminal_close_completion() -> PumpCompletion {
    PumpCompletion {
        status: 0,
        drained: false,
        reaped: false,
    }
}

/// `et -W`: no pty and no shell. Discard terminal input and leave on close.
fn run_idle<F>(mut router: LocalStream, framing: RouterFraming, started: F) -> Result<i32, String>
where
    F: FnOnce(&mut LocalStream) -> Result<(), String>,
{
    router
        .set_nonblocking(true)
        .map_err(|error| format!("could not configure idle terminal router: {error}"))?;
    started(&mut router)?;
    let mut decoder = RouterStreamDecoder::new(framing);
    loop {
        match read_ready_packet(&mut router, &mut decoder) {
            Ok(Some(packet)) => match crate::terminal_protocol::local_packet_effect(&packet)? {
                LocalPacketEffect::Close => return Ok(0),
                LocalPacketEffect::Continue => {}
            },
            Ok(None) => wait_router_readable(&router),
            Err(error) if error.contains("disconnected") => return Ok(0),
            Err(error) => return Err(error),
        }
    }
}

/// Park until the idle router has input (or hangs up). Windows cannot poll
/// the router handle and keeps upstream's 10 ms `select()` cadence.
fn wait_router_readable(router: &LocalStream) {
    #[cfg(unix)]
    {
        let mut descriptors = [PollFd::new(router, PollFlags::IN)];
        // EINTR only ends this wait early; the caller re-reads either way.
        let _ = poll(&mut descriptors, None);
    }
    #[cfg(windows)]
    {
        let _ = router;
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reap_shell(child: Box<dyn portable_pty::Child + Send + Sync>) -> Result<u32, String> {
    #[cfg(unix)]
    {
        let pid = child
            .process_id()
            .ok_or_else(|| "terminal shell has no pid".to_owned())?;
        // portable-pty reports a signaled child as exit code 1. Reap with
        // waitpid so the wire status is 128+signal, and do not let Drop wait
        // a second time.
        std::mem::forget(child);
        reap_unix_pid(pid)
    }
    #[cfg(not(unix))]
    {
        // `Child::wait` needs `&mut self`. Keep the binding immutable on Unix,
        // where this path is not compiled and `mut` would be unused.
        let mut child = child;
        child
            .wait()
            .map(|status| status.exit_code())
            .map_err(|error| format!("could not wait for terminal shell: {error}"))
    }
}

#[cfg(unix)]
fn reap_unix_pid(pid: u32) -> Result<u32, String> {
    let raw = i32::try_from(pid).map_err(|_| "terminal shell pid is out of range".to_owned())?;
    let pid = Pid::from_raw(raw);
    loop {
        match nix::sys::wait::waitpid(pid, None) {
            Ok(nix::sys::wait::WaitStatus::Exited(_, code)) => {
                return u32::try_from(code)
                    .map_err(|_| "terminal shell exit status is out of range".to_owned());
            }
            Ok(nix::sys::wait::WaitStatus::Signaled(_, signal, _)) => {
                let number = signal as i32;
                return u32::try_from(128i32.saturating_add(number))
                    .map_err(|_| "terminal shell signal status is out of range".to_owned());
            }
            Ok(nix::sys::wait::WaitStatus::Stopped(_, _))
            | Ok(nix::sys::wait::WaitStatus::Continued(_))
            | Ok(nix::sys::wait::WaitStatus::StillAlive) => {}
            #[allow(unreachable_patterns)]
            Ok(status) => return Err(format!("unexpected terminal wait status: {status:?}")),
            Err(nix::errno::Errno::EINTR) => {}
            Err(nix::errno::Errno::ECHILD) => return Ok(0),
            Err(error) => return Err(format!("could not wait for terminal shell: {error}")),
        }
    }
}

fn drain_wakeup(wake_reader: &mut LocalStream) -> Result<(), String> {
    let mut buffer = [0u8; 64];
    loop {
        match wake_reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("could not drain PTY wakeup: {error}")),
        }
    }
}

fn signal(mut wake: LocalStream) {
    let _ = wake.write_all(&[1]);
}

/// Terminate the shell and everything it started.
///
/// Unix signals the child's process group and then its session, like upstream.
/// Windows has no process groups with the same semantics, so the subtree is
/// walked and terminated instead (equivalent to the job-object cleanup a native
/// Windows server needs).
#[cfg(windows)]
fn kill_process_group(process_id: Option<u32>) {
    use sysinfo::{Pid as SystemPid, ProcessRefreshKind, ProcessesToUpdate, System};
    let Some(root) = process_id else {
        return;
    };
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
    let mut order = Vec::new();
    let mut queue = std::collections::VecDeque::from([root]);
    while let Some(current) = queue.pop_front() {
        for child in children_of.remove(&current).unwrap_or_default() {
            order.push(child);
            queue.push_back(child);
        }
    }
    order.reverse();
    order.push(root);
    for pid in order {
        if let Some(process) = system.process(SystemPid::from_u32(pid)) {
            process.kill();
        }
    }
}

#[cfg(target_os = "linux")]
fn kill_process_group(process_id: Option<u32>) {
    let Some(process_id) = process_id.and_then(|value| i32::try_from(value).ok()) else {
        return;
    };
    let _ = kill(Pid::from_raw(-process_id), Signal::SIGKILL);
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let session = stat
            .rfind(')')
            .and_then(|end| stat[end + 1..].split_whitespace().nth(3))
            .and_then(|field| field.parse::<i32>().ok());
        if session == Some(process_id) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
    }
}
#[cfg(all(unix, not(target_os = "linux")))]
fn kill_process_group(process_id: Option<u32>) {
    let Some(process_id) = process_id.and_then(|value| i32::try_from(value).ok()) else {
        return;
    };
    let _ = kill(Pid::from_raw(-process_id), Signal::SIGKILL);
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let session = SystemPid::from_u32(process_id.cast_unsigned());
    for process in system
        .processes()
        .values()
        .filter(|process| process.session_id() == Some(session))
    {
        let _ = process.kill_with(SystemSignal::Kill);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use et_core::packet::Packet;
    use et_core::proto::{TermInit, TerminalBuffer, TerminalInfo, TerminalPacketType};
    use et_net::local_packet::{
        read_local_packet, status_packet, write_local_packet, write_router_message, STARTUP_STATUS,
    };
    use prost::Message;
    use std::io::Cursor;

    struct SegmentedReader {
        segments: std::collections::VecDeque<Vec<u8>>,
    }

    impl Read for SegmentedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(segment) = self.segments.pop_front() else {
                return Ok(0);
            };
            buffer[..segment.len()].copy_from_slice(&segment);
            Ok(segment.len())
        }
    }

    fn collect_forwarded(segments: &[&[u8]], prefix: Option<&[u8]>) -> (Vec<Vec<u8>>, Vec<u8>) {
        let (writer, mut peer) = et_net::local::wake_pair().unwrap();
        let (packets_tx, packets_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut packets = Vec::new();
            loop {
                match read_local_packet(&mut peer) {
                    Ok(packet) => packets.push(
                        TerminalBuffer::decode(packet.payload())
                            .unwrap()
                            .buffer
                            .unwrap(),
                    ),
                    Err(et_net::local_packet::LocalPacketError::TruncatedPrefix) => break,
                    Err(error) => panic!("reading forwarded output packet: {error}"),
                }
            }
            let _ = packets_tx.send(packets);
        });
        let writer = Mutex::new(writer);
        let cancelled = AtomicBool::new(false);
        let mut reader = SegmentedReader {
            segments: segments.iter().map(|segment| segment.to_vec()).collect(),
        };
        forward_output(&mut reader, &writer, &cancelled, prefix).unwrap();
        drop(writer);
        let packets = packets_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let output = packets.concat();
        (packets, output)
    }

    #[cfg(unix)]
    fn run_probe(script: &str, pipe: bool) -> Vec<u8> {
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let init = TermInit {
            environmentnames: vec!["SSH_TTY".to_owned()],
            environmentvalues: vec!["/client/not-this-tty".to_owned()],
            no_pty: pipe.then_some(true),
            command: pipe.then(|| script.to_owned()),
            ..TermInit::default()
        };
        write_local_packet(
            &mut peer,
            &Packet::new(TerminalPacketType::TerminalInit as u8, init.encode_to_vec()),
        )
        .unwrap();
        let mut command = CommandBuilder::new("/bin/sh");
        command.args(["-c", script]);
        command.env("SSH_TTY", "/bootstrap/not-this-tty");
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let result = run_with_command(
                router,
                "xterm",
                command,
                Duration::ZERO,
                RouterFraming::Upstream,
                None,
                |_| Ok(()),
            );
            done_tx.send(result).unwrap();
        });
        let mut output = Vec::new();
        loop {
            let packet = read_local_packet(&mut peer).unwrap();
            if packet.header() == TerminalPacketType::TerminalExitStatus as u8 {
                let status = et_core::proto::TerminalExitStatus::decode(packet.payload()).unwrap();
                assert_eq!(
                    status.exitcode,
                    Some(0),
                    "{}",
                    String::from_utf8_lossy(&output)
                );
                break;
            }
            assert_eq!(packet.header(), TerminalPacketType::TerminalBuffer as u8);
            output.extend(
                TerminalBuffer::decode(packet.payload())
                    .unwrap()
                    .buffer
                    .unwrap(),
            );
        }
        assert_eq!(
            done_rx
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .unwrap(),
            0
        );
        output
    }

    #[cfg(unix)]
    #[test]
    fn ssh_tty_is_the_allocated_slave_and_does_not_contaminate_pipe_environment() {
        let inherited = std::env::var_os("SSH_TTY");
        let output = run_probe("test -t 0 && test -n \"$SSH_TTY\" && test \"$SSH_TTY\" = \"$(tty)\" || exit 73; printf PTY-IDENTITY-OK", false);
        assert!(output
            .windows(b"PTY-IDENTITY-OK".len())
            .any(|part| part == b"PTY-IDENTITY-OK"));
        assert_eq!(std::env::var_os("SSH_TTY"), inherited);
        let output = run_probe(
            r#"test ! -t 0 && test "$SSH_TTY" = /client/not-this-tty || exit 74; printf '\033P1000p%%output %%0 hi\nwall\n\033\\\000\377'"#,
            true,
        );
        assert_eq!(output, b"\x1bP1000p%output %0 hi\nwall\n\x1b\\\0\xff");
        assert_eq!(std::env::var_os("SSH_TTY"), inherited);
    }

    /// An idle `etterminal` used to keep its allocator cache and the dirty
    /// pages its last output burst freed for the rest of the session.
    #[cfg(target_os = "linux")]
    #[test]
    fn quiet_pty_session_returns_its_allocator_cache() {
        use tikv_jemalloc_ctl::{Access, AsName};

        // Given: a PTY session that forwarded its shell's output.
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_local_packet(
            &mut peer,
            &Packet::new(
                TerminalPacketType::TerminalInit as u8,
                TermInit::default().encode_to_vec(),
            ),
        )
        .unwrap();
        let mut command = CommandBuilder::new("/bin/sh");
        command.args(["-c", "printf QUIET-SESSION-READY; exec sleep 30"]);
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let result = run_with_command(
                router,
                "xterm",
                command,
                Duration::ZERO,
                RouterFraming::Upstream,
                None,
                |_| Ok(()),
            );
            let enabled: bool = b"thread.tcache.enabled\0".name().read().unwrap();
            let _ = done_tx.send((result, enabled));
        });
        let mut output = Vec::new();
        while !output
            .windows(b"QUIET-SESSION-READY".len())
            .any(|part| part == b"QUIET-SESSION-READY")
        {
            let packet = read_local_packet(&mut peer).unwrap();
            assert_eq!(packet.header(), TerminalPacketType::TerminalBuffer as u8);
            output.extend(
                TerminalBuffer::decode(packet.payload())
                    .unwrap()
                    .buffer
                    .unwrap(),
            );
        }

        // When: the session stays quiet past the release delay, then closes.
        thread::sleep(et_server::idle_memory::IDLE_RELEASE_DELAY + Duration::from_millis(500));
        write_local_packet(
            &mut peer,
            &Packet::new(TerminalPacketType::TerminalClose as u8, Vec::new()),
        )
        .unwrap();

        // Then: the session loop had handed its cache back.
        let (result, enabled) = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        result.unwrap();
        assert!(!enabled, "idle terminal kept its thread cache");
    }

    #[test]
    fn forwarding_filters_control_stream_after_motd_and_bounds_long_lines() {
        let mut input = b"\r\n\x1bP1000p%output %0 ".to_vec();
        input.extend(vec![b'x'; MAX_OUTPUT_CHUNK * 2]);
        input.extend_from_slice(b"\nBroadcast wall\r\n%exit\n\x1b\\prompt");
        let mut expected = b"motd\r\n\x1bP1000p%output %0 ".to_vec();
        expected.extend(vec![b'x'; MAX_OUTPUT_CHUNK * 2]);
        expected.extend_from_slice(b"\n%exit\n\x1b\\prompt");
        let (packets, output) = collect_forwarded(
            &input.chunks(MAX_OUTPUT_CHUNK).collect::<Vec<_>>(),
            Some(b"motd\r\n"),
        );
        assert_eq!(output, expected);
        assert!(packets
            .iter()
            .all(|packet| packet.len() <= MAX_OUTPUT_CHUNK));
    }

    #[cfg(unix)]
    #[test]
    fn normal_immediate_exit_drains_delayed_output_before_eof() {
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_local_packet(
            &mut peer,
            &Packet::new(
                TerminalPacketType::TerminalInit as u8,
                TermInit::default().encode_to_vec(),
            ),
        )
        .unwrap();
        let mut command = CommandBuilder::new("/bin/sh");
        command.args(["-c", "printf FINAL-OUTPUT-MARKER"]);
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let result = run_with_command(
                router,
                "xterm",
                command,
                Duration::from_millis(250),
                RouterFraming::Upstream,
                None,
                |writer| {
                    write_local_packet(writer, &status_packet(STARTUP_STATUS, Ok(())))
                        .map_err(|error| error.to_string())
                },
            );
            let _ = done_tx.send(result);
        });

        thread::sleep(Duration::from_millis(100));
        let status = read_local_packet(&mut peer).unwrap();
        assert_eq!(status.header(), STARTUP_STATUS);
        let mut output = Vec::new();
        let mut exit_code = None;
        while let Ok(packet) = read_local_packet(&mut peer) {
            if packet.header() == TerminalPacketType::TerminalExitStatus as u8 {
                let status = et_core::proto::TerminalExitStatus::decode(packet.payload()).unwrap();
                exit_code = status.exitcode;
                continue;
            }
            assert_eq!(packet.header(), TerminalPacketType::TerminalBuffer as u8);
            output.extend(
                TerminalBuffer::decode(packet.payload())
                    .unwrap()
                    .buffer
                    .unwrap(),
            );
        }
        assert_eq!(exit_code, Some(0));
        assert!(
            output
                .windows(b"FINAL-OUTPUT-MARKER".len())
                .any(|window| window == b"FINAL-OUTPUT-MARKER"),
            "final PTY output was lost: {:?}",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn injected_setup_failure_reaps_shell_while_peer_stays_open_and_unread() {
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        let mut startup = router.try_clone().unwrap();
        write_local_packet(
            &mut peer,
            &Packet::new(
                TerminalPacketType::TerminalInit as u8,
                TermInit::default().encode_to_vec(),
            ),
        )
        .unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            let result = run_with_startup(router, "xterm", RouterFraming::Upstream, |_| {
                Err("injected setup failure".into())
            });
            let _ = done_tx.send(result);
        });
        let error = done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("PTY cleanup waited for the non-reading peer")
            .unwrap_err();
        assert_eq!(error, "injected setup failure");
        write_local_packet(
            &mut startup,
            &status_packet(STARTUP_STATUS, Err("injected setup failure")),
        )
        .unwrap();
        assert_eq!(
            read_local_packet(&mut peer).unwrap().header(),
            STARTUP_STATUS
        );
        drop(peer);
    }

    #[cfg(unix)]
    #[test]
    fn setup_failure_after_unread_shell_output_still_reaps_the_shell() {
        // macOS blocks an exiting session leader in tty close until output it
        // already wrote drains. Fail setup only after the shell has written to
        // the PTY so cleanup cannot depend on how fast the shell started.
        let marker = std::env::temp_dir().join(format!(
            "et-pty-setup-failure-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_file(&marker);
        let mut command = CommandBuilder::new("/bin/sh");
        command.args([
            "-c",
            "printf 'output nobody reads\\r\\n'; : > \"$1\"; exec sleep 600",
            "sh",
        ]);
        command.arg(&marker);
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        write_local_packet(
            &mut peer,
            &Packet::new(
                TerminalPacketType::TerminalInit as u8,
                TermInit::default().encode_to_vec(),
            ),
        )
        .unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let shell_marker = marker.clone();
        thread::spawn(move || {
            let result = run_with_command(
                router,
                "xterm",
                command,
                Duration::ZERO,
                RouterFraming::Upstream,
                None,
                |_| {
                    let deadline = std::time::Instant::now() + Duration::from_secs(10);
                    while !shell_marker.exists() && std::time::Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    }
                    if shell_marker.exists() {
                        Err("injected setup failure".into())
                    } else {
                        Err("shell never wrote its output".into())
                    }
                },
            );
            let _ = done_tx.send(result);
        });
        let result = done_rx.recv_timeout(Duration::from_secs(15));
        let _ = std::fs::remove_file(&marker);
        assert_eq!(
            result
                .expect("PTY cleanup reaped the shell despite its unread output")
                .unwrap_err(),
            "injected setup failure"
        );
        drop(peer);
    }

    /// Fails `worker`'s spawn only after the shell has written output that
    /// nobody reads, then returns how `run_with_command` finished.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn worker_spawn_failure_after_unread_shell_output(
        worker: &'static str,
    ) -> Result<Result<i32, String>, mpsc::RecvTimeoutError> {
        let marker = std::env::temp_dir().join(format!(
            "et-pty-{worker}-spawn-failure-{}-{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = std::fs::remove_file(&marker);
        let mut command = CommandBuilder::new("/bin/sh");
        command.args([
            "-c",
            "printf 'output nobody reads\\r\\n'; : > \"$1\"; exec sleep 600",
            "sh",
        ]);
        command.arg(&marker);
        let (router, mut peer) = et_net::local::wake_pair().unwrap();
        write_local_packet(
            &mut peer,
            &Packet::new(
                TerminalPacketType::TerminalInit as u8,
                TermInit::default().encode_to_vec(),
            ),
        )
        .unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let shell_marker = marker.clone();
        thread::spawn(move || {
            let wait_for_output: Box<dyn FnOnce()> = Box::new(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !shell_marker.exists() && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                assert!(shell_marker.exists(), "shell never wrote its output");
            });
            INJECTED_WORKER_SPAWN_FAILURE
                .with(|slot| *slot.borrow_mut() = Some((worker, wait_for_output)));
            let result = run_with_command(
                router,
                "xterm",
                command,
                Duration::ZERO,
                RouterFraming::Upstream,
                None,
                |_| Ok(()),
            );
            let _ = done_tx.send(result);
        });
        let result = done_rx.recv_timeout(Duration::from_secs(15));
        let _ = std::fs::remove_file(&marker);
        drop(peer);
        result
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn output_worker_spawn_failure_after_unread_shell_output_still_reaps_the_shell() {
        assert_eq!(
            worker_spawn_failure_after_unread_shell_output("et-pty-output")
                .expect("PTY cleanup reaped the shell despite its unread output")
                .unwrap_err(),
            "could not start PTY output worker: injected worker spawn failure"
        );
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn child_worker_spawn_failure_after_unread_shell_output_still_reaps_the_shell() {
        assert_eq!(
            worker_spawn_failure_after_unread_shell_output("et-pty-child")
                .expect("PTY cleanup reaped the shell despite its unread output")
                .unwrap_err(),
            "could not start PTY child worker: injected worker spawn failure"
        );
    }

    #[test]
    fn no_shell_session_follows_the_negotiated_router_framing_to_close() {
        // Upstream and et.rs from 0.0.44 write the raw upstream stream, with
        // TERMINAL_CLOSE as a lone type byte; et.rs 0.0.43 writes packets.
        for framing in [RouterFraming::Upstream, RouterFraming::Packets] {
            let (router, mut peer) = et_net::local::wake_pair().unwrap();
            let init = TermInit {
                no_shell: Some(true),
                ..TermInit::default()
            };
            write_local_packet(
                &mut peer,
                &Packet::new(TerminalPacketType::TerminalInit as u8, init.encode_to_vec()),
            )
            .unwrap();
            for packet in [
                Packet::new(
                    TerminalPacketType::TerminalInfo as u8,
                    TerminalInfo {
                        row: Some(30),
                        column: Some(90),
                        ..TerminalInfo::default()
                    }
                    .encode_to_vec(),
                ),
                Packet::new(
                    TerminalPacketType::TerminalBuffer as u8,
                    TerminalBuffer {
                        buffer: Some(b"ignored".to_vec()),
                        is_stderr: None,
                    }
                    .encode_to_vec(),
                ),
                Packet::new(TerminalPacketType::TerminalClose as u8, Vec::new()),
            ] {
                write_router_message(&mut peer, &packet, framing).unwrap();
            }
            let (done_tx, done_rx) = mpsc::channel();
            thread::spawn(move || {
                let _ = done_tx.send(run_with_startup(router, "xterm", framing, |_| Ok(())));
            });
            assert_eq!(
                done_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("no-shell session missed TERMINAL_CLOSE"),
                Ok(0),
                "{framing:?}"
            );
            drop(peer);
        }
    }

    #[test]
    fn immediate_output_waits_until_startup_status_is_fully_serialized() {
        let (writer, mut peer) = et_net::local::wake_pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let writer = Arc::new(Mutex::new(writer));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_writer = writer.clone();
        let worker_gate = gate.clone();
        let worker_cancelled = cancelled.clone();
        let worker = thread::spawn(move || {
            wait_for_output_gate(&worker_gate, &worker_cancelled)?;
            forward_output(
                &mut Cursor::new(b"immediate output"),
                &worker_writer,
                &worker_cancelled,
                None,
            )
        });

        // Model delayed main-thread scheduling: output is already readable from
        // the PTY, but the only socket writer remains owned by startup status.
        {
            let mut writer = writer.lock().unwrap();
            write_local_packet(&mut *writer, &status_packet(STARTUP_STATUS, Ok(()))).unwrap();
        }
        let (ready, changed) = &*gate;
        *ready.lock().unwrap() = true;
        changed.notify_all();

        assert_eq!(
            read_local_packet(&mut peer).unwrap().header(),
            STARTUP_STATUS
        );
        assert_eq!(
            read_local_packet(&mut peer).unwrap().header(),
            TerminalPacketType::TerminalBuffer as u8
        );
        worker.join().unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn maximum_motd_is_split_into_local_frame_sized_chunks() {
        let output = vec![b'x'; crate::terminal_motd::MAX_MOTD_TOTAL];

        let (packets, forwarded) = collect_forwarded(&[], Some(&output));

        assert_eq!(packets.len(), output.len().div_ceil(MAX_OUTPUT_CHUNK));
        assert!(packets
            .iter()
            .all(|packet| packet.len() == MAX_OUTPUT_CHUNK));
        assert_eq!(forwarded, output);
    }

    #[test]
    fn motd_newline_elision_is_independent_of_pty_read_boundaries() {
        for segments in [
            vec![b"\r".as_slice(), b"\r\nprompt".as_slice()],
            vec![b"\r\r".as_slice(), b"\nprompt".as_slice()],
            vec![b"\r".as_slice(), b"\n".as_slice(), b"prompt".as_slice()],
            vec![b"\n".as_slice(), b"prompt".as_slice()],
        ] {
            let (_, output) = collect_forwarded(&segments, Some(b"motd\r\n"));
            assert_eq!(output, b"motd\r\nprompt", "segments={segments:?}");
        }
    }

    #[test]
    fn unmatched_startup_bytes_are_preserved_across_pty_reads() {
        let (_, output) = collect_forwarded(
            &[b"\r".as_slice(), b"Xprompt".as_slice()],
            Some(b"motd\r\n"),
        );

        assert_eq!(output, b"motd\r\n\rXprompt");
    }
}
