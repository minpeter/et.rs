#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::io::{self, IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use et_core::proto::TerminalPacketType;
#[cfg(unix)]
use et_net::connection::Connection;
#[cfg(unix)]
use et_net::forward::is_forward_packet;
#[cfg(unix)]
use et_net::forward::Forwarder;
#[cfg(unix)]
use rustix::event::{poll, PollFd, PollFlags};
#[cfg(unix)]
use rustix::time::Timespec;

#[cfg(unix)]
use crate::client_output::{ConsoleCompletion, GRACEFUL_DRAIN_STALL_TIMEOUT};
#[cfg(unix)]
use crate::client_terminal::terminal_text;
#[cfg(unix)]
use crate::client_terminal::DisplayOutcome;
use crate::client_terminal::TerminalModeState;
#[cfg(unix)]
use crate::client_terminal::{
    classify_forward_completion, connection_ended, encoded_buffer, recover_transport,
    terminal_error, terminal_io, terminal_size_payload, write_owned_recovering_with,
    write_owned_with_policy, OwnedWriteOutcome, OwnedWritePolicy, RetainedCompletion,
};
#[cfg(unix)]
use crate::error::ClientError;
#[cfg(unix)]
use crate::initial_connect::ReconnectOutcome;

#[cfg(unix)]
const INPUT_CHUNK: usize = 16 * 1024;
#[cfg(unix)]
const FORWARD_BACKLOG_CAPACITY: usize = 257;

#[cfg(unix)]
struct PumpProbe {
    stream: UnixStream,
}

#[cfg(unix)]
impl PumpProbe {
    fn connect() -> Result<Option<Self>, ClientError> {
        let Some(path) = std::env::var_os("ET_PUMP_PROBE") else {
            return Ok(None);
        };
        let mut stream = UnixStream::connect(path)
            .map_err(|error| terminal_io("connecting terminal pump probe", error))?;
        stream
            .write_all(b"R")
            .map_err(|error| terminal_io("reporting terminal pump readiness", error))?;
        let mut gate = [0_u8; 1];
        stream
            .read_exact(&mut gate)
            .map_err(|error| terminal_io("waiting for terminal pump probe gate", error))?;
        if gate != *b"G" {
            return Err(terminal_text("terminal pump probe sent an invalid gate"));
        }
        Ok(Some(Self { stream }))
    }

    fn arm(&mut self) -> Result<(), ClientError> {
        self.stream
            .write_all(b"A")
            .map_err(|error| terminal_io("arming terminal pump probe", error))
    }

    fn progressed(&mut self) -> Result<(), ClientError> {
        self.stream
            .write_all(b"P")
            .map_err(|error| terminal_io("reporting terminal pump progress", error))
    }
}

/// Loop configuration resolved by [`crate::client_terminal::run`].
pub(crate) struct PumpOptions<'a> {
    pub(crate) read_stdin: bool,
    pub(crate) keepalive_seconds: u32,
    pub(crate) flow_control: et_cli::client::FlowControlMode,
    pub(crate) terminal_enabled: bool,
    pub(crate) auto_cursor_report: bool,
    /// `et -T`: write stdout and stderr as raw bytes, do not treat stdin as
    /// terminal interrupts, and when stdin ends send one empty
    /// TERMINAL_BUFFER so the remote command sees EOF (like `ssh -T`).
    pub(crate) binary_stdio: bool,
    pub(crate) terminal_modes: &'a mut TerminalModeState,
    pub(crate) hangup: &'a crate::client_hangup::HangupClose,
    pub(crate) remote_exit: &'a crate::client_terminal::RemoteExit,
    /// `et -W`: leave when the stdio bridge closes, and do not own stdout.
    pub(crate) stdio_forward: bool,
    /// Optional OSC 0/2 window-title tracker for persisted sessions.
    pub(crate) title_tracker: Option<&'a mut crate::session_store::TitleTracker>,
}

/// Unbuffered `Read` + `AsFd` adapter used when `#947` falls back from an
/// unpollable `/dev/tty` stdin descriptor to a readable tty stdout descriptor.
#[cfg(unix)]
struct FdReader<F>(F);

#[cfg(unix)]
impl<F: std::os::fd::AsFd> std::os::fd::AsFd for FdReader<F> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(unix)]
impl<F: std::os::fd::AsFd> Read for FdReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        rustix::io::read(self.0.as_fd(), buf).map_err(io::Error::from)
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputPollAction {
    Continue,
    DisableInput { send_eof: bool },
    CloseTerminal,
}

/// EternalTerminal #947: defensively handle `POLLNVAL` on terminal input so
/// an unpollable stdin descriptor never spins the loop at 100% CPU or drops a
/// live session, while preserving TTY HUP/ERR closure and pipe EOF semantics.
#[cfg(unix)]
fn classify_input_revents(
    input: PollFlags,
    stdin_is_terminal: bool,
    binary_stdio: bool,
) -> InputPollAction {
    if input.contains(PollFlags::NVAL) {
        return InputPollAction::DisableInput {
            send_eof: binary_stdio,
        };
    }
    if !input.contains(PollFlags::IN) && input.intersects(PollFlags::HUP | PollFlags::ERR) {
        if stdin_is_terminal {
            return InputPollAction::CloseTerminal;
        }
        return InputPollAction::DisableInput {
            send_eof: binary_stdio,
        };
    }
    InputPollAction::Continue
}

// Windows redirected stdin is a byte stream, not console events. Keep its
// blocking ReadFile-backed read off the socket/keepalive loop with a bounded
// queue. On session completion a blocked reader is detached until stdin closes
// or the client process exits; it owns no connection or output state.
#[cfg(any(windows, test))]
pub(crate) fn redirected_input<R: std::io::Read + Send + 'static>(
    mut input: R,
) -> std::io::Result<std::sync::mpsc::Receiver<Vec<u8>>> {
    use std::{io, sync::mpsc};

    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("et-stdin".to_owned())
        .spawn(move || {
            let mut buffer = [0; 16 * 1024];
            loop {
                match input.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    // EOF, broken pipe, NUL and unusable redirected handles
                    // disable input only, like upstream ConsoleWindows.
                    Err(_) => break,
                }
            }
        })?;
    Ok(receiver)
}

/// Decide whether a `POLLNVAL` stdin descriptor should fall back to reading
/// from `stdout` (EternalTerminal #947). On macOS, `et host </dev/tty` gives a
/// `/dev/tty` stdin where `poll()` returns `POLLNVAL` immediately, spinning
/// the event loop while `stdout` still points at the readable controlling PTY.
#[cfg(unix)]
fn should_fallback_to_stdout_input(
    stdin_revents: PollFlags,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    stdout_flags: rustix::fs::OFlags,
) -> bool {
    stdin_revents.contains(PollFlags::NVAL)
        && stdin_is_tty
        && stdout_is_tty
        && (stdout_flags & rustix::fs::OFlags::ACCMODE) != rustix::fs::OFlags::WRONLY
}

#[cfg(unix)]
pub(crate) fn probe_stdin_poll_fallback(stdin: BorrowedFd<'_>, stdout: BorrowedFd<'_>) -> bool {
    if !(stdin.is_terminal() && stdout.is_terminal()) {
        return false;
    }
    let mut probe = [PollFd::new(&stdin, PollFlags::IN)];
    let zero = Timespec::default();
    loop {
        match poll(&mut probe, Some(&zero)) {
            Ok(_) => break,
            Err(error) if error == rustix::io::Errno::INTR => {}
            Err(_) => return false,
        }
    }
    let Ok(stdout_flags) = rustix::fs::fcntl_getfl(stdout) else {
        return false;
    };
    should_fallback_to_stdout_input(probe[0].revents(), true, true, stdout_flags)
}

#[cfg(unix)]
pub fn pump<F>(
    connection: &mut Connection,
    wake: &mut UnixStream,
    options: PumpOptions<'_>,
    forwarder: &mut Forwarder,
    reconnect: F,
    reconnect_input: &crate::client_terminal::ReconnectInput,
) -> Result<i32, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    if options.read_stdin && probe_stdin_poll_fallback(io::stdin().as_fd(), io::stdout().as_fd()) {
        let fallback = rustix::io::dup(io::stdout())
            .map(std::fs::File::from)
            .map_err(|error| {
                terminal_io("duplicating readable tty stdout for input", error.into())
            })?;
        return pump_with_stdin_mode(
            connection,
            wake,
            options,
            forwarder,
            reconnect,
            reconnect_input,
            fallback,
            true,
        );
    }
    pump_with_stdin_mode(
        connection,
        wake,
        options,
        forwarder,
        reconnect,
        reconnect_input,
        io::stdin(),
        true,
    )
}

#[cfg(all(unix, test))]
fn pump_with_stdin<F, R>(
    connection: &mut Connection,
    wake: &mut UnixStream,
    options: PumpOptions<'_>,
    forwarder: &mut Forwarder,
    reconnect: F,
    stdin: R,
) -> Result<i32, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
    R: Read + std::os::fd::AsFd,
{
    pump_with_stdin_mode(
        connection,
        wake,
        options,
        forwarder,
        reconnect,
        &crate::client_terminal::ReconnectInput::default(),
        stdin,
        false,
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn pump_with_stdin_mode<F, R>(
    connection: &mut Connection,
    wake: &mut UnixStream,
    options: PumpOptions<'_>,
    forwarder: &mut Forwarder,
    mut reconnect_transport: F,
    reconnect_input: &crate::client_terminal::ReconnectInput,
    mut stdin: R,
    unbuffered_fd: bool,
) -> Result<i32, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
    R: Read + std::os::fd::AsFd,
{
    let PumpOptions {
        mut read_stdin,
        keepalive_seconds,
        flow_control,
        terminal_enabled,
        auto_cursor_report,
        binary_stdio,
        terminal_modes,
        hangup,
        remote_exit,
        stdio_forward,
        mut title_tracker,
    } = options;
    // Test the descriptor we read, not stdout: a heredoc can feed a client
    // whose output is still a real terminal. Only real TTY closure ends it.
    let stdin_is_terminal = stdin.as_fd().is_terminal();
    let mut console_output = if stdio_forward {
        crate::client_output::ConsoleOutput::new(flow_control, Box::new(io::sink()))
    } else {
        crate::client_output::ConsoleOutput::stdout(flow_control)
    }
    .map_err(|error| terminal_io("starting console output worker", error))?;
    let interval = Duration::from_secs(u64::from(keepalive_seconds.max(1)));
    let keepalive = crate::keepalive_clock::KeepaliveClock::new(interval, Instant::now());
    // Every recovery, whichever write or verdict started it, gives the new
    // transport a fresh keep-alive interval.
    // EternalTerminal #917: while the transport is down, the forwarder holds
    // newly accepted forwards instead of queueing destination requests that
    // recovery would replay long after they expired.
    let peer_link = forwarder.peer_link();
    let mut reconnect = |connection: &mut Connection| -> Result<ReconnectOutcome, ClientError> {
        peer_link.set_connected(false);
        let outcome = reconnect_transport(connection)?;
        if outcome == ReconnectOutcome::Recovered {
            keepalive.alive(Instant::now());
            peer_link.set_connected(true);
        }
        Ok(outcome)
    };
    let mut stream = connection.try_clone_stream().map_err(terminal_error)?;
    // A bounded FIFO with one spill slot keeps transport reads live when both
    // forwarding workers saturate simultaneously, without reordering packets.
    let mut pending_forward = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    // A server terminal packet that could not enter the bounded local output
    // queue. Keep exact ownership and stop reading the ordered server stream,
    // while stdin, outbound forwarding, keepalive, and recovery stay live.
    let mut pending_output: Option<et_core::packet::Packet> = None;
    // Cursor replies are identical fixed-size control packets. Retain their
    // count while one replay-owned frame is pending, rather than interleaving
    // synchronous bytes into it. All other producers stay at their source.
    let mut pending_cursor_reports = 0usize;
    let mut outbound_ready = false;
    let mut inbound_ready = false;
    // Set when a retained frame completes. Forwarding output may not start
    // another frame until local producers (cursor replies, resize, stdin,
    // keepalive) have been polled once, so a saturated upload cannot keep
    // the transport permanently pending and starve them.
    let mut local_turn = false;
    let mut bytes_since_ack: usize = 0;
    let mut delivery_gate = crate::delivery_gate::DeliveryGate::default();
    let mut interrupt_input = et_core::output_interrupt::InterruptInput::default();
    // Terminal output already in the socket at the last interrupt.
    let mut stale_output = crate::client_output::StaleOutput::default();
    // `-T` stdin ended; the empty TERMINAL_BUFFER that tells the remote
    // command waits until no frame is pending.
    let mut input_eof_pending = false;
    let mut fast_poll = et_net::forward::FastPollState::new();
    let mut stdin_buf = [0u8; 65_472];
    // Test harness only: signal after the encrypted session and local forwarder
    // are live so -N tunnel probes do not race bootstrap.
    if let Ok(path) = std::env::var("ET_SSH_READY") {
        let _ = std::fs::write(path, b"ready");
    }
    let mut pump_probe = PumpProbe::connect()?;
    loop {
        if let Some(tracker) = title_tracker.as_deref_mut() {
            tracker.tick();
        }
        if crate::client_hangup::take_hangup_close(connection, hangup) {
            return Ok(remote_exit.finish_code());
        }
        if stdio_forward && !forwarder.stdio_bridge_open() {
            // Exit only after the preceding frame and the close have been
            // sent or replayed. Replay admission alone is not delivery.
            if finish_pending_recovering(connection, &mut reconnect, &mut stream, terminal_enabled)?
            {
                let outcome = write_owned_recovering_with(
                    connection,
                    TerminalPacketType::TerminalClose as u8,
                    &[],
                    &mut reconnect,
                    terminal_enabled,
                    Connection::write_packet_owned,
                )?;
                // The connectivity probe can buffer the close without a
                // live send. Replay owns it: recover, never submit it again.
                if matches!(outcome, OwnedWriteOutcome::Written) && !connection.connected() {
                    recover(connection, &mut reconnect, &mut stream, terminal_enabled)?;
                }
            }
            return finish_remote_completion(
                console_output,
                pending_output,
                pending_forward,
                terminal_enabled,
                binary_stdio,
                terminal_modes,
                forwarder,
                None,
                remote_exit,
                title_tracker,
            )
            .map(|_code| 0);
        }
        if command_status_drained(remote_exit, &console_output, &pending_output)? {
            return finish_remote_completion(
                console_output,
                pending_output,
                pending_forward,
                terminal_enabled,
                binary_stdio,
                terminal_modes,
                forwarder,
                None,
                remote_exit,
                title_tracker,
            );
        }
        if let Some(probe) = pump_probe.as_mut() {
            probe.arm()?;
        }
        // Retry a held forwarding packet first: draining the forwarder's
        // outbound queue below is what frees worker capacity, so this makes
        // progress every iteration instead of deadlocking on a blocking send.
        flush_forwarding(forwarder, &mut pending_forward)?;
        while pending_cursor_reports > 0 && !connection.write_pending() {
            pending_cursor_reports -= 1;
            if matches!(
                write_cursor_report(connection, &mut reconnect, &mut stream, terminal_enabled)?,
                OwnedWriteOutcome::SessionEnded
            ) {
                return finish_remote_completion(
                    console_output,
                    pending_output,
                    pending_forward,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    forwarder,
                    None,
                    remote_exit,
                    title_tracker,
                );
            }
        }
        if input_eof_pending && !connection.write_pending() {
            // Like `ssh -T`, the remote command sees EOF on its stdin. It goes
            // through replay like other input and is sent exactly once.
            input_eof_pending = false;
            let payload = encoded_buffer(&[]);
            match write_owned(
                connection,
                TerminalPacketType::TerminalBuffer as u8,
                &payload,
                &mut reconnect,
                &mut stream,
                terminal_enabled,
            )? {
                OwnedWriteOutcome::Written => {
                    bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                }
                OwnedWriteOutcome::Recovered => {}
                OwnedWriteOutcome::SessionEnded => {
                    return finish_remote_completion(
                        console_output,
                        pending_output,
                        pending_forward,
                        terminal_enabled,
                        binary_stdio,
                        terminal_modes,
                        forwarder,
                        None,
                        remote_exit,
                        title_tracker,
                    );
                }
            }
        }
        if let Some(packet) = pending_output.take() {
            match route_server_packet(
                packet,
                terminal_enabled,
                binary_stdio,
                terminal_modes,
                &console_output,
                remote_exit,
                title_tracker.as_deref_mut(),
            )? {
                DisplayOutcome::Displayed { cursor_report }
                    if cursor_report && auto_cursor_report && !console_output.is_async() =>
                {
                    if connection.write_pending() {
                        pending_cursor_reports += 1;
                    } else if matches!(
                        write_cursor_report(
                            connection,
                            &mut reconnect,
                            &mut stream,
                            terminal_enabled,
                        )?,
                        OwnedWriteOutcome::SessionEnded
                    ) {
                        return finish_remote_completion(
                            console_output,
                            pending_output,
                            pending_forward,
                            terminal_enabled,
                            binary_stdio,
                            terminal_modes,
                            forwarder,
                            None,
                            remote_exit,
                            title_tracker,
                        );
                    }
                }
                DisplayOutcome::Displayed { .. } => {}
                DisplayOutcome::Pending(packet) => pending_output = Some(packet),
            }
        }
        // The direct console is written on this thread, by `try_write` as
        // well as on readiness below. Its write errors and confirmed cursor
        // reports surface here before the loop sleeps, not through a wake.
        if console_output.is_direct() {
            check_live_console(&console_output, remote_exit)?;
            if auto_cursor_report {
                let reports = console_output
                    .take_cursor_reports()
                    .map_err(|error| terminal_io("reading console confirmations", error))?;
                if send_cursor_reports(
                    reports,
                    connection,
                    &mut reconnect,
                    &mut stream,
                    terminal_enabled,
                    &mut pending_cursor_reports,
                )? {
                    return finish_remote_completion(
                        console_output,
                        pending_output,
                        pending_forward,
                        terminal_enabled,
                        binary_stdio,
                        terminal_modes,
                        forwarder,
                        None,
                        remote_exit,
                        title_tracker,
                    );
                }
            }
        }
        // The transport is shared by every forwarded socket AND the session
        // keepalives, so forwarding congestion must never suppress its reads:
        // that is what let two saturated endpoints wait on each other until
        // the frame deadline elapsed. Per-socket credit throttles the peer's
        // sender instead, and `pending_output` backpressure remains because it
        // is ordered terminal output, not forwarding.
        let delivery_blocked = delivery_gate.blocked(connection, interval);
        let mut network_flags = network_poll_flags(
            pending_output.is_some(),
            pending_forward.len() >= FORWARD_BACKLOG_CAPACITY,
        );
        // Wake for the keep-alive probe or verdict; with a probe outstanding
        // while output is held, just re-check after an interval. The clock's
        // own wake is not capped by the interval: the idle probe is due later.
        let reading = pending_output.is_none();
        let mut deadline = keepalive
            .wake_at(reading, !connection.write_pending())
            .unwrap_or_else(|| Instant::now() + interval);
        if let Some(at) = connection.pending_write_deadline() {
            deadline = deadline.min(at);
        }
        // A stalled delivery gate releases after `interval` without progress.
        if let Some(release) = delivery_gate.release_at(interval) {
            deadline = deadline.min(release);
        }
        if let Some(at) = title_tracker
            .as_deref()
            .and_then(crate::session_store::TitleTracker::next_flush_at)
        {
            deadline = deadline.min(at);
        }
        if connection.write_pending() {
            network_flags |= PollFlags::OUT;
        }
        // Packets can wait in the reader with no socket readability left:
        // recovery requeues the packet that authenticated the server, often
        // read in the same segment as the output after it. Sleeping on the
        // socket then left them until the next keepalive.
        if (!connection.write_pending() && outbound_ready && !delivery_blocked)
            || ((inbound_ready || connection.has_buffered_read())
                && pending_output.is_none()
                && pending_forward.len() < FORWARD_BACKLOG_CAPACITY)
        {
            deadline = Instant::now();
        }
        // While a frame is pending, producers are left out of the poll set:
        // poll(2) reports HUP/ERR even for an empty event mask, so a hung-up
        // wake fd would spin this loop until the frame deadline. A delivery
        // backlog parks them the same way until the server acknowledges.
        let producers_polled = !connection.write_pending() && !delivery_blocked;
        // Input kept by the reconnect wait is ready without stdin readiness.
        let kept_input = producers_polled && read_stdin && !reconnect_input.is_empty();
        if kept_input {
            deadline = Instant::now();
        }
        if producers_polled {
            forwarder.collect_fast_poll_routes(&mut fast_poll);
            // Forwarding timers (parked accepts) and packets it already
            // holds bound how long this poll may sleep.
            if let Some(at) = fast_poll.deadline() {
                deadline = deadline.min(at);
            }
        }
        let (network, resize, output_ready, output_status, forward_events, input) = {
            let mut fast_fds = Vec::new();
            if producers_polled {
                fast_poll.push_descriptors(&mut fast_fds);
            }
            let forward_wake = forwarder.wake_if_threaded();
            let mut resize_idx = None;
            let mut forward_idx = None;
            let mut input_idx = None;
            let extract = |fds: &[PollFd<'_>],
                           console_end: usize,
                           resize_idx: Option<usize>,
                           forward_idx: Option<usize>,
                           input_idx: Option<usize>| {
                let revents = |index: usize| {
                    fds.get(index)
                        .map(PollFd::revents)
                        .unwrap_or(PollFlags::empty())
                };
                let console_revents = |index: usize| {
                    if index < console_end {
                        revents(index)
                    } else {
                        PollFlags::empty()
                    }
                };
                (
                    revents(0),
                    resize_idx.map_or(PollFlags::empty(), revents),
                    console_revents(1),
                    console_revents(2),
                    forward_idx.map_or(PollFlags::empty(), revents),
                    input_idx.map_or(PollFlags::empty(), revents),
                )
            };
            if fast_fds.is_empty() {
                let mut stack_fds = [
                    PollFd::new(&stream, network_flags),
                    PollFd::new(&stream, PollFlags::empty()),
                    PollFd::new(&stream, PollFlags::empty()),
                    PollFd::new(&stream, PollFlags::empty()),
                    PollFd::new(&stream, PollFlags::empty()),
                    PollFd::new(&stream, PollFlags::empty()),
                ];
                let mut count = 1usize;
                console_output
                    .poll_descriptors_with(|fd| {
                        stack_fds[count] = fd;
                        count += 1;
                    })
                    .map_err(|error| terminal_io("checking console output", error))?;
                // The worker polls two wakes; the direct console polls stdout
                // only while output is queued for it.
                let console_end = count;
                if producers_polled {
                    resize_idx = Some(count);
                    stack_fds[count] = PollFd::new(&*wake, PollFlags::IN | PollFlags::HUP);
                    count += 1;
                    if let Some(fw) = forward_wake {
                        forward_idx = Some(count);
                        stack_fds[count] = PollFd::new(fw, PollFlags::IN | PollFlags::HUP);
                        count += 1;
                    }
                    if read_stdin {
                        input_idx = Some(count);
                        stack_fds[count] =
                            PollFd::new(&stdin, PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
                        count += 1;
                    }
                }
                poll_until_ready(
                    &mut stack_fds[..count],
                    deadline,
                    !pending_forward.is_empty(),
                )?;
                extract(
                    &stack_fds[..count],
                    console_end,
                    resize_idx,
                    forward_idx,
                    input_idx,
                )
            } else {
                let mut descriptors = Vec::with_capacity(6 + fast_fds.len());
                descriptors.push(PollFd::new(&stream, network_flags));
                console_output
                    .poll_descriptors_with(|fd| descriptors.push(fd))
                    .map_err(|error| terminal_io("checking console output", error))?;
                let console_end = descriptors.len();
                if producers_polled {
                    resize_idx = Some(descriptors.len());
                    descriptors.push(PollFd::new(&*wake, PollFlags::IN | PollFlags::HUP));
                    if let Some(fw) = forward_wake {
                        forward_idx = Some(descriptors.len());
                        descriptors.push(PollFd::new(fw, PollFlags::IN | PollFlags::HUP));
                    }
                    if read_stdin {
                        input_idx = Some(descriptors.len());
                        descriptors.push(PollFd::new(
                            &stdin,
                            PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
                        ));
                    }
                }
                let fast_offset = descriptors.len();
                descriptors.extend(fast_fds);
                poll_until_ready(&mut descriptors, deadline, !pending_forward.is_empty())?;
                fast_poll.record_revents(&descriptors[fast_offset..]);
                extract(
                    &descriptors,
                    console_end,
                    resize_idx,
                    forward_idx,
                    input_idx,
                )
            }
        };
        #[cfg(test)]
        tests::note_poll_return();
        if let Some(probe) = pump_probe.as_mut() {
            probe.progressed()?;
        }
        let mut reconnect_needed = network.intersects(PollFlags::HUP | PollFlags::ERR);
        if !output_ready.is_empty() {
            console_output
                .service_ready()
                .map_err(|error| terminal_io("servicing console output", error))?;
            check_live_console(&console_output, remote_exit)?;
            if auto_cursor_report {
                let reports = console_output
                    .take_cursor_reports()
                    .map_err(|error| terminal_io("reading console confirmations", error))?;
                if send_cursor_reports(
                    reports,
                    connection,
                    &mut reconnect,
                    &mut stream,
                    terminal_enabled,
                    &mut pending_cursor_reports,
                )? {
                    return finish_remote_completion(
                        console_output,
                        pending_output,
                        pending_forward,
                        terminal_enabled,
                        binary_stdio,
                        terminal_modes,
                        forwarder,
                        None,
                        remote_exit,
                        title_tracker,
                    );
                }
            }
            if let Some(packet) = pending_output.take() {
                match route_server_packet(
                    packet,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    &console_output,
                    remote_exit,
                    title_tracker.as_deref_mut(),
                )? {
                    DisplayOutcome::Displayed { cursor_report }
                        if cursor_report && auto_cursor_report && !console_output.is_async() =>
                    {
                        if connection.write_pending() {
                            pending_cursor_reports += 1;
                        } else if matches!(
                            write_cursor_report(
                                connection,
                                &mut reconnect,
                                &mut stream,
                                terminal_enabled,
                            )?,
                            OwnedWriteOutcome::SessionEnded
                        ) {
                            return finish_remote_completion(
                                console_output,
                                pending_output,
                                pending_forward,
                                terminal_enabled,
                                binary_stdio,
                                terminal_modes,
                                forwarder,
                                None,
                                remote_exit,
                                title_tracker,
                            );
                        }
                    }
                    DisplayOutcome::Displayed { .. } => {}
                    DisplayOutcome::Pending(packet) => pending_output = Some(packet),
                }
            }
        }
        if output_status.intersects(PollFlags::IN | PollFlags::HUP) {
            console_output
                .drain_status_wake()
                .map_err(|error| terminal_io("draining console status wakeup", error))?;
            check_live_console(&console_output, remote_exit)?;
        }
        if !connection.write_pending() && resize.intersects(PollFlags::IN | PollFlags::HUP) {
            drain(wake)?;
            if terminal_enabled {
                if let Some(payload) = terminal_size_payload() {
                    if matches!(
                        write_terminal_size(connection, &payload, &mut reconnect, &mut stream)?,
                        OwnedWriteOutcome::SessionEnded
                    ) {
                        return finish_remote_completion(
                            console_output,
                            pending_output,
                            pending_forward,
                            terminal_enabled,
                            binary_stdio,
                            terminal_modes,
                            forwarder,
                            None,
                            remote_exit,
                            title_tracker,
                        );
                    }
                }
            }
        }
        // Ready input gets the interrupt onto the wire before another flood
        // batch is read. Output remains bounded even with --flow-control none.
        let network_ready = inbound_ready
            || connection.has_buffered_read()
            || network.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            // Console progress that admitted a held packet resumes reads the
            // poll did not watch for; otherwise `network` already tells.
            || (!output_ready.is_empty()
                && !network_flags.contains(PollFlags::IN)
                && pending_output.is_none())
            || (cfg!(target_vendor = "apple")
                && resize.is_empty()
                && output_ready.is_empty()
                && output_status.is_empty()
                && forward_events.is_empty()
                && input.is_empty());
        let mut read_batch = 0;
        let mut forward_read = 0usize;
        let mut broke_for_credit = false;
        let read_limit = if binary_stdio
            && terminal_enabled
            && input.contains(PollFlags::IN)
            && !connection.write_pending()
        {
            16
        } else {
            128
        };
        enum InboundPacket {
            KeepAlive(Option<i64>),
            ForwardAccepted,
            ForwardBacklog(et_core::packet::Packet),
            ForwardError(ClientError),
            TerminalDisplayed {
                cursor_report: bool,
                stale: bool,
            },
            TerminalPending {
                packet: et_core::packet::Packet,
                stale: bool,
            },
            TerminalError(ClientError),
        }
        while network_ready
            && (!input.contains(PollFlags::IN)
                || (binary_stdio && terminal_enabled)
                || connection.write_pending())
            && pending_forward.len() < FORWARD_BACKLOG_CAPACITY
            && pending_output.is_none()
            && read_batch < read_limit
        {
            read_batch += 1;
            match connection.try_read_packet_with(|header, payload| {
                keepalive.alive(Instant::now());
                if header == TerminalPacketType::KeepAlive as u8 {
                    return InboundPacket::KeepAlive(et_core::keepalive::decode_ack(payload));
                }
                bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                if is_forward_packet(header) {
                    if pending_forward.is_empty() {
                        match forwarder.try_receive_slice(header, payload) {
                            Ok(true) => return InboundPacket::ForwardAccepted,
                            Ok(false) => {}
                            Err(error) => {
                                return InboundPacket::ForwardError(terminal_text(
                                    error.to_string(),
                                ))
                            }
                        }
                    }
                    return InboundPacket::ForwardBacklog(et_core::packet::Packet::new(
                        header,
                        payload.to_vec(),
                    ));
                }
                let stale = stale_output.read_parts(header, payload.len()) && terminal_enabled;
                match route_server_slice(
                    header,
                    payload,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    &console_output,
                    remote_exit,
                    title_tracker.as_deref_mut(),
                ) {
                    Ok(Some(cursor_report)) => InboundPacket::TerminalDisplayed {
                        cursor_report,
                        stale,
                    },
                    Ok(None) => InboundPacket::TerminalPending {
                        packet: et_core::packet::Packet::new(header, payload.to_vec()),
                        stale,
                    },
                    Err(error) => InboundPacket::TerminalError(error),
                }
            }) {
                Ok(Some(InboundPacket::KeepAlive(ack))) => {
                    if let Some(ack) = ack {
                        connection.acknowledge_delivery(ack);
                    }
                }
                Ok(Some(InboundPacket::ForwardAccepted)) => {
                    forward_read += 1;
                    if forward_read >= 4
                        && !connection.write_pending()
                        && forwarder.has_fast_outbound()
                    {
                        broke_for_credit = true;
                        break;
                    }
                }
                Ok(Some(InboundPacket::ForwardBacklog(packet))) => {
                    forward_read += 1;
                    pending_forward.push_back(packet);
                    if pending_forward.len() >= 4 {
                        flush_forwarding(forwarder, &mut pending_forward)?;
                        if !connection.write_pending() && forwarder.has_fast_outbound() {
                            broke_for_credit = true;
                            break;
                        }
                    }
                }
                Ok(Some(InboundPacket::ForwardError(error))) => return Err(error),
                Ok(Some(InboundPacket::TerminalError(
                    error @ ClientError::MalformedServerPacket(_),
                ))) => {
                    et_cli::logging::warn(error.to_string());
                    reconnect_needed = true;
                    break;
                }
                Ok(Some(InboundPacket::TerminalError(error))) => return Err(error),
                Ok(Some(InboundPacket::TerminalDisplayed {
                    cursor_report,
                    stale,
                })) => {
                    if cursor_report && auto_cursor_report && !console_output.is_async() {
                        if connection.write_pending() {
                            pending_cursor_reports += 1;
                        } else if matches!(
                            write_cursor_report(
                                connection,
                                &mut reconnect,
                                &mut stream,
                                terminal_enabled,
                            )?,
                            OwnedWriteOutcome::SessionEnded
                        ) {
                            return finish_remote_completion(
                                console_output,
                                pending_output,
                                pending_forward,
                                terminal_enabled,
                                binary_stdio,
                                terminal_modes,
                                forwarder,
                                None,
                                remote_exit,
                                title_tracker,
                            );
                        }
                    }
                    if stale {
                        console_output.interrupt().map_err(|error| {
                            terminal_io("dropping output queued before an interrupt", error)
                        })?;
                    }
                }
                Ok(Some(InboundPacket::TerminalPending { packet, stale })) => {
                    pending_output = Some(packet);
                    if stale {
                        console_output.interrupt().map_err(|error| {
                            terminal_io("dropping output queued before an interrupt", error)
                        })?;
                    }
                }
                Ok(None) => break,
                Err(error) if connection_ended(&error) => {
                    reconnect_needed = true;
                    break;
                }
                Err(error) => return Err(terminal_error(error)),
            }
        }
        flush_forwarding(forwarder, &mut pending_forward)?;
        inbound_ready =
            read_batch == read_limit || broke_for_credit || connection.has_buffered_read();
        if connection.write_pending() {
            match connection.advance_write() {
                Ok(true) => local_turn = true,
                Ok(false) => {}
                Err(error) => {
                    let error = error.into_inner();
                    if !connection_ended(&error) {
                        return Err(terminal_error(error));
                    }
                    reconnect_needed = true;
                }
            }
        }
        if producers_polled
            && !input.contains(PollFlags::IN)
            && !keepalive.probe_due(Instant::now())
        {
            local_turn = false;
        }
        if producers_polled {
            let mut direct_session_ended: Option<et_core::packet::Packet> = None;
            let fast_has_more = forwarder.service_fast_poll_with(
                &mut fast_poll,
                |header, payload| -> Result<bool, ClientError> {
                    if reconnect_needed
                        || connection.write_pending()
                        || local_turn
                        || delivery_blocked
                        || direct_session_ended.is_some()
                        || (bytes_since_ack >= et_core::keepalive::ACK_INTERVAL_BYTES
                            && !remote_exit.session_ended())
                        || delivery_gate.blocked(connection, interval)
                    {
                        return Ok(false);
                    }
                    #[cfg(test)]
                    tests::note_forward_payload_len(payload.len());
                    match write_owned(
                        connection,
                        header,
                        payload,
                        &mut reconnect,
                        &mut stream,
                        terminal_enabled,
                    )? {
                        OwnedWriteOutcome::Written => {
                            bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                            Ok(true)
                        }
                        OwnedWriteOutcome::Recovered => Ok(true),
                        OwnedWriteOutcome::SessionEnded => {
                            direct_session_ended =
                                Some(et_core::packet::Packet::new(header, payload.to_vec()));
                            Ok(true)
                        }
                    }
                },
            )?;
            if let Some(packet) = direct_session_ended {
                return finish_remote_completion(
                    console_output,
                    pending_output,
                    pending_forward,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    forwarder,
                    Some(packet),
                    remote_exit,
                    title_tracker,
                );
            }
            if fast_has_more || forwarder.has_fast_outbound() {
                outbound_ready = true;
            }
        } else if forwarder.has_fast_outbound() {
            outbound_ready = true;
        }
        if !reconnect_needed
            && !connection.write_pending()
            && !local_turn
            && !delivery_blocked
            && (outbound_ready || forward_events.intersects(PollFlags::IN | PollFlags::HUP))
        {
            // try_outbound drains its wake socket even when queue entries
            // remain. Remember that readiness until the queue is empty.
            for _ in 0..128 {
                // A saturated transport is rarely idle at the keep-alive
                // check below; yield the batch so a due acknowledgement is
                // not starved behind forwarded data, and stop at the
                // delivery bound.
                if (bytes_since_ack >= et_core::keepalive::ACK_INTERVAL_BYTES
                    && !remote_exit.session_ended())
                    || delivery_gate.blocked(connection, interval)
                {
                    break;
                }
                let Some(packet) = forwarder
                    .try_outbound()
                    .map_err(|error| terminal_text(error.to_string()))?
                else {
                    outbound_ready = false;
                    break;
                };
                outbound_ready = true;
                #[cfg(test)]
                tests::note_forward_write(&packet);
                match write_owned(
                    connection,
                    packet.header(),
                    packet.payload(),
                    &mut reconnect,
                    &mut stream,
                    terminal_enabled,
                )? {
                    OwnedWriteOutcome::Written => {
                        bytes_since_ack = bytes_since_ack.saturating_add(packet.payload().len());
                    }
                    OwnedWriteOutcome::Recovered => {}
                    OwnedWriteOutcome::SessionEnded => {
                        return finish_remote_completion(
                            console_output,
                            pending_output,
                            pending_forward,
                            terminal_enabled,
                            binary_stdio,
                            terminal_modes,
                            forwarder,
                            Some(packet),
                            remote_exit,
                            title_tracker,
                        );
                    }
                }
                if connection.write_pending() {
                    break;
                }
            }
        }
        let now = Instant::now();
        // Upstream `TerminalClient::run`: a probe still unanswered when the
        // keep-alive deadline passes again means the link is dead. Held
        // output stops transport reads, so it never yields a verdict.
        // Short-circuit `ioctl_fionread` until the clock actually expires.
        if !reconnect_needed
            && keepalive.dead(now, pending_output.is_none())
            && keepalive_verdict(
                &keepalive,
                now,
                pending_output.is_none(),
                connection.has_buffered_read()
                    || rustix::io::ioctl_fionread(&stream).is_ok_and(|unread| unread > 0),
            )
        {
            et_cli::logging::info("missed a keepalive, reconnecting");
            reconnect_needed = true;
        }
        if reconnect_needed {
            // Drop only the live partial record. Replay retains the complete
            // frame and recovery must never resubmit its plaintext.
            connection.disconnect();
            if !recover(connection, &mut reconnect, &mut stream, terminal_enabled)? {
                return finish_remote_completion(
                    console_output,
                    pending_output,
                    pending_forward,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    forwarder,
                    None,
                    remote_exit,
                    title_tracker,
                );
            }
            continue;
        }
        let ack_due = bytes_since_ack >= et_core::keepalive::ACK_INTERVAL_BYTES
            && !remote_exit.session_ended();
        if !connection.write_pending()
            && !ack_due
            && (kept_input || (input.contains(PollFlags::IN) && !input.contains(PollFlags::NVAL)))
        {
            let read_len = if binary_stdio {
                stdin_buf.len()
            } else {
                INPUT_CHUNK
            };
            // Input kept while reconnecting predates anything still unread
            // on stdin, so it goes first, through the same path.
            let count = if kept_input {
                reconnect_input.take_into(&mut stdin_buf[..read_len])
            } else {
                match if unbuffered_fd && binary_stdio {
                    rustix::io::read(stdin.as_fd(), &mut stdin_buf[..read_len])
                        .map_err(io::Error::from)
                } else {
                    stdin.read(&mut stdin_buf[..read_len])
                } {
                    Ok(count) => count,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    Err(_) if !stdin_is_terminal => {
                        read_stdin = false;
                        input_eof_pending = binary_stdio;
                        continue;
                    }
                    Err(error) => return Err(terminal_io("reading terminal input", error)),
                }
            };
            if count == 0 {
                // `-T` ends only the remote command's input, like `ssh -T`,
                // even for Ctrl-D on a terminal. A closed pipe never ends the
                // session either.
                if binary_stdio || !stdin_is_terminal {
                    read_stdin = false;
                    input_eof_pending = binary_stdio;
                    continue;
                }
                console_output
                    .complete(ConsoleCompletion::LocalInputClosed)
                    .map_err(|error| terminal_io("stopping terminal output", error))?;
                return Ok(remote_exit.finish_code());
            }
            if !binary_stdio && interrupt_input.feed(&stdin_buf[..count]) {
                console_output
                    .interrupt()
                    .map_err(|error| terminal_io("interrupting console output", error))?;
                stale_output.interrupted(
                    rustix::io::ioctl_fionread(&stream).map_or(0, |unread| unread as usize),
                );
            }
            let payload = encoded_buffer(&stdin_buf[..count]);
            match write_owned(
                connection,
                TerminalPacketType::TerminalBuffer as u8,
                &payload,
                &mut reconnect,
                &mut stream,
                terminal_enabled,
            )? {
                OwnedWriteOutcome::Written => {
                    bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                }
                OwnedWriteOutcome::Recovered => {}
                OwnedWriteOutcome::SessionEnded => {
                    return finish_remote_completion(
                        console_output,
                        pending_output,
                        pending_forward,
                        terminal_enabled,
                        binary_stdio,
                        terminal_modes,
                        forwarder,
                        None,
                        remote_exit,
                        title_tracker,
                    );
                }
            }
        }
        // IN|HUP still owns unread pipe bytes, possibly more than one input
        // chunk. Drain those on later turns, servicing pending writes first.
        // Also stop polling on NVAL so an invalid/closed stdin never spins.
        match classify_stdin_poll_status(input, stdin_is_terminal, binary_stdio) {
            StdinPollAction::KeepPolling => {}
            StdinPollAction::CloseSession => {
                finish_pending_recovering(
                    connection,
                    &mut reconnect,
                    &mut stream,
                    terminal_enabled,
                )?;
                console_output
                    .complete(ConsoleCompletion::LocalInputClosed)
                    .map_err(|error| terminal_io("stopping terminal output", error))?;
                return Ok(remote_exit.finish_code());
            }
            StdinPollAction::DisableInput { send_eof } => {
                // Remove a closed pipe, `-T` input, or unpollable (`POLLNVAL`)
                // stdin from poll to avoid a permanent spin. Do not close the
                // remote session or abandon a replay-owned frame; output,
                // forwarding, recovery and keepalives still belong to it.
                read_stdin = false;
                input_eof_pending = send_eof;
            }
        }
        let now = Instant::now();
        // Acknowledge by volume as well as probe on the idle deadline,
        // including under continuous inbound: the server trims its replay
        // backup on the payload and its echo trims ours.
        let probe = keepalive_probe_due(&keepalive, now, pending_output.is_some());
        let volume = !remote_exit.session_ended()
            && bytes_since_ack >= et_core::keepalive::ACK_INTERVAL_BYTES;
        if !connection.write_pending() && (probe || volume) {
            bytes_since_ack = 0;
            // The payload acknowledges everything read so far when that is
            // news to the server, so it can trim its replay backup; legacy
            // servers get upstream's empty keep-alive.
            let ack = connection.next_keepalive_ack(et_core::keepalive::AckSide::Initiator, volume);
            if matches!(
                write_owned(
                    connection,
                    TerminalPacketType::KeepAlive as u8,
                    et_core::keepalive::ack_bytes(&ack),
                    &mut reconnect,
                    &mut stream,
                    terminal_enabled,
                )?,
                OwnedWriteOutcome::SessionEnded
            ) {
                return finish_remote_completion(
                    console_output,
                    pending_output,
                    pending_forward,
                    terminal_enabled,
                    binary_stdio,
                    terminal_modes,
                    forwarder,
                    None,
                    remote_exit,
                    title_tracker,
                );
            }
            if probe {
                keepalive.probe_sent(Instant::now());
            }
        }
        if producers_polled {
            local_turn = false;
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StdinPollAction {
    KeepPolling,
    DisableInput { send_eof: bool },
    CloseSession,
}

/// Classify non-readable stdin poll status (`HUP` / `ERR` / `NVAL`).
///
/// `POLLNVAL` on a terminal stdin (such as macOS `/dev/tty` when stdout is not
/// a readable TTY, EternalTerminal #947) and `-T` (`binary_stdio`) must stop
/// polling stdin rather than terminating the session early and dropping remote
/// output. Real terminal hangup/error in interactive PTY mode still closes the
/// session.
#[cfg(unix)]
fn classify_stdin_poll_status(
    revents: PollFlags,
    stdin_is_terminal: bool,
    binary_stdio: bool,
) -> StdinPollAction {
    if revents.contains(PollFlags::IN)
        || !revents.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
    {
        return StdinPollAction::KeepPolling;
    }
    if !binary_stdio && stdin_is_terminal && !revents.contains(PollFlags::NVAL) {
        StdinPollAction::CloseSession
    } else {
        StdinPollAction::DisableInput {
            send_eof: binary_stdio,
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
fn enqueue_forwarding(
    forwarder: &Forwarder,
    pending: &mut VecDeque<et_core::packet::Packet>,
    packet: et_core::packet::Packet,
) -> Result<(), ClientError> {
    if pending.is_empty() {
        if let Some(packet) = forwarder
            .try_receive(packet)
            .map_err(|error| terminal_text(error.to_string()))?
        {
            pending.push_back(packet);
        }
    } else {
        debug_assert!(pending.len() < FORWARD_BACKLOG_CAPACITY);
        pending.push_back(packet);
    }
    Ok(())
}

/// poll() is never auto-restarted by SA_RESTART, so any signal delivered to
/// this thread (e.g. SIGWINCH from a window resize, SIGCONT after job control)
/// interrupts it with EINTR. On Darwin a 100ms cap also lets the nonblocking
/// read detect closed sockets when the expected readiness bit is omitted;
/// elsewhere an idle session sleeps until its next deadline.
#[cfg(unix)]
fn poll_until_ready(
    descriptors: &mut [PollFd<'_>],
    deadline: Instant,
    pending_forward: bool,
) -> Result<(), ClientError> {
    loop {
        // Cap at 10ms while a forwarding packet is held so the retry runs even
        // when nothing else becomes ready.
        let poll_cap = if pending_forward {
            Some(Duration::from_millis(10))
        } else if cfg!(target_os = "macos") {
            Some(Duration::from_millis(100))
        } else {
            None
        };
        let poll_deadline = poll_cap.map_or(deadline, |cap| deadline.min(Instant::now() + cap));
        let timeout = Timespec::try_from(poll_deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| terminal_text("keepalive deadline exceeds poll range"))?;
        match poll(descriptors, Some(&timeout)) {
            Ok(_) => return Ok(()),
            Err(error) if error == rustix::io::Errno::INTR => {}
            Err(error) => {
                return Err(terminal_io(
                    "polling terminal streams",
                    io::Error::from(error),
                ));
            }
        }
    }
}

#[cfg(unix)]
fn flush_forwarding(
    forwarder: &Forwarder,
    pending: &mut VecDeque<et_core::packet::Packet>,
) -> Result<(), ClientError> {
    forwarder
        .try_receive_queue(pending)
        .map_err(|error| terminal_text(error.to_string()))
}

#[cfg(unix)]
fn network_poll_flags(output_pending: bool, forwarding_backlog_full: bool) -> PollFlags {
    let mut flags = PollFlags::HUP | PollFlags::ERR;
    if !output_pending && !forwarding_backlog_full {
        flags |= PollFlags::IN;
    }
    flags
}

/// Whether a keep-alive probe goes out now. Held console output also holds
/// transport reads, so an outstanding probe's echo cannot arrive; probe
/// again each time its reply deadline passes while output is held. The
/// server keeps a frame stuck on our closed window only while we keep
/// talking (`et_net::connection::FLOW_CONTROL_PEER_SILENCE`), so a console
/// paused for longer no longer costs a reconnect. The dead-link verdict
/// still needs reads, as before.
/// Whether an unanswered keep-alive probe means the link is dead.
///
/// Upstream `TerminalClient::run` reconnects when a probe is still
/// unanswered at the next keep-alive deadline. Held console output stops
/// transport reads, so it never yields a verdict; but a probe's deadline
/// that passed while output was held is also no verdict once output
/// resumes, since this side has not read since. Server data that already
/// waits unread (in the socket or the reader) proves the peer kept sending,
/// so the verdict also waits until it has been read: a terminal paused for
/// longer than the reply window used to reconnect, and the recovery then
/// timed out behind the still-paused console.
#[cfg(unix)]
fn keepalive_verdict(
    keepalive: &crate::keepalive_clock::KeepaliveClock,
    now: Instant,
    reading: bool,
    peer_data_waiting: bool,
) -> bool {
    !peer_data_waiting && keepalive.dead(now, reading)
}

#[cfg(unix)]
fn keepalive_probe_due(
    keepalive: &crate::keepalive_clock::KeepaliveClock,
    now: Instant,
    output_held: bool,
) -> bool {
    keepalive.probe_due(now) || (output_held && keepalive.dead(now, true))
}

#[cfg(unix)]
fn check_live_console(
    output: &crate::client_output::ConsoleOutput,
    remote_exit: &crate::client_terminal::RemoteExit,
) -> Result<(), ClientError> {
    match output.check_error() {
        Ok(()) => Ok(()),
        Err(error)
            if remote_exit.ready() && crate::client_terminal::console_pipe_closed(&error) =>
        {
            Ok(())
        }
        Err(error) => Err(terminal_io("writing terminal output", error)),
    }
}

#[cfg(unix)]
fn command_status_drained(
    remote_exit: &crate::client_terminal::RemoteExit,
    output: &crate::client_output::ConsoleOutput,
    pending_output: &Option<et_core::packet::Packet>,
) -> Result<bool, ClientError> {
    if !remote_exit.ready() || pending_output.is_some() {
        return Ok(false);
    }
    let pending = output
        .has_pending_data()
        .map_err(|error| terminal_io("checking console output", error))?;
    Ok(!pending)
}

#[cfg(unix)]
fn finish_console_drain(
    result: io::Result<()>,
    remote_exit: &crate::client_terminal::RemoteExit,
    operation: &str,
) -> Result<i32, ClientError> {
    match result {
        Ok(()) => Ok(remote_exit.finish_code()),
        Err(error)
            if remote_exit.ready() && crate::client_terminal::console_pipe_closed(&error) =>
        {
            Ok(remote_exit.finish_code())
        }
        Err(error) => Err(terminal_io(operation, error)),
    }
}

/// Zero-copy routing of an inbound server packet slice. Returns `Ok(Some(cursor_report))`
/// when displayed or `Ok(None)` when the bounded console queue is full.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn route_server_slice(
    header: u8,
    payload: &[u8],
    terminal_enabled: bool,
    binary_stdio: bool,
    terminal_modes: &mut TerminalModeState,
    output: &crate::client_output::ConsoleOutput,
    remote_exit: &crate::client_terminal::RemoteExit,
    mut title_tracker: Option<&mut crate::session_store::TitleTracker>,
) -> Result<Option<bool>, ClientError> {
    if header == TerminalPacketType::TerminalExitStatus as u8 {
        crate::client_terminal::note_exit_status_payload(remote_exit, header, payload);
        return Ok(Some(false));
    }
    if terminal_enabled || header == TerminalPacketType::KeepAlive as u8 {
        let outcome =
            crate::client_terminal::display_slice_with(header, payload, |bytes, is_stderr| {
                if binary_stdio || is_stderr {
                    return crate::client_terminal::write_binary_stdio(is_stderr, bytes);
                }
                let admitted = output
                    .try_write(bytes, terminal_modes)
                    .map_err(|error| terminal_io("writing terminal output", error))?;
                if admitted {
                    if let Some(tracker) = title_tracker.as_deref_mut() {
                        tracker.observe(bytes);
                    }
                }
                Ok(admitted)
            })?;
        return Ok(outcome.map(|cursor_report| !binary_stdio && cursor_report));
    }
    if header == TerminalPacketType::TerminalBuffer as u8 {
        return Ok(Some(false));
    }
    Err(ClientError::MalformedServerPacket(
        "server sent an unsupported no-terminal packet".to_owned(),
    ))
}

/// Returns `true` when a cursor position report must be sent back.
#[cfg(unix)]
fn route_server_packet(
    packet: et_core::packet::Packet,
    terminal_enabled: bool,
    binary_stdio: bool,
    terminal_modes: &mut TerminalModeState,
    output: &crate::client_output::ConsoleOutput,
    remote_exit: &crate::client_terminal::RemoteExit,
    title_tracker: Option<&mut crate::session_store::TitleTracker>,
) -> Result<DisplayOutcome, ClientError> {
    match route_server_slice(
        packet.header(),
        packet.payload(),
        terminal_enabled,
        binary_stdio,
        terminal_modes,
        output,
        remote_exit,
        title_tracker,
    )? {
        Some(cursor_report) => Ok(DisplayOutcome::Displayed { cursor_report }),
        None => Ok(DisplayOutcome::Pending(packet)),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn finish_remote_completion(
    mut output: crate::client_output::ConsoleOutput,
    pending_output: Option<et_core::packet::Packet>,
    mut pending_forward: VecDeque<et_core::packet::Packet>,
    terminal_enabled: bool,
    binary_stdio: bool,
    terminal_modes: &mut TerminalModeState,
    forwarder: &mut Forwarder,
    current_outbound: Option<et_core::packet::Packet>,
    remote_exit: &crate::client_terminal::RemoteExit,
    mut title_tracker: Option<&mut crate::session_store::TitleTracker>,
) -> Result<i32, ClientError> {
    let mut retained = RetainedCompletion::new(pending_output, pending_forward.pop_front());
    let mut output_progress = output
        .worker_progress()
        .map_err(|error| terminal_io("tracking retained terminal output", error))?;
    let mut output_deadline = Instant::now() + GRACEFUL_DRAIN_STALL_TIMEOUT;
    loop {
        match output.check_error() {
            Ok(()) => {}
            Err(error)
                if remote_exit.ready() && crate::client_terminal::console_pipe_closed(&error) => {}
            Err(error) => {
                return Err(terminal_io("writing retained terminal output", error));
            }
        }
        if retained.advance(
            |packet| match route_server_packet(
                packet,
                terminal_enabled,
                binary_stdio,
                terminal_modes,
                &output,
                remote_exit,
                title_tracker.as_deref_mut(),
            )? {
                DisplayOutcome::Displayed { .. } => Ok(None),
                DisplayOutcome::Pending(packet) => Ok(Some(packet)),
            },
            |packet| {
                forwarder
                    .try_receive(packet)
                    .map_err(|error| terminal_text(error.to_string()))
            },
        )? {
            forwarder.flush_receive();
            if let Some(packet) = pending_forward.pop_front() {
                retained = RetainedCompletion::new(None, Some(packet));
                continue;
            }
            let abandoned = forwarder
                .shutdown_hard()
                .map_err(|error| terminal_text(error.to_string()))?;
            classify_forward_completion(current_outbound, abandoned)?;
            return finish_console_drain(
                output.complete(ConsoleCompletion::RemoteSessionEnded),
                remote_exit,
                "draining terminal output",
            );
        }
        if retained.terminal_pending() {
            let progress = output
                .worker_progress()
                .map_err(|error| terminal_io("tracking retained terminal output", error))?;
            if progress != output_progress {
                output_progress = progress;
                output_deadline = Instant::now() + GRACEFUL_DRAIN_STALL_TIMEOUT;
            } else if Instant::now() >= output_deadline {
                let abandoned = forwarder
                    .shutdown_hard()
                    .map_err(|error| terminal_text(error.to_string()))?;
                classify_forward_completion(current_outbound, abandoned)?;
                return finish_console_drain(
                    output.finish_gracefully_after_stall(),
                    remote_exit,
                    "cancelling stalled terminal output",
                );
            }
        }
        while let Some(packet) = forwarder
            .try_outbound()
            .map_err(|error| terminal_text(error.to_string()))?
        {
            if et_net::forward::is_benign_teardown_packet(&packet) {
                continue;
            }
            let abandoned = forwarder
                .shutdown_hard()
                .map_err(|error| terminal_text(error.to_string()))?;
            classify_forward_completion(Some(packet), abandoned)?;
        }

        let (output_ready, output_status) = {
            let mut descriptors = Vec::with_capacity(3);
            if let Some(fw) = forwarder.wake_if_threaded() {
                descriptors.push(PollFd::new(fw, PollFlags::IN | PollFlags::HUP));
            }
            let console_start = descriptors.len();
            output
                .poll_descriptors_with(|fd| descriptors.push(fd))
                .map_err(|error| terminal_io("checking console output", error))?;
            let timeout = Timespec::try_from(Duration::from_millis(100))
                .map_err(|_| terminal_text("completion wait exceeds poll range"))?;
            match poll(&mut descriptors, Some(&timeout)) {
                Ok(_) => {}
                Err(error) if error == rustix::io::Errno::INTR => continue,
                Err(error) => {
                    return Err(terminal_io(
                        "waiting to drain retained session packets",
                        io::Error::from(error),
                    ));
                }
            }
            let revents = |index: usize| {
                descriptors
                    .get(index)
                    .map(PollFd::revents)
                    .unwrap_or(PollFlags::empty())
            };
            (revents(console_start), revents(console_start + 1))
        };
        if !output_ready.is_empty() {
            output
                .service_ready()
                .map_err(|error| terminal_io("servicing console output", error))?;
        }
        if output_status.intersects(PollFlags::IN | PollFlags::HUP) {
            output
                .drain_status_wake()
                .map_err(|error| terminal_io("draining console status wakeup", error))?;
        }
    }
}

/// Sends `count` confirmed cursor reports, or counts them while a frame is
/// pending. Returns `true` when the session ended.
#[cfg(unix)]
fn send_cursor_reports<F>(
    count: usize,
    connection: &mut Connection,
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
    send_terminal_size: bool,
    pending_cursor_reports: &mut usize,
) -> Result<bool, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    for _ in 0..count {
        if connection.write_pending() {
            *pending_cursor_reports += 1;
        } else if matches!(
            write_cursor_report(connection, reconnect, stream, send_terminal_size)?,
            OwnedWriteOutcome::SessionEnded
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn write_cursor_report<F>(
    connection: &mut Connection,
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
    send_terminal_size: bool,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let payload = encoded_buffer(crate::client_terminal::CURSOR_REPORT_REPLY);
    write_owned(
        connection,
        TerminalPacketType::TerminalBuffer as u8,
        &payload,
        reconnect,
        stream,
        send_terminal_size,
    )
}

#[cfg(unix)]
fn write_terminal_size<F>(
    connection: &mut Connection,
    payload: &[u8],
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let outcome = write_owned_with_policy(
        connection,
        TerminalPacketType::TerminalInfo as u8,
        payload,
        OwnedWritePolicy::ReplaceableTerminalSize,
        Connection::start_write_packet_owned,
        |connection, _| recover_transport(connection, reconnect, true),
    )?;
    if matches!(outcome, OwnedWriteOutcome::Recovered) {
        *stream = connection.try_clone_stream().map_err(terminal_error)?;
    }
    Ok(outcome)
}

#[cfg(unix)]
fn write_owned<F>(
    connection: &mut Connection,
    header: u8,
    payload: &[u8],
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
    send_terminal_size: bool,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let outcome = write_owned_recovering_with(
        connection,
        header,
        payload,
        reconnect,
        send_terminal_size,
        if header == TerminalPacketType::PortForwardData as u8
            || header == TerminalPacketType::TerminalBuffer as u8
            || header == TerminalPacketType::KeepAlive as u8
        {
            Connection::start_write_packet_owned_unprobed
        } else {
            Connection::start_write_packet_owned
        },
    )?;
    if matches!(outcome, OwnedWriteOutcome::Recovered) {
        *stream = connection.try_clone_stream().map_err(terminal_error)?;
    }
    Ok(outcome)
}

#[cfg(unix)]
fn finish_pending_recovering<F>(
    connection: &mut Connection,
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
    send_terminal_size: bool,
) -> Result<bool, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    match connection.finish_pending_write() {
        Ok(()) => Ok(true),
        Err(error) => {
            let error = error.into_inner();
            if !connection_ended(&error) {
                return Err(terminal_error(error));
            }
            recover(connection, reconnect, stream, send_terminal_size)
        }
    }
}

#[cfg(unix)]
fn recover<F>(
    connection: &mut Connection,
    reconnect: &mut F,
    stream: &mut std::net::TcpStream,
    send_terminal_size: bool,
) -> Result<bool, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    if !recover_transport(connection, reconnect, send_terminal_size)? {
        return Ok(false);
    }
    *stream = connection.try_clone_stream().map_err(terminal_error)?;
    Ok(true)
}

#[cfg(unix)]
fn drain(wake: &mut UnixStream) -> Result<(), ClientError> {
    let mut buffer = [0u8; 64];
    loop {
        match wake.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(terminal_io("draining resize wakeup", error)),
        }
    }
}

#[cfg(test)]
#[path = "client_terminal_loop_tests.rs"]
mod tests;
