use std::io::{self, IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size};
use et_core::backed_reader::ReadError;
use et_core::proto::{TerminalBuffer, TerminalExitStatus, TerminalInfo, TerminalPacketType};
use et_net::connection::{ConnError, Connection, WritePacketError};
use et_net::forward::Forwarder;
use prost::Message;
#[cfg(unix)]
use signal_hook::consts::SIGWINCH;

use crate::error::ClientError;
use crate::initial_connect::ReconnectOutcome;

#[cfg(any(windows, test))]
#[path = "client_console_mode.rs"]
mod console_mode;

/// Line grammar of the shell on the far side of the session.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum RemoteLines {
    /// POSIX shell: `<cmd>; exit\n`.
    #[default]
    Posix,
    /// `cmd.exe`: commands are separated with `&` and lines end with CRLF.
    Cmd,
    /// PowerShell: `;` separator, CRLF line ending.
    Powershell,
}

impl From<et_cli::client::RemoteShellKind> for RemoteLines {
    fn from(kind: et_cli::client::RemoteShellKind) -> Self {
        match kind {
            et_cli::client::RemoteShellKind::Posix => Self::Posix,
            et_cli::client::RemoteShellKind::Cmd => Self::Cmd,
            et_cli::client::RemoteShellKind::Powershell => Self::Powershell,
        }
    }
}

/// Everything the terminal loop needs besides the connection itself.
pub struct TerminalOptions<'a> {
    pub command: Option<&'a str>,
    pub no_exit: bool,
    pub keepalive: u32,
    pub flow_control: et_cli::client::FlowControlMode,
    pub terminal_enabled: bool,
    pub lines: RemoteLines,
    pub connection_name: &'a str,
    pub close_on_hangup: bool,
    /// `et -T`: binary stdio, no pty, no shell-injected command.
    pub no_pty: bool,
    /// `et -W`: stdio is owned by the forwarder, not the console.
    pub stdio_forward: bool,
    /// Input the reconnect wait read while the link was down. The Unix loop
    /// sends it after recovery, ahead of newer stdin.
    pub reconnect_input: &'a ReconnectInput,
    /// Persisted saved-session identity for OSC 0/2 window-title updates.
    pub session: Option<crate::session_store::SessionRef<'a>>,
}

/// Terminal input read while waiting between reconnect attempts, kept in
/// order until the recovered session can send it (upstream queues the same
/// input in its `BackedWriter`). The reconnect wait and the terminal loop
/// share one thread, so the buffer is never borrowed across them.
#[derive(Default)]
#[cfg_attr(windows, allow(dead_code))]
pub struct ReconnectInput(std::cell::RefCell<Vec<u8>>);

#[cfg(unix)]
impl ReconnectInput {
    pub(crate) fn keep(&self, bytes: &[u8]) {
        self.0.borrow_mut().extend_from_slice(bytes);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }

    /// Move the oldest kept bytes into `out`; returns how many were moved.
    pub(crate) fn take_into(&self, out: &mut [u8]) -> usize {
        let mut kept = self.0.borrow_mut();
        let count = kept.len().min(out.len());
        out[..count].copy_from_slice(&kept[..count]);
        kept.drain(..count);
        count
    }
}

/// Whether a finished command's remote status should become the process code.
///
/// Interactive sessions, `--no-exit`, and `et -W` stay at 0.
pub(crate) fn wants_remote_exit_status(command: Option<&str>, no_exit: bool, stdio: bool) -> bool {
    command.is_some() && !no_exit && !stdio
}

/// Exit status carried by `TERMINAL_EXIT_STATUS`, when this session wants it.
pub(crate) struct RemoteExit {
    want: bool,
    code: Mutex<Option<i32>>,
    /// The remote shell reported `TERMINAL_EXIT_STATUS`. Interactive sessions
    /// keep exit code 0, but the named-session file must still be dropped.
    ended: std::sync::atomic::AtomicBool,
}

impl RemoteExit {
    pub(crate) fn new(want: bool) -> Self {
        Self {
            want,
            code: Mutex::new(None),
            ended: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn record(&self, code: i32) {
        if !self.want {
            return;
        }
        if let Ok(mut slot) = self.code.lock() {
            if slot.is_none() {
                *slot = Some(code);
            }
        }
    }

    pub(crate) fn mark_ended(&self) {
        self.ended.store(true, std::sync::atomic::Ordering::Release);
    }

    /// The remote shell has exited. Command sessions also expose that through
    /// [`Self::ready`] once a status code is stored.
    pub(crate) fn session_ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::Acquire)
    }

    /// A command session has received its status.
    pub(crate) fn ready(&self) -> bool {
        self.want && self.code.lock().map(|slot| slot.is_some()).unwrap_or(false)
    }

    pub(crate) fn finish_code(&self) -> i32 {
        self.code.lock().ok().and_then(|slot| *slot).unwrap_or(0)
    }
}

#[cfg(windows)]
pub(crate) fn note_exit_status(remote_exit: &RemoteExit, packet: &et_core::packet::Packet) {
    note_exit_status_payload(remote_exit, packet.header(), packet.payload());
}

pub(crate) fn note_exit_status_payload(remote_exit: &RemoteExit, header: u8, payload: &[u8]) {
    if header != TerminalPacketType::TerminalExitStatus as u8 {
        return;
    }
    let Ok(message) = TerminalExitStatus::decode(payload) else {
        return;
    };
    remote_exit.mark_ended();
    if let Some(code) = message.exitcode {
        remote_exit.record(code);
    }
}

/// Result of a finished client terminal loop.
pub struct TerminalFinish {
    pub code: i32,
    /// The remote shell exited, or the server no longer has this client.
    pub remote_ended: bool,
}

pub(crate) fn console_pipe_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

pub fn run<F>(
    mut connection: Connection,
    options: TerminalOptions<'_>,
    mut forwarder: Forwarder,
    mut reconnect: F,
) -> Result<TerminalFinish, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let TerminalOptions {
        command,
        no_exit,
        keepalive,
        flow_control,
        terminal_enabled,
        lines,
        connection_name,
        close_on_hangup,
        no_pty,
        stdio_forward,
        reconnect_input,
        session,
    } = options;
    let mut title_tracker =
        session.map(|entry| crate::session_store::TitleTracker::new(entry.name, entry.id));
    let remote_exit = RemoteExit::new(wants_remote_exit_status(command, no_exit, stdio_forward));
    let reconnect_ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reconnect_flag = std::sync::Arc::clone(&reconnect_ended);
    let mut reconnect = move |connection: &mut Connection| {
        let outcome = reconnect(connection)?;
        if matches!(outcome, ReconnectOutcome::SessionEnded) {
            reconnect_flag.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(outcome)
    };
    let hangup = if close_on_hangup {
        crate::client_hangup::HangupClose::install()
            .map_err(|error| terminal_io("installing hangup close handler", error))?
    } else {
        crate::client_hangup::HangupClose::disabled()
    };
    let raw_mode = if terminal_enabled && !no_pty {
        RawMode::enter()?
    } else {
        RawMode {
            enabled: false,
            reset: TerminalReset::LeaveAlternate,
            #[cfg(windows)]
            output: None,
        }
    };
    let close_message = (raw_mode.enabled && command.is_none()).then_some(connection_name);
    let mut terminal_modes = TerminalModeState::default();
    // The network can disappear immediately after the initial handshake (a
    // laptop waking up is particularly prone to this).  These writes are
    // replay-buffered by `Connection`. Retry plaintext only when admission
    // failed before replay ownership; after admission, recover and let the
    // buffered packet replay instead of duplicating a `--command`.
    if terminal_enabled && !no_pty {
        if let Some(initial_size) = terminal_size_payload() {
            if matches!(
                write_terminal_size_recovering(&mut connection, &initial_size, &mut reconnect)?,
                OwnedWriteOutcome::SessionEnded
            ) {
                return finished(
                    raw_mode.finish(Ok(0), close_message, terminal_modes.alternate_screen()),
                    &remote_exit,
                    &reconnect_ended,
                );
            }
        }
    }
    // `-T` carries the command in InitialPayload. Typing it into a shell
    // would inject `; exit` and would not be the raw pipe channel.
    if terminal_enabled && !no_pty {
        if let Some(command) = command {
            let initial_command = command_payload(command, no_exit, lines)?;
            if matches!(
                write_owned_recovering(
                    &mut connection,
                    TerminalPacketType::TerminalBuffer as u8,
                    &initial_command,
                    &mut reconnect,
                    terminal_enabled,
                )?,
                OwnedWriteOutcome::SessionEnded
            ) {
                return finished(
                    raw_mode.finish(Ok(0), close_message, terminal_modes.alternate_screen()),
                    &remote_exit,
                    &reconnect_ended,
                );
            }
        }
    }
    let read_stdin = if no_pty {
        terminal_enabled
    } else {
        terminal_enabled && (command.is_none() || io::stdin().is_terminal())
    };
    // With `--command` (or without a real console) nothing will answer a
    // ConPTY cursor-position request, so the client answers it itself.
    // Raw pipe sessions are binary and must not answer cursor reports.
    let auto_cursor_report =
        !no_pty && (command.is_some() || !io::stdout().is_terminal() || !io::stdin().is_terminal());

    // Unix reacts to SIGWINCH and polls stdin, the socket, and the forwarder
    // together. Windows has no SIGWINCH and cannot select() a console handle,
    // so resize arrives as a console event inside the Windows loop.
    #[cfg(unix)]
    let result = {
        let (mut wake_reader, wake_writer) =
            UnixStream::pair().map_err(|error| terminal_io("creating resize wakeup", error))?;
        wake_reader
            .set_nonblocking(true)
            .map_err(|error| terminal_io("configuring resize wakeup", error))?;
        // The handler itself sends one byte (MSG_DONTWAIT) to the session
        // loop's resize wakeup, so no thread waits on the signal.
        let resize_signal = signal_hook::low_level::pipe::register(SIGWINCH, wake_writer)
            .map_err(|error| terminal_io("installing resize signal handler", error))?;
        let result = crate::client_terminal_loop::pump(
            &mut connection,
            &mut wake_reader,
            crate::client_terminal_loop::PumpOptions {
                read_stdin,
                keepalive_seconds: keepalive,
                flow_control,
                terminal_enabled,
                auto_cursor_report,
                binary_stdio: no_pty,
                terminal_modes: &mut terminal_modes,
                hangup: &hangup,
                remote_exit: &remote_exit,
                stdio_forward,
                title_tracker: title_tracker.as_mut(),
            },
            &mut forwarder,
            reconnect,
            reconnect_input,
        );
        signal_hook::low_level::unregister(resize_signal);
        result
    };
    #[cfg(windows)]
    let result = crate::client_terminal_windows::pump(
        &mut connection,
        crate::client_terminal_loop::PumpOptions {
            read_stdin,
            keepalive_seconds: keepalive,
            flow_control,
            terminal_enabled,
            auto_cursor_report,
            binary_stdio: no_pty,
            terminal_modes: &mut terminal_modes,
            hangup: &hangup,
            remote_exit: &remote_exit,
            stdio_forward,
            title_tracker: title_tracker.as_mut(),
        },
        &mut forwarder,
        reconnect,
    );
    if let Some(tracker) = title_tracker.as_mut() {
        tracker.flush();
    }
    // Windows' reconnect wait leaves console input queued; nothing is kept.
    #[cfg(windows)]
    let _ = reconnect_input;
    finished(
        raw_mode.finish(result, close_message, terminal_modes.alternate_screen()),
        &remote_exit,
        &reconnect_ended,
    )
}

fn finished(
    result: Result<i32, ClientError>,
    remote_exit: &RemoteExit,
    reconnect_ended: &std::sync::atomic::AtomicBool,
) -> Result<TerminalFinish, ClientError> {
    let code = result?;
    Ok(TerminalFinish {
        code,
        remote_ended: remote_exit.session_ended()
            || reconnect_ended.load(std::sync::atomic::Ordering::Acquire),
    })
}

/// Device Status Report request (`ESC [ 6 n`).
const CURSOR_REPORT_REQUEST: &[u8] = b"\x1b[6n";
/// Minimal reply: cursor at row 1, column 1.
pub(crate) const CURSOR_REPORT_REPLY: &[u8] = b"\x1b[1;1R";

/// Write one server packet to the console.
///
/// Returns `true` when the remote asked for a cursor position report. ConPTY
/// emits that request on startup and waits for the answer, which an interactive
/// terminal emulator provides. Non-interactive sessions have no emulator to
/// answer, so the caller replies on their behalf (see `auto_cursor_report`).
pub(crate) enum DisplayOutcome {
    Displayed { cursor_report: bool },
    Pending(et_core::packet::Packet),
}

pub(crate) struct RetainedCompletion {
    terminal: Option<et_core::packet::Packet>,
    forwarding: Option<et_core::packet::Packet>,
}

pub(crate) fn classify_forward_completion(
    current_outbound: Option<et_core::packet::Packet>,
    abandoned: bool,
) -> Result<(), ClientError> {
    let has_undeliverable_outbound = current_outbound
        .as_ref()
        .is_some_and(|packet| !et_net::forward::is_benign_teardown_packet(packet));
    if has_undeliverable_outbound || abandoned {
        return Err(terminal_text(
            "remote session ended with undeliverable outbound forwarding data",
        ));
    }
    Ok(())
}

impl RetainedCompletion {
    pub(crate) fn new(
        terminal: Option<et_core::packet::Packet>,
        forwarding: Option<et_core::packet::Packet>,
    ) -> Self {
        Self {
            terminal,
            forwarding,
        }
    }

    pub(crate) fn advance<T, F>(
        &mut self,
        mut admit_terminal: T,
        mut admit_forwarding: F,
    ) -> Result<bool, ClientError>
    where
        T: FnMut(et_core::packet::Packet) -> Result<Option<et_core::packet::Packet>, ClientError>,
        F: FnMut(et_core::packet::Packet) -> Result<Option<et_core::packet::Packet>, ClientError>,
    {
        if let Some(packet) = self.forwarding.take() {
            self.forwarding = admit_forwarding(packet)?;
        }
        if let Some(packet) = self.terminal.take() {
            self.terminal = admit_terminal(packet)?;
        }
        Ok(self.forwarding.is_none() && self.terminal.is_none())
    }

    pub(crate) fn terminal_pending(&self) -> bool {
        self.terminal.is_some()
    }
}

pub(crate) fn display_slice_with<F>(
    header: u8,
    payload: &[u8],
    mut output: F,
) -> Result<Option<bool>, ClientError>
where
    F: FnMut(&[u8], bool) -> Result<bool, ClientError>,
{
    match header {
        value if value == TerminalPacketType::TerminalBuffer as u8 => {
            if let Some((bytes, is_stderr)) = et_core::packet::decode_terminal_buffer(payload) {
                if !output(bytes, is_stderr)? {
                    return Ok(None);
                }
                return Ok(Some(!is_stderr && contains_cursor_report_request(bytes)));
            }
            let message = match TerminalBuffer::decode(payload) {
                Ok(message) => message,
                Err(error) => {
                    return Err(ClientError::MalformedServerPacket(format!(
                        "malformed terminal output: {error}"
                    )));
                }
            };
            let bytes = message
                .buffer
                .ok_or_else(|| terminal_text("terminal output is missing bytes"))?;
            let is_stderr = message.is_stderr.unwrap_or(false);
            if !output(&bytes, is_stderr)? {
                return Ok(None);
            }
            Ok(Some(!is_stderr && contains_cursor_report_request(&bytes)))
        }
        value if value == TerminalPacketType::KeepAlive as u8 => Ok(Some(false)),
        value if value == TerminalPacketType::TerminalExitStatus as u8 => Ok(Some(false)),
        header => Err(ClientError::MalformedServerPacket(format!(
            "unsupported server packet type {header}"
        ))),
    }
}

#[cfg(windows)]
pub(crate) fn display_packet_with<F>(
    packet: et_core::packet::Packet,
    output: F,
) -> Result<DisplayOutcome, ClientError>
where
    F: FnMut(&[u8], bool) -> Result<bool, ClientError>,
{
    match display_slice_with(packet.header(), packet.payload(), output)? {
        Some(cursor_report) => Ok(DisplayOutcome::Displayed { cursor_report }),
        None => Ok(DisplayOutcome::Pending(packet)),
    }
}

pub(crate) fn contains_cursor_report_request(bytes: &[u8]) -> bool {
    static FINDER: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
        std::sync::LazyLock::new(|| memchr::memmem::Finder::new(CURSOR_REPORT_REQUEST));
    // Plain output has no escape at all, which one byte scan settles.
    memchr::memchr(b'\x1b', bytes).is_some_and(|start| FINDER.find(&bytes[start..]).is_some())
}

fn command_payload(
    command: &str,
    no_exit: bool,
    lines: RemoteLines,
) -> Result<Vec<u8>, ClientError> {
    if command.contains('\0') || command.len() > 64 * 1024 {
        return Err(terminal_text("remote command is invalid or too large"));
    }
    // `cmd.exe` only accepts a line terminated with CRLF and separates
    // commands with `&` instead of `;`.
    let suffix = match (lines, no_exit) {
        (RemoteLines::Posix, true) => "\n",
        (RemoteLines::Posix, false) => "; exit\n",
        (RemoteLines::Cmd, true) => "\r\n",
        (RemoteLines::Cmd, false) => " & exit\r\n",
        (RemoteLines::Powershell, true) => "\r\n",
        (RemoteLines::Powershell, false) => "; exit\r\n",
    };
    let mut bytes = Vec::with_capacity(command.len() + suffix.len());
    bytes.extend_from_slice(command.as_bytes());
    bytes.extend_from_slice(suffix.as_bytes());
    Ok(encoded_buffer(&bytes))
}

pub(crate) fn encoded_buffer(bytes: &[u8]) -> Vec<u8> {
    et_core::packet::encode_terminal_buffer(bytes, false)
}

pub(crate) fn write_binary_stdio(is_stderr: bool, bytes: &[u8]) -> Result<bool, ClientError> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let write_fd = |fd: std::os::fd::BorrowedFd<'_>, mut rem: &[u8]| -> io::Result<()> {
            while !rem.is_empty() {
                match rustix::io::write(fd, rem) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => rem = &rem[n..],
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(err) => return Err(io::Error::from(err)),
                }
            }
            Ok(())
        };
        let result = if is_stderr {
            let stderr = io::stderr();
            write_fd(stderr.as_fd(), bytes)
        } else {
            let stdout = io::stdout();
            write_fd(stdout.as_fd(), bytes)
        };
        result
            .map(|()| true)
            .map_err(|error| terminal_io("writing binary stdio", error))
    }
    #[cfg(not(unix))]
    {
        let write = |output: &mut dyn Write| output.write_all(bytes).and_then(|()| output.flush());
        let result = if is_stderr {
            write(&mut io::stderr().lock())
        } else {
            write(&mut io::stdout().lock())
        };
        result
            .map(|()| true)
            .map_err(|error| terminal_io("writing binary stdio", error))
    }
}

#[cfg(test)]
pub(crate) fn send_buffer(connection: &mut Connection, bytes: &[u8]) -> Result<(), ConnError> {
    connection.write_packet(
        TerminalPacketType::TerminalBuffer as u8,
        &encoded_buffer(bytes),
    )
}

pub(crate) enum OwnedWriteOutcome {
    Written,
    Recovered,
    SessionEnded,
}

#[derive(Clone, Copy)]
pub(crate) enum OwnedWritePolicy {
    ExactPlaintext,
    ReplaceableTerminalSize,
}

pub(crate) fn write_owned_recovering<F>(
    connection: &mut Connection,
    header: u8,
    payload: &[u8],
    reconnect: &mut F,
    send_terminal_size: bool,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    write_owned_recovering_with(
        connection,
        header,
        payload,
        reconnect,
        send_terminal_size,
        |connection, header, payload| connection.write_packet_owned(header, payload),
    )
}

pub(crate) fn write_owned_recovering_with<F, W>(
    connection: &mut Connection,
    header: u8,
    payload: &[u8],
    reconnect: &mut F,
    send_terminal_size: bool,
    write: W,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
    W: FnMut(&mut Connection, u8, &[u8]) -> Result<(), WritePacketError>,
{
    write_owned_with_policy(
        connection,
        header,
        payload,
        OwnedWritePolicy::ExactPlaintext,
        write,
        |connection, _policy| recover_transport(connection, reconnect, send_terminal_size),
    )
}

pub(crate) fn write_owned_with_policy<W, R>(
    connection: &mut Connection,
    header: u8,
    payload: &[u8],
    policy: OwnedWritePolicy,
    mut write: W,
    mut recover: R,
) -> Result<OwnedWriteOutcome, ClientError>
where
    W: FnMut(&mut Connection, u8, &[u8]) -> Result<(), WritePacketError>,
    R: FnMut(&mut Connection, OwnedWritePolicy) -> Result<bool, ClientError>,
{
    let mut recovered = false;
    loop {
        match write(connection, header, payload) {
            Ok(()) => {
                return Ok(if recovered {
                    OwnedWriteOutcome::Recovered
                } else {
                    OwnedWriteOutcome::Written
                });
            }
            Err(WritePacketError::BeforeReplay(error)) if connection_ended(&error) => {
                connection.disconnect();
                if !recover(connection, policy)? {
                    return Ok(OwnedWriteOutcome::SessionEnded);
                }
                recovered = true;
                if matches!(policy, OwnedWritePolicy::ReplaceableTerminalSize) {
                    return Ok(OwnedWriteOutcome::Recovered);
                }
            }
            Err(WritePacketError::ReplayOwned(error)) if connection_ended(&error) => {
                return Ok(if recover(connection, policy)? {
                    OwnedWriteOutcome::Recovered
                } else {
                    OwnedWriteOutcome::SessionEnded
                });
            }
            Err(error) => return Err(terminal_error(error.into_inner())),
        }
    }
}

pub(crate) fn write_terminal_size_recovering<F>(
    connection: &mut Connection,
    payload: &[u8],
    reconnect: &mut F,
) -> Result<OwnedWriteOutcome, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    write_owned_with_policy(
        connection,
        TerminalPacketType::TerminalInfo as u8,
        payload,
        OwnedWritePolicy::ReplaceableTerminalSize,
        |connection, header, payload| connection.write_packet_owned(header, payload),
        |connection, _policy| recover_transport(connection, reconnect, true),
    )
}

pub(crate) fn terminal_size_payload() -> Option<Vec<u8>> {
    #[cfg(test)]
    if let Some(query) = tests::SIZE_QUERY.get() {
        return terminal_size_payload_with(true, query);
    }
    terminal_size_payload_with(io::stdout().is_terminal(), size)
}

fn terminal_size_payload_with(
    is_terminal: bool,
    query: impl FnOnce() -> io::Result<(u16, u16)>,
) -> Option<Vec<u8>> {
    if !is_terminal {
        return None;
    }
    // Upstream #803: an unavailable size is no new observation, not a zero
    // size or a session failure. Transport errors still belong to the caller.
    let (columns, rows) = query().ok()?;
    let message = TerminalInfo {
        id: None,
        row: Some(i32::from(rows)),
        column: Some(i32::from(columns)),
        width: Some(0),
        height: Some(0),
        command: None,
        commandversion: None,
    };
    Some(message.encode_to_vec())
}

/// Finish an initial client write without losing a session to a race between
/// the handshake and the first terminal packet.
///
/// `Connection` has already retained a packet whose socket write failed.
/// Recovery replays that exact packet, so this deliberately does not retry
/// `result` after reconnecting (retrying a command could execute it twice).
#[cfg(test)]
fn recover_initial_transport<F>(
    connection: &mut Connection,
    reconnect: &mut F,
    send_terminal_size: bool,
    result: Result<(), ClientError>,
) -> Result<bool, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    match result {
        Ok(()) => Ok(true),
        Err(ClientError::Transport(error)) if connection_ended(&error) => {
            recover_transport(connection, reconnect, send_terminal_size)
        }
        Err(error) => Err(error),
    }
}

/// Recover a broken live transport, including a connection that fails again
/// while its post-recovery terminal-size packet is being sent.
///
/// The latter race is common after laptop wake: Wi-Fi can become routable long
/// enough for TCP recovery and then lose the first application packet.  Keep
/// recovery inside the reconnect loop until a live terminal-size update has
/// been sent or no size can be observed. An unavailable local size does not
/// invalidate a successfully recovered transport.
pub(crate) fn recover_transport<F>(
    connection: &mut Connection,
    reconnect: &mut F,
    send_terminal_size: bool,
) -> Result<bool, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let mut replay_owns_size = false;
    loop {
        match reconnect(connection)? {
            ReconnectOutcome::SessionEnded => return Ok(false),
            ReconnectOutcome::Recovered if !send_terminal_size || replay_owns_size => {
                return Ok(true);
            }
            ReconnectOutcome::Recovered => {
                let Some(payload) = terminal_size_payload() else {
                    return Ok(true);
                };
                match connection
                    .write_packet_owned(TerminalPacketType::TerminalInfo as u8, &payload)
                {
                    Ok(()) => return Ok(true),
                    Err(WritePacketError::BeforeReplay(error)) if connection_ended(&error) => {
                        connection.disconnect();
                    }
                    Err(WritePacketError::ReplayOwned(error)) if connection_ended(&error) => {
                        replay_owns_size = true;
                    }
                    Err(error) => return Err(terminal_error(error.into_inner())),
                }
            }
        }
    }
}

/// Reset sequences for terminal modes a remote application may have enabled
/// in the local emulator. The session can end while the remote side has no
/// chance to restore them (connection lost, reconnect given up), which
/// otherwise leaves the shell prompt receiving kitty keyboard reports
/// (`CSI … u`, seen as garbage like `2618;9u`), mouse reports, or bracketed
/// paste markers as literal text. Terminals ignore sequences they do not
/// support, and every reset is a no-op when the mode is already off.
///
/// In order: pop and zero the kitty keyboard flags on the current (possibly
/// alternate) screen, leave the alternate screen, pop and zero the kitty
/// flags again on the main screen (the stacks are per-screen), disable
/// xterm modifyOtherKeys, bracketed paste, focus reporting and all mouse
/// modes, and show the cursor.
const TERMINAL_MODE_RESET: &[u8] = b"\x1b[<64u\x1b[=0;1u\x1b[?1049l\x1b[<64u\x1b[=0;1u\
\x1b[>4;0m\x1b[?2004l\x1b[?1004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?25h";

/// Cleanup when the remote byte stream left no alternate screen active.
/// Sending an unmatched alternate-screen leave would restore an unrelated
/// saved cursor in the local emulator, so only the idempotent input-mode
/// cleanup runs on the current main screen.
const GRACEFUL_TERMINAL_MODE_RESET: &[u8] = b"\x1b[<64u\x1b[=0;1u\
\x1b[>4;0m\x1b[?2004l\x1b[?1004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?25h";

#[derive(Default)]
struct TerminalModeInner {
    alternate_prefix_len: usize,
    alternate_screen: bool,
}

#[derive(Clone, Default)]
pub(crate) struct TerminalModeState(std::sync::Arc<std::sync::Mutex<TerminalModeInner>>);

impl TerminalModeState {
    pub(crate) fn observe(&self, bytes: &[u8]) {
        const PREFIX: &[u8] = b"\x1b[?1049";
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        // Bytes outside a candidate prefix never change the state: jump
        // straight to the next ESC with a SIMD scan.
        let mut rest = bytes;
        loop {
            if state.alternate_prefix_len == 0 {
                let Some(escape) = memchr::memchr(PREFIX[0], rest) else {
                    return;
                };
                rest = &rest[escape..];
            }
            let Some((&byte, tail)) = rest.split_first() else {
                return;
            };
            rest = tail;
            if state.alternate_prefix_len == PREFIX.len() {
                match byte {
                    b'h' => state.alternate_screen = true,
                    b'l' => state.alternate_screen = false,
                    _ => {}
                }
                state.alternate_prefix_len = usize::from(byte == PREFIX[0]);
            } else if byte == PREFIX[state.alternate_prefix_len] {
                state.alternate_prefix_len += 1;
            } else {
                state.alternate_prefix_len = usize::from(byte == PREFIX[0]);
            }
        }
    }

    pub(crate) fn alternate_screen(&self) -> bool {
        self.0.lock().is_ok_and(|state| state.alternate_screen)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalReset {
    LeaveAlternate,
    KeepCurrentScreen,
}

impl TerminalReset {
    const fn for_alternate_screen(alternate_screen: bool) -> Self {
        if alternate_screen {
            Self::LeaveAlternate
        } else {
            Self::KeepCurrentScreen
        }
    }

    const fn bytes(self) -> &'static [u8] {
        match self {
            Self::LeaveAlternate => TERMINAL_MODE_RESET,
            Self::KeepCurrentScreen => GRACEFUL_TERMINAL_MODE_RESET,
        }
    }
}

struct RawMode {
    enabled: bool,
    reset: TerminalReset,
    // Fields drop after RawMode::drop: VT parsing must remain active until
    // the existing reset sequences have been written and flushed.
    #[cfg(windows)]
    output: Option<console_mode::OutputMode<crossterm_winapi::ConsoleMode>>,
}

impl RawMode {
    fn enter() -> Result<Self, ClientError> {
        let enabled = io::stdin().is_terminal() && io::stdout().is_terminal();
        if enabled {
            enable_raw_mode().map_err(|error| terminal_io("enabling raw terminal mode", error))?;
        }
        let guard = Self {
            enabled,
            reset: TerminalReset::LeaveAlternate,
            #[cfg(windows)]
            output: None,
        };
        #[cfg(windows)]
        let guard = {
            let mut guard = guard;
            if enabled {
                let console = crossterm_winapi::ConsoleMode::new()
                    .map_err(|error| terminal_io("opening console output mode", error))?;
                guard.output = Some(
                    console_mode::OutputMode::enter(console, &mut io::stdout().lock())
                        .map_err(|error| terminal_io("enabling console output mode", error))?,
                );
            }
            guard
        };
        Ok(guard)
    }

    fn finish(
        mut self,
        result: Result<i32, ClientError>,
        connection_name: Option<&str>,
        alternate_screen: bool,
    ) -> Result<i32, ClientError> {
        self.reset = TerminalReset::for_alternate_screen(alternate_screen);
        drop(self);
        if result.is_ok() {
            if let Some(connection_name) = connection_name {
                let _ = writeln!(
                    io::stderr().lock(),
                    "Connection to {connection_name} closed."
                );
            }
        }
        result
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if self.enabled {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(self.reset.bytes());
            let _ = stdout.flush();
            let _ = disable_raw_mode();
        }
    }
}

/// Errors that mean the TCP transport is no longer usable and the session
/// must reconnect rather than exit.
///
/// In particular, macOS reports a stale TCP flow after sleep as `ETIMEDOUT`
/// (`io::ErrorKind::TimedOut`), not necessarily as EOF or reset.  There is no
/// actionable socket I/O failure for the terminal loop: the connection state
/// is preserved in the backed reader/writer, so every socket I/O error enters
/// recovery. A packet that fails authentication is the same class: the nonce
/// was not advanced, so recovery resends the genuine packet (upstream #890 /
/// de5dbd9). Backpressure and local-terminal errors stay fatal.
///
/// This matches upstream `Connection::read`/`write`, which closes and starts
/// its reconnect loop for both skippable and "serious" socket errors.
pub(crate) fn connection_ended(error: &ConnError) -> bool {
    matches!(
        error,
        ConnError::Io(_)
            | ConnError::Read(
                ReadError::Frame(_)
                    | ReadError::Packet(_)
                    | ReadError::Crypto(_)
                    | ReadError::Unencrypted
            )
    )
}

/// EternalTerminal #947: on macOS, `poll(2)` on `/dev/tty` stdin returns
/// `POLLNVAL` even though the terminal is readable. Fall back to `stdout`
/// when both descriptors are ttys and `stdout` is not opened write-only.
#[cfg(unix)]
pub(crate) fn should_fallback_to_stdout_tty(
    stdin_poll_nval: bool,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    stdout_flags: Option<rustix::fs::OFlags>,
) -> bool {
    stdin_poll_nval
        && stdin_is_tty
        && stdout_is_tty
        && stdout_flags.is_some_and(|flags| {
            (flags & rustix::fs::OFlags::ACCMODE) != rustix::fs::OFlags::WRONLY
        })
}

#[cfg(unix)]
pub(crate) fn probe_poll_nval(fd: impl std::os::fd::AsFd) -> bool {
    let mut probe = [rustix::event::PollFd::new(
        &fd,
        rustix::event::PollFlags::IN,
    )];
    let zero = rustix::time::Timespec::default();
    loop {
        match rustix::event::poll(&mut probe, Some(&zero)) {
            Ok(count) => {
                return count > 0 && probe[0].revents().contains(rustix::event::PollFlags::NVAL)
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return false,
        }
    }
}

#[cfg(unix)]
pub(crate) fn stdin_should_use_stdout_tty(
    stdin: impl std::os::fd::AsFd,
    stdout: impl std::os::fd::AsFd,
) -> bool {
    let stdin_nval = probe_poll_nval(&stdin);
    if !stdin_nval {
        return false;
    }
    should_fallback_to_stdout_tty(
        stdin_nval,
        rustix::termios::isatty(&stdin),
        rustix::termios::isatty(&stdout),
        rustix::fs::fcntl_getfl(&stdout).ok(),
    )
}

pub(crate) fn terminal_error(error: ConnError) -> ClientError {
    terminal_text(format!("terminal transport: {error}"))
}

pub(crate) fn terminal_io(operation: &str, error: io::Error) -> ClientError {
    terminal_text(format!("{operation}: {error}"))
}

pub(crate) fn terminal_text(message: impl Into<String>) -> ClientError {
    ClientError::Terminal(message.into())
}

#[cfg(test)]
#[path = "client_terminal_tests.rs"]
mod tests;
