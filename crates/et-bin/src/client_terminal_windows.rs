//! Windows client terminal loop.
//!
//! Upstream's Windows client (`TerminalClient.cpp`, `#ifdef WIN32`) cannot
//! `select()` a console handle, so it peeks console input records and polls the
//! socket with a 10ms `select()` timeout. This loop keeps that structure using
//! crossterm for console events (which reads the same console input records)
//! and non-blocking socket reads.
//!
//! One deliberate improvement over upstream: upstream forwards only
//! `uChar.AsciiChar` from each key-down record, which silently drops arrows,
//! Home/End, and function keys. Those keys are translated into the ANSI
//! sequences a remote shell expects instead of being discarded.

use std::collections::VecDeque;
use std::io::{self, IsTerminal};
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEventKind};
use et_core::proto::TerminalPacketType;
use et_net::connection::Connection;
use et_net::forward::{is_forward_packet, Forwarder};

use crate::client_output::{ConsoleCompletion, GRACEFUL_DRAIN_STALL_TIMEOUT};
use crate::client_terminal::{
    classify_forward_completion, connection_ended, encoded_buffer, recover_transport,
    terminal_error, terminal_io, terminal_size_payload, terminal_text, write_owned_recovering_with,
    write_owned_with_policy, DisplayOutcome, OwnedWriteOutcome, OwnedWritePolicy,
    RetainedCompletion, TerminalModeState,
};
use crate::client_terminal_loop::redirected_input;
use crate::error::ClientError;
use crate::initial_connect::ReconnectOutcome;

/// Console/socket cadence, matching upstream's 10ms `select()` timeout.
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const FORWARD_BACKLOG_CAPACITY: usize = 257;

pub fn pump<F>(
    connection: &mut Connection,
    options: crate::client_terminal_loop::PumpOptions<'_>,
    forwarder: &mut Forwarder,
    mut reconnect_transport: F,
) -> Result<i32, ClientError>
where
    F: FnMut(&mut Connection) -> Result<ReconnectOutcome, ClientError>,
{
    let crate::client_terminal_loop::PumpOptions {
        read_stdin,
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
    let console_input = read_stdin && io::stdin().is_terminal();
    let mut raw_input = if read_stdin && !console_input {
        Some(
            redirected_input(io::stdin())
                .map_err(|error| terminal_io("starting stdin reader", error))?,
        )
    } else {
        None
    };
    #[cfg(test)]
    if let Some(input) = transport_tests::take_input() {
        raw_input = Some(input);
    }
    let console_output = if stdio_forward {
        crate::client_output::ConsoleOutput::new(flow_control, Box::new(std::io::sink()))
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
    if let Ok(path) = std::env::var("ET_SSH_READY") {
        let _ = std::fs::write(path, b"ready");
    }
    let mut pending_forward = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    let mut pending_output: Option<et_core::packet::Packet> = None;
    let mut pending_cursor_reports = 0usize;
    // Alternate producer batches even when one leaves a retained frame.
    // Keep the next producer's preference across partial-write completion.
    let mut local_turn = true;
    let mut interrupt_input = et_core::output_interrupt::InterruptInput::default();
    // `-T` redirected stdin ended (EOF or an unusable handle); the empty
    // TERMINAL_BUFFER that tells the remote command waits for the transport.
    let mut input_eof_pending = false;
    let mut bytes_since_ack: usize = 0;
    let mut delivery_gate = crate::delivery_gate::DeliveryGate::default();
    loop {
        if let Some(tracker) = title_tracker.as_deref_mut() {
            tracker.tick();
        }
        #[cfg(test)]
        if connection.write_pending() {
            transport_tests::note_pending_write();
        }
        if crate::client_hangup::take_hangup_close(connection, hangup) {
            return Ok(remote_exit.finish_code());
        }
        if stdio_forward && !forwarder.stdio_bridge_open() {
            if finish_pending_recovering(connection, &mut reconnect, terminal_enabled)? {
                let outcome = write_owned_recovering_with(
                    connection,
                    TerminalPacketType::TerminalClose as u8,
                    &[],
                    &mut reconnect,
                    terminal_enabled,
                    Connection::write_packet_owned,
                )?;
                if matches!(outcome, OwnedWriteOutcome::Written) && !connection.connected() {
                    let _ = recover_transport(connection, &mut reconnect, terminal_enabled)?;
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
        if remote_exit.ready() && pending_output.is_none() {
            let pending = console_output
                .has_pending_data()
                .map_err(|error| terminal_io("checking console output", error))?;
            if !pending {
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
        match console_output.check_error() {
            Ok(()) => {}
            Err(error)
                if remote_exit.ready() && crate::client_terminal::console_pipe_closed(&error) => {}
            Err(error) => return Err(terminal_io("writing terminal output", error)),
        }
        if auto_cursor_report {
            for _ in 0..console_output
                .take_cursor_reports()
                .map_err(|error| terminal_io("reading console confirmations", error))?
            {
                if connection.write_pending() {
                    pending_cursor_reports += 1;
                } else if matches!(
                    write_cursor_report(connection, &mut reconnect, terminal_enabled)?,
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
        while pending_cursor_reports > 0 && !connection.write_pending() {
            pending_cursor_reports -= 1;
            if matches!(
                write_cursor_report(connection, &mut reconnect, terminal_enabled)?,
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
        let mut reconnect_needed = false;
        while let Some(packet) = pending_forward.pop_front() {
            if let Some(packet) = forwarder
                .try_receive(packet)
                .map_err(|error| terminal_text(error.to_string()))?
            {
                pending_forward.push_front(packet);
                break;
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
                        write_cursor_report(connection, &mut reconnect, terminal_enabled)?,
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

        // 1. Redirected bytes, or console input and resize notifications.
        // Bound each batch so a full pipe cannot starve output or forwarding.
        let mut redirected_progress = false;
        let producers_polled = !connection.write_pending()
            && local_turn
            && !delivery_gate.blocked(connection, interval);
        if producers_polled {
            if let Some(input) = raw_input.as_ref() {
                let mut disconnected = false;
                for _ in 0..64 {
                    let bytes = match input.try_recv() {
                        Ok(bytes) => bytes,
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    };
                    redirected_progress = true;
                    if !binary_stdio && interrupt_input.feed(&bytes) {
                        console_output
                            .interrupt()
                            .map_err(|error| terminal_io("interrupting console output", error))?;
                    }
                    let payload = encoded_buffer(&bytes);
                    match write_owned(
                        connection,
                        TerminalPacketType::TerminalBuffer as u8,
                        &payload,
                        &mut reconnect,
                        terminal_enabled,
                    )? {
                        OwnedWriteOutcome::Written => {
                            bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                        }
                        OwnedWriteOutcome::Recovered => reconnect_needed = false,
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
                            )
                        }
                    }
                    if connection.write_pending() {
                        break;
                    }
                }
                if disconnected {
                    raw_input = None;
                    input_eof_pending = binary_stdio;
                }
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
                terminal_enabled,
            )? {
                OwnedWriteOutcome::Written => {
                    bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                }
                OwnedWriteOutcome::Recovered => reconnect_needed = false,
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
                    )
                }
            }
        }
        if console_input && producers_polled && !connection.write_pending() {
            for _ in 0..64 {
                if !crossterm::event::poll(Duration::from_millis(0))
                    .map_err(|error| terminal_text(format!("polling console input: {error}")))?
                {
                    break;
                }
                let event = crossterm::event::read()
                    .map_err(|error| terminal_text(format!("reading console input: {error}")))?;
                match event {
                    Event::Key(key) => {
                        let bytes = key_bytes(&key);
                        if bytes.is_empty() {
                            continue;
                        }
                        if !binary_stdio && interrupt_input.feed(&bytes) {
                            console_output.interrupt().map_err(|error| {
                                terminal_io("interrupting console output", error)
                            })?;
                        }
                        let payload = encoded_buffer(&bytes);
                        match write_owned(
                            connection,
                            TerminalPacketType::TerminalBuffer as u8,
                            &payload,
                            &mut reconnect,
                            terminal_enabled,
                        )? {
                            OwnedWriteOutcome::Written => {
                                bytes_since_ack = bytes_since_ack.saturating_add(payload.len());
                            }
                            OwnedWriteOutcome::Recovered => reconnect_needed = false,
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
                        if connection.write_pending() {
                            break;
                        }
                    }
                    Event::Resize(_, _) if terminal_enabled => {
                        if let Some(payload) = terminal_size_payload() {
                            match write_terminal_size(connection, &payload, &mut reconnect)? {
                                OwnedWriteOutcome::Written => {}
                                OwnedWriteOutcome::Recovered => reconnect_needed = false,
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
                            if connection.write_pending() {
                                break;
                            }
                        }
                    }
                    // Upstream forwards neither mouse nor focus records.
                    Event::Mouse(mouse) if matches!(mouse.kind, MouseEventKind::Moved) => {}
                    _ => {}
                }
            }
        }
        if producers_polled {
            local_turn = false;
        }

        // 2. Server packets.
        for _ in 0..64 {
            if pending_forward.len() >= FORWARD_BACKLOG_CAPACITY || pending_output.is_some() {
                break;
            }
            match connection.try_read_packet() {
                Ok(Some(packet)) => {
                    keepalive.alive(Instant::now());
                    if packet.header() == TerminalPacketType::KeepAlive as u8 {
                        if let Some(ack) = et_core::keepalive::decode_ack(packet.payload()) {
                            connection.acknowledge_delivery(ack);
                        }
                    } else {
                        bytes_since_ack = bytes_since_ack.saturating_add(packet.payload().len());
                    }
                    if is_forward_packet(packet.header()) {
                        enqueue_forwarding(forwarder, &mut pending_forward, packet)?;
                    } else {
                        match route_server_packet(
                            packet,
                            terminal_enabled,
                            binary_stdio,
                            terminal_modes,
                            &console_output,
                            remote_exit,
                            title_tracker.as_deref_mut(),
                        ) {
                            Err(error @ ClientError::MalformedServerPacket(_)) => {
                                et_cli::logging::warn(error.to_string());
                                reconnect_needed = true;
                                break;
                            }
                            Err(error) => return Err(error),
                            Ok(outcome) => match outcome {
                                DisplayOutcome::Displayed { cursor_report }
                                    if cursor_report
                                        && auto_cursor_report
                                        && !console_output.is_async() =>
                                {
                                    if connection.write_pending() {
                                        pending_cursor_reports += 1;
                                    } else if matches!(
                                        write_cursor_report(
                                            connection,
                                            &mut reconnect,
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
                            },
                        }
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

        if connection.write_pending() {
            match connection.advance_write() {
                Ok(_) => {}
                Err(error) => {
                    let error = error.into_inner();
                    if !connection_ended(&error) {
                        return Err(terminal_error(error));
                    }
                    reconnect_needed = true;
                }
            }
        }

        // 3. Outbound forwarding packets.
        if !connection.write_pending()
            && !local_turn
            && !reconnect_needed
            && !delivery_gate.blocked(connection, interval)
        {
            local_turn = true;
            for _ in 0..64 {
                let Some(packet) = forwarder
                    .try_outbound()
                    .map_err(|error| terminal_text(error.to_string()))?
                else {
                    break;
                };
                match write_owned(
                    connection,
                    packet.header(),
                    packet.payload(),
                    &mut reconnect,
                    terminal_enabled,
                )? {
                    OwnedWriteOutcome::Written => {
                        bytes_since_ack = bytes_since_ack.saturating_add(packet.payload().len());
                    }
                    OwnedWriteOutcome::Recovered => reconnect_needed = false,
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
                // Yield after each written packet, never before the first one:
                // a due acknowledgement or the delivery bound ends the batch,
                // but cannot cost forwarding its turn while local input keeps
                // refilling the acknowledgement counter.
                if connection.write_pending()
                    || (bytes_since_ack >= et_core::keepalive::ACK_INTERVAL_BYTES
                        && !remote_exit.session_ended())
                    || delivery_gate.blocked(connection, interval)
                {
                    break;
                }
            }
        }

        let now = Instant::now();
        // Upstream `TerminalClient::run`: a probe still unanswered when the
        // keep-alive deadline passes again means the link is dead. Held
        // output stops transport reads, so it never yields a verdict.
        if !reconnect_needed && keepalive.dead(now, pending_output.is_none()) {
            et_cli::logging::info("missed a keepalive, reconnecting");
            reconnect_needed = true;
        }
        if reconnect_needed {
            // Replay owns the whole encrypted frame. Drop its partial live
            // socket bytes before recovery and never resubmit plaintext.
            connection.disconnect();
            if !recover_transport(connection, &mut reconnect, terminal_enabled)? {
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
        // Acknowledge by volume as well as probe on the idle deadline: the
        // server trims its replay backup on the payload and its echo trims
        // ours.
        let probe = keepalive.probe_due(Instant::now());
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

        // 4. Idle wait. Console events wake this immediately; socket data is
        // observed on the next tick, exactly like upstream's select() timeout.
        if console_input && !connection.write_pending() {
            let _ = crossterm::event::poll(POLL_INTERVAL);
        } else if !redirected_progress || connection.write_pending() {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

fn enqueue_forwarding(
    forwarder: &Forwarder,
    pending: &mut VecDeque<et_core::packet::Packet>,
    packet: et_core::packet::Packet,
) -> Result<(), ClientError> {
    // Preserve strict FIFO order once backpressure queues a packet; calling
    // `try_receive` directly while `pending` is non-empty can let a later
    // packet overtake an earlier one if a slot opens mid-batch.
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
            if let Some(packet) = pending_forward.pop_front() {
                retained = RetainedCompletion::new(None, Some(packet));
                continue;
            }
            let abandoned = forwarder
                .shutdown_hard()
                .map_err(|error| terminal_text(error.to_string()))?;
            classify_forward_completion(current_outbound, abandoned)?;
            return match output.complete(ConsoleCompletion::RemoteSessionEnded) {
                Ok(()) => Ok(remote_exit.finish_code()),
                Err(error)
                    if remote_exit.ready()
                        && crate::client_terminal::console_pipe_closed(&error) =>
                {
                    Ok(remote_exit.finish_code())
                }
                Err(error) => Err(terminal_io("draining terminal output", error)),
            };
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
                return match output.finish_gracefully_after_stall() {
                    Ok(()) => Ok(remote_exit.finish_code()),
                    Err(error)
                        if remote_exit.ready()
                            && crate::client_terminal::console_pipe_closed(&error) =>
                    {
                        Ok(remote_exit.finish_code())
                    }
                    Err(error) => Err(terminal_io("cancelling stalled terminal output", error)),
                };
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
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn write_cursor_report<F>(
    connection: &mut Connection,
    reconnect: &mut F,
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
        send_terminal_size,
    )
}

fn write_owned<F>(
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
        Connection::start_write_packet_owned,
    )
}

fn write_terminal_size<F>(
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
        Connection::start_write_packet_owned,
        |connection, _| recover_transport(connection, reconnect, true),
    )
}

fn finish_pending_recovering<F>(
    connection: &mut Connection,
    reconnect: &mut F,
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
            connection.disconnect();
            recover_transport(connection, reconnect, send_terminal_size)
        }
    }
}

/// Returns `true` when a cursor position report must be sent back.
fn route_server_packet(
    packet: et_core::packet::Packet,
    terminal_enabled: bool,
    binary_stdio: bool,
    terminal_modes: &mut TerminalModeState,
    output: &crate::client_output::ConsoleOutput,
    remote_exit: &crate::client_terminal::RemoteExit,
    mut title_tracker: Option<&mut crate::session_store::TitleTracker>,
) -> Result<DisplayOutcome, ClientError> {
    if packet.header() == TerminalPacketType::TerminalExitStatus as u8 {
        crate::client_terminal::note_exit_status(remote_exit, &packet);
        return Ok(DisplayOutcome::Displayed {
            cursor_report: false,
        });
    }
    if terminal_enabled || packet.header() == TerminalPacketType::KeepAlive as u8 {
        let outcome = crate::client_terminal::display_packet_with(packet, |bytes, is_stderr| {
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
        if binary_stdio {
            if let DisplayOutcome::Displayed { .. } = outcome {
                return Ok(DisplayOutcome::Displayed {
                    cursor_report: false,
                });
            }
        }
        return Ok(outcome);
    }
    if packet.header() == TerminalPacketType::TerminalBuffer as u8 {
        return Ok(DisplayOutcome::Displayed {
            cursor_report: false,
        });
    }
    Err(ClientError::MalformedServerPacket(
        "server sent an unsupported no-terminal packet".to_owned(),
    ))
}

/// Translate a console key event into the bytes a remote PTY expects.
pub(crate) fn key_bytes(key: &KeyEvent) -> Vec<u8> {
    // Upstream reacts to key-down records only.
    if matches!(key.kind, KeyEventKind::Release) {
        return Vec::new();
    }
    let control = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let mut bytes = Vec::new();
    match key.code {
        KeyCode::Char(character) => {
            if control {
                // Ctrl+<key> maps to the matching C0 control byte.
                let control_byte = match character {
                    ' ' => Some(0),
                    '@'..='_' => Some(character as u8 & 0x1f),
                    'a'..='z' => Some(character.to_ascii_uppercase() as u8 & 0x1f),
                    '?' => Some(0x7f),
                    _ => None,
                };
                match control_byte {
                    Some(byte) => bytes.push(byte),
                    None => bytes.extend_from_slice(character.to_string().as_bytes()),
                }
            } else {
                bytes.extend_from_slice(character.to_string().as_bytes());
            }
        }
        KeyCode::Enter => bytes.push(b'\r'),
        KeyCode::Tab => bytes.push(b'\t'),
        KeyCode::BackTab => bytes.extend_from_slice(b"\x1b[Z"),
        KeyCode::Backspace => bytes.push(0x7f),
        KeyCode::Esc => bytes.push(0x1b),
        KeyCode::Up => bytes.extend_from_slice(b"\x1b[A"),
        KeyCode::Down => bytes.extend_from_slice(b"\x1b[B"),
        KeyCode::Right => bytes.extend_from_slice(b"\x1b[C"),
        KeyCode::Left => bytes.extend_from_slice(b"\x1b[D"),
        KeyCode::Home => bytes.extend_from_slice(b"\x1b[H"),
        KeyCode::End => bytes.extend_from_slice(b"\x1b[F"),
        KeyCode::PageUp => bytes.extend_from_slice(b"\x1b[5~"),
        KeyCode::PageDown => bytes.extend_from_slice(b"\x1b[6~"),
        KeyCode::Insert => bytes.extend_from_slice(b"\x1b[2~"),
        KeyCode::Delete => bytes.extend_from_slice(b"\x1b[3~"),
        KeyCode::F(number @ 1..=4) => {
            bytes.extend_from_slice(&[0x1b, b'O', b'P' + (number - 1)]);
        }
        KeyCode::F(number @ 5..=12) => {
            const CODES: [&[u8]; 8] = [b"15", b"17", b"18", b"19", b"20", b"21", b"23", b"24"];
            bytes.extend_from_slice(b"\x1b[");
            bytes.extend_from_slice(CODES[usize::from(number) - 5]);
            bytes.push(b'~');
        }
        _ => {}
    }
    if alt && !bytes.is_empty() {
        // Alt is sent as an ESC prefix, like a Unix terminal.
        let mut prefixed = Vec::with_capacity(bytes.len() + 1);
        prefixed.push(0x1b);
        prefixed.extend_from_slice(&bytes);
        return prefixed;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEventState;

    fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    #[test]
    fn plain_characters_and_control_bytes_match_a_unix_terminal() {
        assert_eq!(
            key_bytes(&key(KeyCode::Char('a'), KeyModifiers::NONE)),
            b"a"
        );
        assert_eq!(
            key_bytes(&key(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            vec![0x03]
        );
        assert_eq!(
            key_bytes(&key(KeyCode::Char('d'), KeyModifiers::CONTROL)),
            vec![0x04]
        );
        assert_eq!(
            key_bytes(&key(KeyCode::Char(' '), KeyModifiers::CONTROL)),
            vec![0x00]
        );
        assert_eq!(key_bytes(&key(KeyCode::Enter, KeyModifiers::NONE)), b"\r");
        assert_eq!(
            key_bytes(&key(KeyCode::Backspace, KeyModifiers::NONE)),
            vec![0x7f]
        );
    }

    #[test]
    fn navigation_keys_become_ansi_sequences() {
        assert_eq!(key_bytes(&key(KeyCode::Up, KeyModifiers::NONE)), b"\x1b[A");
        assert_eq!(
            key_bytes(&key(KeyCode::Left, KeyModifiers::NONE)),
            b"\x1b[D"
        );
        assert_eq!(
            key_bytes(&key(KeyCode::Delete, KeyModifiers::NONE)),
            b"\x1b[3~"
        );
        assert_eq!(
            key_bytes(&key(KeyCode::F(1), KeyModifiers::NONE)),
            b"\x1bOP"
        );
        assert_eq!(
            key_bytes(&key(KeyCode::F(5), KeyModifiers::NONE)),
            b"\x1b[15~"
        );
    }

    #[test]
    fn alt_prefixes_escape_and_release_events_are_ignored() {
        assert_eq!(
            key_bytes(&key(KeyCode::Char('b'), KeyModifiers::ALT)),
            vec![0x1b, b'b']
        );
        let mut release = key(KeyCode::Char('a'), KeyModifiers::NONE);
        release.kind = KeyEventKind::Release;
        assert!(key_bytes(&release).is_empty());
    }

    #[test]
    fn multibyte_characters_are_sent_as_utf8() {
        assert_eq!(
            key_bytes(&key(KeyCode::Char('한'), KeyModifiers::NONE)),
            "한".as_bytes()
        );
    }
}

#[cfg(test)]
#[path = "client_terminal_windows_tests.rs"]
mod transport_tests;
