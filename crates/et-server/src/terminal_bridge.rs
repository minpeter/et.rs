use et_net::local::LocalStream;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use et_core::packet::Packet;
use et_core::proto::{TerminalInfo, TerminalPacketType};
use et_net::connection::ConnError;
use et_net::forward::{is_forward_packet, Forwarder};
use et_net::local_packet::{BufferedLocalPacketDecoder, RouterFraming, RouterHead};
use prost::Message;
#[cfg(unix)]
use rustix::event::{poll, PollFd, PollFlags};
#[cfg(unix)]
use rustix::time::Timespec;

#[cfg(unix)]
use crate::idle_memory::{IdleRelease, ReleaseScope};
#[cfg(unix)]
use crate::session::OutputPump;
use crate::session::{ActiveSession, SessionError, SessionWriteError};

const READ_BUFFER: usize = 16 * 1024;
const CLIENT_READ_BATCH: usize = 128;
const FORWARD_BACKLOG_CAPACITY: usize = 513;
/// Terminal payload one interrupt drain reads at most. Upstream reads until
/// the terminal socket is empty; a producer that refills it as fast as the
/// bridge reads would then hold client input forever. This is several times
/// what the terminal socket, etterminal's read chunk and the bridge's held
/// packets can contain when the interrupt arrives.
const INTERRUPT_DRAIN_BYTES: usize = 1024 * 1024;
/// Length prefix of a router packet on the terminal socket.
const LOCAL_PACKET_PREFIX: usize = std::mem::size_of::<i64>();

/// One router message for the terminal: its [`RouterHead`] and payload,
/// resumable across local-stream backpressure without copying the payload.
struct PendingLocalFrame {
    head: RouterHead,
    payload: Vec<u8>,
    offset: usize,
}

impl PendingLocalFrame {
    fn new(packet: Packet, framing: RouterFraming) -> io::Result<Self> {
        let head = RouterHead::new(packet.header(), packet.payload().len(), framing)?;
        Ok(Self {
            head,
            payload: packet.into_payload(),
            offset: 0,
        })
    }

    /// Write as much as the non-blocking local stream currently accepts.
    fn try_write<W: Write>(&mut self, terminal: &mut W) -> io::Result<bool> {
        let head = self.head.as_bytes();
        let total = head.len() + self.payload.len();
        while self.offset < total {
            let res = if self.offset < head.len() {
                let slices = [
                    io::IoSlice::new(&head[self.offset..]),
                    io::IoSlice::new(&self.payload),
                ];
                terminal.write_vectored(&slices)
            } else {
                terminal.write(&self.payload[self.offset - head.len()..])
            };
            match res {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => self.offset += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(error) => return Err(error),
            }
        }
        Ok(true)
    }
}

/// Which upstream server loop this bridge reproduces.
///
/// `Terminal` mirrors `TerminalServer::runTerminal`: terminal output must be
/// TERMINAL_BUFFER, client packets are dispatched by type, and port
/// forwarding is handled locally. It writes the terminal in the framing its
/// registration chose. `Jumphost` mirrors `TerminalServer::runJumpHost`: both
/// directions are relayed verbatim as length-prefixed packets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BridgeMode {
    Terminal(RouterFraming),
    Jumphost,
}

impl BridgeMode {
    /// How this bridge frames what it writes to the terminal.
    fn framing(self) -> RouterFraming {
        match self {
            Self::Terminal(framing) => framing,
            Self::Jumphost => RouterFraming::Packets,
        }
    }
}

pub(crate) fn run(
    session: Arc<ActiveSession>,
    terminal: LocalStream,
    forwarder: Forwarder,
    framing: RouterFraming,
    socket_connect: bool,
) -> Result<(), SessionError> {
    let mode = BridgeMode::Terminal(framing);
    #[cfg(unix)]
    {
        let sockets = TerminalSockets::new(
            &forwarder,
            socket_connect && framing == RouterFraming::Upstream,
        );
        run_mode_poll(session, terminal, forwarder, mode, sockets)
    }
    #[cfg(windows)]
    {
        let _ = socket_connect;
        run_mode_windows(session, terminal, forwarder, mode)
    }
}

pub(crate) fn run_mode(
    session: Arc<ActiveSession>,
    terminal: LocalStream,
    forwarder: Forwarder,
    mode: BridgeMode,
) -> Result<(), SessionError> {
    #[cfg(unix)]
    return run_mode_poll(
        session,
        terminal,
        forwarder,
        mode,
        TerminalSockets::default(),
    );
    #[cfg(windows)]
    return run_mode_windows(session, terminal, forwarder, mode);
}

/// Forwarded Unix destinations opened from the terminal's SSH login session
/// (EternalTerminal #934). Forwarding threads queue requests; this bridge,
/// the only writer of the router stream, sends them between messages.
#[cfg(unix)]
#[derive(Default)]
struct TerminalSockets {
    #[cfg(target_os = "linux")]
    requests: Option<Arc<et_net::terminal_socket::TerminalSocketRequests>>,
}

#[cfg(unix)]
impl TerminalSockets {
    fn new(forwarder: &Forwarder, enabled: bool) -> Self {
        #[cfg(target_os = "linux")]
        if enabled {
            if let Ok(requests) = et_net::terminal_socket::TerminalSocketRequests::new() {
                let requests = Arc::new(requests);
                let connector: Arc<dyn et_net::forward::UnixConnector> = requests.clone();
                if forwarder.set_unix_connector(Some(connector)).is_ok() {
                    return Self {
                        requests: Some(requests),
                    };
                }
            }
        }
        let _ = (forwarder, enabled);
        Self::default()
    }

    fn wake(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        #[cfg(target_os = "linux")]
        return self.requests.as_ref().map(|requests| requests.wake());
        #[cfg(not(target_os = "linux"))]
        None
    }

    fn wants_write(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self
            .requests
            .as_ref()
            .is_some_and(|requests| requests.has_queued());
        #[cfg(not(target_os = "linux"))]
        false
    }

    fn drain_wake(&self) {
        #[cfg(target_os = "linux")]
        if let Some(requests) = &self.requests {
            requests.drain_wake();
        }
    }

    /// Send queued requests. Only at a router message boundary.
    fn flush(&self, terminal: &LocalStream) {
        #[cfg(target_os = "linux")]
        if let Some(requests) = &self.requests {
            use std::os::fd::AsFd;
            requests.flush(terminal.as_fd());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = terminal;
    }
}

/// Readiness-driven bridge, mirroring upstream's `select()` loop.
///
/// Client TCP loss (sleep, Wi-Fi flap, NAT drop) must **not** end the bridge.
/// The terminal stays registered and the session stays Active so a returning
/// client can recover. Only terminal EOF/error or an explicit session shutdown
/// tears the loop down.
#[cfg(unix)]
fn run_mode_poll(
    session: Arc<ActiveSession>,
    mut terminal: LocalStream,
    forwarder: Forwarder,
    mode: BridgeMode,
    sockets: TerminalSockets,
) -> Result<(), SessionError> {
    terminal.set_nonblocking(true).map_err(SessionError::Io)?;
    let mut wake = session.take_wake_reader()?;
    wake.set_nonblocking(true).map_err(SessionError::Io)?;
    let mut decoder = BufferedLocalPacketDecoder::new();
    let framing = mode.framing();
    let (mut connected, mut connection_generation) = session.connection_state()?;
    session.note_bridge_generation(connection_generation)?;
    // Forwarding packets awaiting worker capacity. Keeping one bounded spill
    // slot lets the transport continue reading when both peers saturate at
    // once, while this FIFO preserves forwarding order.
    let mut pending_forward = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    // Outbound packets awaiting transport capacity. The bounded spill slot
    // keeps transport reads live while preserving wire order.
    let mut pending_outbound = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    // A complete terminal packet already read from the local stream. Retain
    // ownership across backpressure instead of dropping it or reading ahead.
    let mut pending_terminal: Option<Packet> = None;
    // Terminal packets read but not yet offered to the queue, oldest first:
    // the packet that ended a coalesced batch, or what an interrupt drain
    // preserved (exit status, jumphost control packets).
    let mut held_terminal: VecDeque<Packet> = VecDeque::new();
    // A partially written client packet. Its frame and offset must survive
    // local-stream backpressure, and ordered client reads pause behind it.
    let mut pending_local: Option<PendingLocalFrame> = None;
    let mut close_after_local = false;
    let mut terminal_input_closed = false;
    let mut terminal_closing = false;
    let mut terminal_eof = false;
    let mut client_buffered = false;
    let mut cached_client: Option<(std::net::TcpStream, u64)> = None;
    let mut fast_poll = et_net::forward::FastPollState::new();
    // This loop writes the client transport too; nothing else touches it
    // while the bridge runs.
    let mut output = OutputPump::new(&session);
    // A quiet session returns its thread cache; see `idle_memory`.
    let mut idle = IdleRelease::new(ReleaseScope::Thread, Instant::now());
    loop {
        if session.is_shutting_down() || session.retire_if_unreachable()? {
            return Ok(());
        }
        // EternalTerminal #917: while the client is away, accepted forwards
        // are held instead of queueing requests a reconnect would replay.
        forwarder.set_peer_connected(connected);
        // Retry the held packet first: draining the forwarder's outbound
        // queue below is what frees worker capacity, so this makes progress
        // every iteration instead of deadlocking on a blocking send.
        flush_forwarding(&forwarder, &mut pending_forward)?;
        let outbound_before = pending_outbound.len();
        flush_outbound(
            &session,
            &mut pending_outbound,
            &mut connected,
            &mut connection_generation,
        )?;
        let resume_outbound_drain = outbound_before > 0 && pending_outbound.is_empty();
        if pending_outbound.is_empty() {
            if let Some(packet) = pending_terminal.take() {
                pending_terminal =
                    send_or_hold(&session, packet, &mut connected, &mut connection_generation)?;
            }
        }
        // Write queued output before deciding how long to sleep. A frame
        // still waiting for transport room keeps POLLOUT in the poll set.
        // While client reads are held, its acknowledgements cannot arrive and
        // terminal input may wait on this output, so the window is lifted.
        let output_state =
            output.run(pending_local.is_none() && pending_forward.len() < FORWARD_BACKLOG_CAPACITY);
        if !connected {
            cached_client = None;
        } else if cached_client.as_ref().map(|(_, gen)| *gen) != Some(connection_generation) {
            match session.try_clone_stream() {
                Ok((stream, generation)) => {
                    connection_generation = generation;
                    cached_client = Some((stream, generation));
                }
                // Cloning a dead socket is a soft disconnect, not session death.
                Err(_) => {
                    let observed_generation = connection_generation;
                    note_client_drop(
                        &session,
                        &mut connected,
                        &mut connection_generation,
                        observed_generation,
                    )?;
                    cached_client = None;
                }
            }
        }
        let polled_generation = cached_client.as_ref().map(|(_, gen)| *gen);
        let has_buffered_terminal = !held_terminal.is_empty() || decoder.has_buffered_packet();
        let terminal_can_buffer =
            pending_terminal.is_none() && session.can_buffer_write((READ_BUFFER * 2) as i64)?;
        let terminal_buffered = has_buffered_terminal && terminal_can_buffer;
        let terminal_flags = terminal_poll_flags(
            !has_buffered_terminal && terminal_can_buffer,
            pending_local.is_some() || sockets.wants_write(),
            terminal_closing,
        );
        if pending_outbound.is_empty() {
            forwarder.collect_fast_poll_routes(&mut fast_poll);
        }
        // Keep draining the shared transport while the bounded spill has
        // room. Once full, stop polling readability to avoid a busy-loop;
        // per-socket credit makes that state transient for windowed peers.
        let mut client_policy = output_wait_policy(
            client_wait_policy(
                pending_local.is_some()
                    || pending_forward.len() >= FORWARD_BACKLOG_CAPACITY
                    || !connected,
                // Darwin also rechecks a lost client every 10ms; elsewhere the
                // disconnect deadline below bounds a disconnected wait.
                !pending_forward.is_empty() || (cfg!(target_os = "macos") && !connected),
                client_buffered,
            ),
            output_state.deadline,
            output_state.wake,
        );
        if terminal_buffered {
            // Drain already-buffered terminal packets immediately even when
            // client reads are blocked (e.g. while disconnected).
            client_policy.1 = Some(Duration::ZERO);
        }
        // A write above may have found the client gone: hold forwards
        // accepted while this loop waits (EternalTerminal #917).
        forwarder.set_peer_connected(connected);
        // A disconnected client's timeout must fire without any other event.
        if let Some(expiry) = session.disconnect_deadline(connected) {
            client_policy.1 = wait_until(client_policy.1, expiry);
        }
        if let Some(release_at) = idle.deadline() {
            client_policy.1 = wait_until(client_policy.1, release_at);
        }
        // Output held for an acknowledgement goes out when the window gives
        // up waiting; the client socket's readability covers the rest.
        if let Some(release_at) = output_state.window_release {
            client_policy.1 = wait_until(client_policy.1, release_at);
        }
        let (terminal_events, wake_events, forward_events, client_events, ready) = wait(
            &terminal,
            &wake,
            forwarder.wake_if_threaded(),
            cached_client.as_ref().map(|(stream, _)| stream),
            terminal_flags,
            client_policy,
            pending_outbound.is_empty().then_some(&fast_poll),
            sockets.wake(),
        )?;
        idle.after_wait(ready, Instant::now());
        // Requests are sent below, at a message boundary; POLLOUT covers a
        // router that is full.
        sockets.drain_wake();
        let woken = wake_events.intersects(PollFlags::IN | PollFlags::HUP);
        if woken {
            drain(&mut wake)?;
        }
        // An output completion that reopened a refused lane or changed
        // connectivity is this thread's own wake.
        let client_events_are_stale = woken || output_state.wake;
        if client_events_are_stale {
            if session.is_shutting_down() || session.retire_if_unreachable()? {
                return Ok(());
            }
            (connected, connection_generation) = session.connection_state()?;
            session.note_bridge_generation(connection_generation)?;
            forwarder.set_peer_connected(connected);
        }
        terminal_closing |= terminal_events.intersects(PollFlags::HUP | PollFlags::ERR);
        if pending_local.is_some() && terminal_events.contains(PollFlags::OUT) {
            match pending_local
                .as_mut()
                .expect("checked above")
                .try_write(&mut terminal)
            {
                Ok(true) => {
                    pending_local = None;
                    if close_after_local {
                        return Ok(());
                    }
                }
                Ok(false) => {}
                Err(error) if terminal_input_gone(&error) => {
                    // A late resize or keystroke must not tear the client down
                    // before TERMINAL_EXIT_STATUS can be forwarded.
                    pending_local = None;
                    close_after_local = false;
                    terminal_input_closed = true;
                }
                Err(error) => return Err(SessionError::Io(error)),
            }
        }
        if pending_local.is_none() {
            sockets.flush(&terminal);
        }
        if pending_terminal.is_none()
            && (!terminal_eof || !held_terminal.is_empty() || decoder.has_buffered_packet())
            && (((!held_terminal.is_empty() || decoder.has_buffered_packet())
                && session.can_buffer_write((READ_BUFFER * 2) as i64)?)
                || terminal_closing
                || terminal_events.contains(PollFlags::IN)
                || (client_events_are_stale
                    && session.can_buffer_write((READ_BUFFER * 2) as i64)?))
        {
            for _ in 0..32 {
                let next = match held_terminal.pop_front() {
                    Some(packet) => Ok(Some(packet)),
                    None => match read_terminal_packet(&mut terminal, &mut decoder) {
                        Ok(Some(packet)) => accept_terminal_packet(&session, mode, packet),
                        Ok(None) => break,
                        Err(SessionError::Io(error))
                            if (terminal_closing || decoder.is_empty())
                                && error.kind() == io::ErrorKind::UnexpectedEof =>
                        {
                            terminal_eof = true;
                            break;
                        }
                        Err(error) => return Err(error),
                    },
                };
                let Some(mut packet) = next? else {
                    continue;
                };
                // Coalescing reads on from the socket, so it must not pass
                // packets still held from an earlier read.
                if matches!(mode, BridgeMode::Terminal(_))
                    && held_terminal.is_empty()
                    && packet.header() == TerminalPacketType::TerminalBuffer as u8
                {
                    if let Some((first_bytes, false)) =
                        et_core::packet::decode_terminal_buffer(packet.payload())
                    {
                        if (2048..=8 * 1024).contains(&first_bytes.len()) {
                            let mut coalesced: Option<Vec<u8>> = None;
                            let mut coalesced_packets = 0usize;
                            while coalesced_packets < 8
                                && coalesced.as_ref().map_or(first_bytes.len(), Vec::len)
                                    < 16 * 1024
                            {
                                match read_terminal_packet(&mut terminal, &mut decoder) {
                                    Ok(Some(raw)) => {
                                        let Some(accepted) =
                                            accept_terminal_packet(&session, mode, raw)?
                                        else {
                                            continue;
                                        };
                                        let cur_len =
                                            coalesced.as_ref().map_or(first_bytes.len(), Vec::len);
                                        if accepted.header()
                                            == TerminalPacketType::TerminalBuffer as u8
                                        {
                                            if let Some((more, false)) =
                                                et_core::packet::decode_terminal_buffer(
                                                    accepted.payload(),
                                                )
                                            {
                                                if cur_len + more.len() <= 16 * 1024 {
                                                    let buf = coalesced.get_or_insert_with(|| {
                                                        let mut v = Vec::with_capacity(16 * 1024);
                                                        v.extend_from_slice(first_bytes);
                                                        v
                                                    });
                                                    buf.extend_from_slice(more);
                                                    coalesced_packets += 1;
                                                    continue;
                                                }
                                            }
                                        }
                                        held_terminal.push_back(accepted);
                                        break;
                                    }
                                    Ok(None) => break,
                                    Err(SessionError::Io(error))
                                        if (terminal_closing || decoder.is_empty())
                                            && error.kind() == io::ErrorKind::UnexpectedEof =>
                                    {
                                        terminal_eof = true;
                                        break;
                                    }
                                    Err(error) => return Err(error),
                                }
                            }
                            if let Some(buf) = coalesced {
                                packet = Packet::new(
                                    TerminalPacketType::TerminalBuffer as u8,
                                    et_core::packet::encode_terminal_buffer(&buf, false),
                                );
                            }
                        }
                    }
                }
                pending_terminal =
                    send_or_hold(&session, packet, &mut connected, &mut connection_generation)?;
                if pending_terminal.is_some()
                    || !session.can_buffer_write((READ_BUFFER * 2) as i64)?
                {
                    break;
                }
            }
        }
        if terminal_eof
            && pending_terminal.is_none()
            && held_terminal.is_empty()
            && !decoder.has_buffered_packet()
        {
            finish_killed_session(&session);
            return Ok(());
        }
        if close_expired_disconnect(
            &session,
            &mut terminal,
            &mut pending_local,
            connected,
            framing,
        )? {
            return Ok(());
        }
        // Recovery authentication may read more than its proof packet into
        // BackedReader. Drain it after the wake even when the new socket no
        // longer has kernel-level readability.
        let client_data_ready = connected
            && (client_buffered
                || client_events_are_stale
                || client_events.contains(PollFlags::IN));
        if client_data_ready
            && pending_forward.len() < FORWARD_BACKLOG_CAPACITY
            && pending_local.is_none()
        {
            client_buffered = false;
            let mut forward_in_batch = 0usize;
            for index in 0..CLIENT_READ_BATCH {
                enum ClientReadItem {
                    ForwardHandled,
                    KeepAliveAck(Option<i64>),
                    Packet(Packet),
                }
                let read_result = session.try_read_packet_with(|header, payload| {
                    if mode != BridgeMode::Jumphost && is_forward_packet(header) {
                        if pending_forward.is_empty()
                            && forwarder
                                .try_receive_slice(header, payload)
                                .map_err(forward_error)?
                        {
                            return Ok(ClientReadItem::ForwardHandled);
                        }
                        return Ok(ClientReadItem::Packet(Packet::new(
                            header,
                            payload.to_vec(),
                        )));
                    }
                    if mode != BridgeMode::Jumphost && header == TerminalPacketType::KeepAlive as u8
                    {
                        return Ok(ClientReadItem::KeepAliveAck(
                            et_core::keepalive::decode_ack(payload),
                        ));
                    }
                    Ok(ClientReadItem::Packet(Packet::new(
                        header,
                        payload.to_vec(),
                    )))
                });
                let read_packet = match read_result {
                    Ok(Some(ClientReadItem::ForwardHandled)) => {
                        forward_in_batch += 1;
                        if forward_in_batch >= 4 {
                            forward_in_batch = 0;
                            if pending_outbound.is_empty() && forwarder.has_fast_outbound() {
                                client_buffered = true;
                                break;
                            }
                        }
                        true
                    }
                    Ok(Some(ClientReadItem::KeepAliveAck(ack))) => {
                        let echo = match session.keepalive_echo(ack) {
                            Ok(echo) => Some(echo),
                            Err(error) => {
                                if client_transport_error(
                                    &error,
                                    &session,
                                    &mut connected,
                                    &mut connection_generation,
                                )? {
                                    None
                                } else {
                                    return Err(error);
                                }
                            }
                        };
                        if let Some(echo) = echo {
                            enqueue_outbound(
                                &session,
                                &mut pending_outbound,
                                Packet::new(TerminalPacketType::KeepAlive as u8, echo),
                                &mut connected,
                                &mut connection_generation,
                            )?;
                            true
                        } else {
                            false
                        }
                    }
                    // Jumphost relays every packet verbatim to the jump
                    // terminal, which owns the destination connection.
                    Ok(Some(ClientReadItem::Packet(packet))) if mode == BridgeMode::Jumphost => {
                        let packet = jumphost_client_packet(&session, packet)?;
                        let emitted =
                            interrupt_emitted(&session, &terminal, decoder.buffered_bytes())?;
                        let mut frame =
                            PendingLocalFrame::new(packet, framing).map_err(SessionError::Io)?;
                        match frame.try_write(&mut terminal) {
                            Ok(true) => {}
                            Ok(false) => pending_local = Some(frame),
                            Err(error) if terminal_input_gone(&error) => {
                                terminal_input_closed = true;
                            }
                            Err(error) => return Err(SessionError::Io(error)),
                        }
                        if let Some(emitted) = emitted {
                            drain_discard_terminal(
                                &session,
                                mode,
                                &mut terminal,
                                &mut decoder,
                                &mut pending_terminal,
                                &mut held_terminal,
                                emitted,
                            )?;
                        }
                        true
                    }
                    Ok(Some(ClientReadItem::Packet(packet)))
                        if is_forward_packet(packet.header()) =>
                    {
                        pending_forward.push_back(packet);
                        if pending_forward.len() >= 4 {
                            flush_forwarding(&forwarder, &mut pending_forward)?;
                            if pending_outbound.is_empty() && forwarder.has_fast_outbound() {
                                client_buffered = true;
                                break;
                            }
                        }
                        true
                    }
                    Ok(Some(ClientReadItem::Packet(packet))) => {
                        let forwarded = match forward_client_packet(&session, packet) {
                            Ok(forwarded) => Some(forwarded),
                            Err(error) => {
                                if client_transport_error(
                                    &error,
                                    &session,
                                    &mut connected,
                                    &mut connection_generation,
                                )? {
                                    None
                                } else {
                                    return Err(error);
                                }
                            }
                        };
                        if let Some(forwarded) = forwarded {
                            match forwarded {
                                ClientForward::ToTerminal(packet) => {
                                    let emitted = interrupt_emitted(
                                        &session,
                                        &terminal,
                                        decoder.buffered_bytes(),
                                    )?;
                                    if !terminal_input_closed {
                                        let mut frame = PendingLocalFrame::new(packet, framing)
                                            .map_err(SessionError::Io)?;
                                        match frame.try_write(&mut terminal) {
                                            Ok(true) => {}
                                            Ok(false) => pending_local = Some(frame),
                                            Err(error) if terminal_input_gone(&error) => {
                                                terminal_input_closed = true;
                                            }
                                            Err(error) => return Err(SessionError::Io(error)),
                                        }
                                    }
                                    if let Some(emitted) = emitted {
                                        drain_discard_terminal(
                                            &session,
                                            mode,
                                            &mut terminal,
                                            &mut decoder,
                                            &mut pending_terminal,
                                            &mut held_terminal,
                                            emitted,
                                        )?;
                                    }
                                    if terminal_input_closed {
                                        continue;
                                    }
                                }
                                ClientForward::KeepAlive(control) => {
                                    enqueue_outbound(
                                        &session,
                                        &mut pending_outbound,
                                        control,
                                        &mut connected,
                                        &mut connection_generation,
                                    )?;
                                }
                                ClientForward::CloseSession => {
                                    match write_local_terminal_close(
                                        &mut terminal,
                                        &mut pending_local,
                                        framing,
                                    )? {
                                        LocalClose::Done => return Ok(()),
                                        LocalClose::Pending => close_after_local = true,
                                        LocalClose::InputGone => {
                                            pending_local = None;
                                            close_after_local = false;
                                            terminal_input_closed = true;
                                        }
                                    }
                                }
                            }
                            true
                        } else {
                            false
                        }
                    }
                    Ok(None) => false,
                    Err(error) => {
                        if client_transport_error(
                            &error,
                            &session,
                            &mut connected,
                            &mut connection_generation,
                        )? {
                            false
                        } else {
                            return Err(error);
                        }
                    }
                };
                if !read_packet {
                    break;
                }
                if pending_forward.len() >= FORWARD_BACKLOG_CAPACITY || pending_local.is_some() {
                    client_buffered = true;
                    break;
                }
                if index + 1 == CLIENT_READ_BATCH {
                    client_buffered = true;
                }
            }
            if !client_buffered && session.has_buffered_read() {
                // `try_read_packet` can leave complete packets in its
                // userspace decoder after the kernel socket is drained.
                client_buffered = true;
            }
        }
        flush_forwarding(&forwarder, &mut pending_forward)?;
        if !client_events_are_stale && client_events.intersects(PollFlags::HUP | PollFlags::ERR) {
            let observed_generation = polled_generation.unwrap_or(connection_generation);
            note_client_drop(
                &session,
                &mut connected,
                &mut connection_generation,
                observed_generation,
            )?;
        }
        // Service whatever this iteration's poll recorded (it also releases
        // the descriptors); encrypt forwarding data directly from scratch when
        // nothing is queued, and drain any remaining engine outbound queue.
        let fast_ready = if pending_outbound.is_empty() {
            let mut direct_disconnected = false;
            let service_result =
                forwarder.service_fast_poll_with(&mut fast_poll, |header, payload| {
                    if !connected || direct_disconnected {
                        return Ok(false);
                    }
                    match output.try_send_direct_slice(header, payload)? {
                        crate::session::DirectSendOutcome::Sent { disconnected } => {
                            if disconnected {
                                direct_disconnected = true;
                            }
                            Ok(true)
                        }
                        crate::session::DirectSendOutcome::Fallback { disconnected } => {
                            if disconnected {
                                direct_disconnected = true;
                            }
                            Ok(false)
                        }
                    }
                });
            if direct_disconnected {
                (connected, connection_generation) = session.connection_state()?;
                forwarder.set_peer_connected(connected);
            }
            service_result?
        } else {
            let _ = forwarder.service_fast_poll(&mut fast_poll);
            false
        };
        if pending_outbound.is_empty()
            && (resume_outbound_drain
                || fast_ready
                || forward_events.intersects(PollFlags::IN | PollFlags::HUP))
        {
            while let Some(packet) = forwarder.try_outbound().map_err(forward_error)? {
                enqueue_outbound(
                    &session,
                    &mut pending_outbound,
                    packet,
                    &mut connected,
                    &mut connection_generation,
                )?;
                if !pending_outbound.is_empty() {
                    break;
                }
            }
        }
    }
}

/// Windows bridge.
///
/// Windows cannot poll the terminal channel, the client socket, and the
/// forwarder wake handle together, so this walks every source with
/// non-blocking reads and idles on the same 10ms cadence upstream's `select()`
/// timeout uses. Behaviour (backpressure, packet validation, disconnect
/// handling) matches the readiness-driven loop above.
#[cfg(windows)]
fn run_mode_windows(
    session: Arc<ActiveSession>,
    mut terminal: LocalStream,
    forwarder: Forwarder,
    mode: BridgeMode,
) -> Result<(), SessionError> {
    const IDLE: std::time::Duration = std::time::Duration::from_millis(10);
    terminal.set_nonblocking(true).map_err(SessionError::Io)?;
    let mut wake = session.take_wake_reader()?;
    wake.set_nonblocking(true).map_err(SessionError::Io)?;
    let mut decoder = BufferedLocalPacketDecoder::new();
    let framing = mode.framing();
    let (mut connected, mut connection_generation) = session.connection_state()?;
    session.note_bridge_generation(connection_generation)?;
    let mut pending_forward = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    let mut pending_outbound = VecDeque::with_capacity(FORWARD_BACKLOG_CAPACITY);
    let mut pending_terminal: Option<Packet> = None;
    // Packets an interrupt drain preserved (exit status, jumphost control
    // packets), offered to the queue before the terminal is read again.
    let mut held_terminal: VecDeque<Packet> = VecDeque::new();
    let mut pending_local: Option<PendingLocalFrame> = None;
    let mut close_after_local = false;
    let mut terminal_input_closed = false;
    loop {
        if session.is_shutting_down() || session.retire_if_unreachable()? {
            return Ok(());
        }
        // EternalTerminal #917: while the client is away, accepted forwards
        // are held instead of queueing requests a reconnect would replay.
        forwarder.set_peer_connected(connected);
        if close_expired_disconnect(
            &session,
            &mut terminal,
            &mut pending_local,
            connected,
            framing,
        )? {
            return Ok(());
        }
        let mut progress = false;

        if let Some(frame) = pending_local.as_mut() {
            match frame.try_write(&mut terminal) {
                Ok(true) => {
                    pending_local = None;
                    progress = true;
                    if close_after_local {
                        return Ok(());
                    }
                }
                Ok(false) => {}
                Err(error) if terminal_input_gone(&error) => {
                    pending_local = None;
                    close_after_local = false;
                    terminal_input_closed = true;
                    progress = true;
                }
                Err(error) => return Err(SessionError::Io(error)),
            }
        }

        // Retry the held packet first: draining the forwarder's outbound
        // queue below is what frees worker capacity, so this makes progress
        // every 10ms tick instead of deadlocking on a blocking send.
        let pending_before = pending_forward.len();
        flush_forwarding(&forwarder, &mut pending_forward)?;
        progress |= pending_forward.len() < pending_before;
        let outbound_before = pending_outbound.len();
        flush_outbound(
            &session,
            &mut pending_outbound,
            &mut connected,
            &mut connection_generation,
        )?;
        progress |= pending_outbound.len() < outbound_before;
        if pending_outbound.is_empty() {
            if let Some(packet) = pending_terminal.take() {
                pending_terminal =
                    send_or_hold(&session, packet, &mut connected, &mut connection_generation)?;
                progress |= pending_terminal.is_none();
            }
        }
        // A write above may have found the client gone (EternalTerminal #917).
        forwarder.set_peer_connected(connected);

        // Connection state changes are announced through the wake channel.
        if drain_available(&mut wake)? {
            if session.is_shutting_down() || session.retire_if_unreachable()? {
                return Ok(());
            }
            (connected, connection_generation) = session.connection_state()?;
            session.note_bridge_generation(connection_generation)?;
            forwarder.set_peer_connected(connected);
            progress = true;
        }

        // Terminal -> client, honouring the same write-buffer backpressure.
        if pending_terminal.is_none() && session.can_buffer_write((READ_BUFFER * 2) as i64)? {
            let next = match held_terminal.pop_front() {
                Some(packet) => Ok(Some(packet)),
                None => match read_terminal_packet(&mut terminal, &mut decoder) {
                    Ok(Some(packet)) => {
                        // A refused packet still counts as terminal progress.
                        progress = true;
                        accept_terminal_packet(&session, mode, packet)
                    }
                    other => other,
                },
            };
            match next {
                Ok(Some(packet)) => {
                    progress = true;
                    pending_terminal =
                        send_or_hold(&session, packet, &mut connected, &mut connection_generation)?;
                }
                Ok(None) => {}
                Err(SessionError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    finish_killed_session(&session);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }

        // Client -> terminal / forwarder.
        if connected {
            for _ in 0..CLIENT_READ_BATCH {
                if pending_forward.len() >= FORWARD_BACKLOG_CAPACITY || pending_local.is_some() {
                    break;
                }
                match session.try_read_packet() {
                    Ok(Some(packet)) => {
                        progress = true;
                        if mode == BridgeMode::Jumphost {
                            let packet = jumphost_client_packet(&session, packet)?;
                            if session.take_interrupt_drain()? {
                                drain_discard_terminal(
                                    &session,
                                    mode,
                                    &mut terminal,
                                    &mut decoder,
                                    &mut pending_terminal,
                                    &mut held_terminal,
                                    usize::MAX,
                                )?;
                            }
                            pending_local = Some(
                                PendingLocalFrame::new(packet, framing)
                                    .map_err(SessionError::Io)?,
                            );
                        } else if is_forward_packet(packet.header()) {
                            enqueue_forwarding(&forwarder, &mut pending_forward, packet)?;
                        } else {
                            let forwarded = match forward_client_packet(&session, packet) {
                                Ok(forwarded) => Some(forwarded),
                                Err(error) => {
                                    if client_transport_error(
                                        &error,
                                        &session,
                                        &mut connected,
                                        &mut connection_generation,
                                    )? {
                                        None
                                    } else {
                                        return Err(error);
                                    }
                                }
                            };
                            let Some(forwarded) = forwarded else {
                                break;
                            };
                            match forwarded {
                                ClientForward::ToTerminal(packet) => {
                                    if session.take_interrupt_drain()? {
                                        drain_discard_terminal(
                                            &session,
                                            mode,
                                            &mut terminal,
                                            &mut decoder,
                                            &mut pending_terminal,
                                            &mut held_terminal,
                                            usize::MAX,
                                        )?;
                                    }
                                    if terminal_input_closed {
                                        continue;
                                    }
                                    pending_local = Some(
                                        PendingLocalFrame::new(packet, framing)
                                            .map_err(SessionError::Io)?,
                                    );
                                }
                                ClientForward::KeepAlive(control) => {
                                    enqueue_outbound(
                                        &session,
                                        &mut pending_outbound,
                                        control,
                                        &mut connected,
                                        &mut connection_generation,
                                    )?;
                                }
                                ClientForward::CloseSession => {
                                    match write_local_terminal_close(
                                        &mut terminal,
                                        &mut pending_local,
                                        framing,
                                    )? {
                                        LocalClose::Done => return Ok(()),
                                        LocalClose::Pending => close_after_local = true,
                                        LocalClose::InputGone => {
                                            pending_local = None;
                                            close_after_local = false;
                                            terminal_input_closed = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        if client_transport_error(
                            &error,
                            &session,
                            &mut connected,
                            &mut connection_generation,
                        )? {
                            break;
                        }
                        return Err(error);
                    }
                }
            }
        }

        // Forwarding -> client.
        while pending_outbound.is_empty() {
            let Some(packet) = forwarder.try_outbound().map_err(forward_error)? else {
                break;
            };
            progress = true;
            enqueue_outbound(
                &session,
                &mut pending_outbound,
                packet,
                &mut connected,
                &mut connection_generation,
            )?;
            if !pending_outbound.is_empty() {
                break;
            }
        }
        session.flush_bridge_outbound();
        if !progress {
            std::thread::sleep(IDLE);
        }
    }
}

/// Drain a wake channel, reporting whether anything was pending.
#[cfg(windows)]
fn drain_available(wake: &mut LocalStream) -> Result<bool, SessionError> {
    let mut buffer = [0u8; 64];
    let mut signalled = false;
    loop {
        match wake.read(&mut buffer) {
            Ok(0) => return Ok(signalled),
            Ok(_) => signalled = true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(signalled),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(SessionError::Io(error)),
        }
    }
}

#[allow(dead_code)]
fn enqueue_forwarding(
    forwarder: &Forwarder,
    pending: &mut VecDeque<Packet>,
    packet: Packet,
) -> Result<(), SessionError> {
    if pending.is_empty() {
        if let Some(packet) = forwarder.try_receive(packet).map_err(forward_error)? {
            pending.push_back(packet);
        }
    } else {
        debug_assert!(pending.len() < FORWARD_BACKLOG_CAPACITY);
        pending.push_back(packet);
    }
    Ok(())
}

fn flush_forwarding(
    forwarder: &Forwarder,
    pending: &mut VecDeque<Packet>,
) -> Result<(), SessionError> {
    #[cfg(unix)]
    forwarder
        .try_receive_queue(pending)
        .map_err(forward_error)?;
    #[cfg(windows)]
    {
        while let Some(packet) = pending.pop_front() {
            if let Some(packet) = forwarder.try_receive(packet).map_err(forward_error)? {
                pending.push_front(packet);
                break;
            }
        }
    }
    Ok(())
}

fn enqueue_outbound(
    session: &ActiveSession,
    pending: &mut VecDeque<Packet>,
    packet: Packet,
    connected: &mut bool,
    connection_generation: &mut u64,
) -> Result<(), SessionError> {
    if pending.is_empty() {
        if let Some(packet) = send_or_hold(session, packet, connected, connection_generation)? {
            pending.push_back(packet);
        }
    } else if packet.header() == TerminalPacketType::KeepAlive as u8
        && pending.len() == FORWARD_BACKLOG_CAPACITY
        && pending
            .back()
            .is_some_and(|queued| queued.header() == TerminalPacketType::KeepAlive as u8)
    {
        // Keep-alive acknowledgements are cumulative, so the newest response
        // supersedes an older unsent response without growing the queue. An
        // empty response says nothing the queued one does not.
        if !packet.payload().is_empty() {
            *pending.back_mut().expect("checked above") = packet;
        }
    } else {
        debug_assert!(pending.len() < FORWARD_BACKLOG_CAPACITY);
        pending.push_back(packet);
    }
    Ok(())
}

fn flush_outbound(
    session: &ActiveSession,
    pending: &mut VecDeque<Packet>,
    connected: &mut bool,
    connection_generation: &mut u64,
) -> Result<(), SessionError> {
    while let Some(packet) = pending.pop_front() {
        if let Some(packet) = send_or_hold(session, packet, connected, connection_generation)? {
            pending.push_front(packet);
            break;
        }
    }
    #[cfg(windows)]
    session.flush_bridge_outbound();
    Ok(())
}

fn send_or_hold(
    session: &ActiveSession,
    packet: Packet,
    connected: &mut bool,
    connection_generation: &mut u64,
) -> Result<Option<Packet>, SessionError> {
    match session.send_bridge_packet_owned(packet) {
        Ok(()) => Ok(None),
        Err((
            packet,
            SessionWriteError::BeforeReplay(SessionError::Connection(ConnError::Backpressure)),
        )) => Ok(Some(packet)),
        Err((packet, SessionWriteError::BeforeReplay(error))) => {
            if client_transport_error(&error, session, connected, connection_generation)? {
                Ok(Some(packet))
            } else {
                Err(error)
            }
        }
        Err((_packet, SessionWriteError::ReplayOwned(error))) => {
            if client_transport_error(&error, session, connected, connection_generation)? {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

/// Client-side transport failures are soft: keep the terminal alive so a
/// returning client can recover. Terminal / local I/O errors stay fatal.
fn client_transport_error(
    error: &SessionError,
    session: &ActiveSession,
    connected: &mut bool,
    connection_generation: &mut u64,
) -> Result<bool, SessionError> {
    let observed_generation = *connection_generation;
    match error {
        SessionError::Connection(ConnError::Io(io_error)) if connection_ended(io_error) => {
            note_client_drop(
                session,
                connected,
                connection_generation,
                observed_generation,
            )?;
            Ok(true)
        }
        SessionError::Connection(ConnError::Io(_))
        | SessionError::Connection(ConnError::Read(_)) => {
            note_client_drop(
                session,
                connected,
                connection_generation,
                observed_generation,
            )?;
            Ok(true)
        }
        SessionError::Io(io_error) if io_error.kind() == io::ErrorKind::InvalidData => {
            note_client_drop(
                session,
                connected,
                connection_generation,
                observed_generation,
            )?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn note_client_drop(
    session: &ActiveSession,
    connected: &mut bool,
    connection_generation: &mut u64,
    observed_generation: u64,
) -> Result<(), SessionError> {
    if session.mark_client_disconnected(observed_generation)? {
        if *connected {
            crate::diag::info("client transport lost; buffering for reconnect");
        }
        *connected = false;
    } else {
        (*connected, *connection_generation) = session.connection_state()?;
    }
    Ok(())
}

fn connection_ended(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::TimedOut
    )
}

/// One poll; returns the terminal, wake, forwarding wake and client events,
/// and whether any descriptor (forwarded sockets included) was ready.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn wait(
    terminal: &LocalStream,
    wake: &LocalStream,
    forward_wake: Option<&LocalStream>,
    client: Option<&std::net::TcpStream>,
    terminal_flags: Option<PollFlags>,
    client_policy: (PollFlags, Option<Duration>),
    fast_poll: Option<&et_net::forward::FastPollState>,
    socket_wake: Option<std::os::fd::BorrowedFd<'_>>,
) -> Result<(PollFlags, PollFlags, PollFlags, PollFlags, bool), SessionError> {
    let (client_flags, timeout) = client_policy;
    // Forwarding timers (parked accepts) and packets it already holds bound
    // the wait as well.
    let timeout = match fast_poll.and_then(et_net::forward::FastPollState::deadline) {
        Some(at) => {
            let until = at.saturating_duration_since(std::time::Instant::now());
            Some(timeout.map_or(until, |timeout| timeout.min(until)))
        }
        None => timeout,
    };
    let timeout = timeout.map(|duration| {
        Timespec::try_from(duration).expect("forwarding retry duration fits timespec")
    });
    let mut descriptors = Vec::with_capacity(8);
    descriptors.push(PollFd::new(wake, PollFlags::IN | PollFlags::HUP));
    let forward_wake_index = if let Some(forward_wake) = forward_wake {
        let index = descriptors.len();
        descriptors.push(PollFd::new(forward_wake, PollFlags::IN | PollFlags::HUP));
        Some(index)
    } else {
        None
    };
    // Queued terminal socket requests; the bridge drains it when it flushes.
    if let Some(socket_wake) = socket_wake.as_ref() {
        descriptors.push(PollFd::new(socket_wake, PollFlags::IN));
    }
    let terminal_index = descriptors.len();
    if let Some(flags) = terminal_flags {
        descriptors.push(PollFd::new(terminal, flags));
    }
    let client_index = descriptors.len();
    if let Some(client) = client {
        descriptors.push(PollFd::new(client, client_flags));
    }
    let fast_offset = descriptors.len();
    if let Some(fast_poll) = fast_poll {
        fast_poll.push_descriptors(&mut descriptors);
    }
    // poll() is never restarted by SA_RESTART; retry on EINTR instead of
    // tearing the session down when a signal interrupts the wait.
    let ready = loop {
        match poll(&mut descriptors, timeout.as_ref()) {
            Ok(ready) => break ready,
            Err(error) if error == rustix::io::Errno::INTR => {}
            Err(error) => return Err(SessionError::Io(io::Error::from(error))),
        }
    };
    if let Some(fast_poll) = fast_poll {
        fast_poll.record_revents(&descriptors[fast_offset..]);
    }
    let terminal_events = match terminal_flags {
        Some(_) => descriptors[terminal_index].revents(),
        None => PollFlags::empty(),
    };
    let forward_events = match forward_wake_index {
        Some(index) => descriptors[index].revents(),
        None => PollFlags::empty(),
    };
    Ok((
        terminal_events,
        descriptors[0].revents(),
        forward_events,
        descriptors
            .get(client_index)
            .filter(|_| client.is_some())
            .map(PollFd::revents)
            .unwrap_or(PollFlags::empty()),
        ready > 0,
    ))
}

#[cfg(unix)]
fn client_wait_policy(
    client_read_blocked: bool,
    forwarding_retry_pending: bool,
    client_buffered: bool,
) -> (PollFlags, Option<Duration>) {
    let client_flags = if client_read_blocked {
        PollFlags::HUP | PollFlags::ERR
    } else {
        PollFlags::IN | PollFlags::HUP | PollFlags::ERR
    };
    let timeout = if client_buffered && !client_read_blocked {
        Some(Duration::ZERO)
    } else if forwarding_retry_pending {
        Some(Duration::from_millis(10))
    } else if cfg!(target_os = "macos") {
        // Darwin can omit readiness for a closed socket, so keep rechecking.
        Some(Duration::from_millis(100))
    } else {
        // Every source wakes this loop through a descriptor or a deadline,
        // so an idle session sleeps until one does.
        None
    };
    (client_flags, timeout)
}

/// Add queued output to the client wait: poll for room for a pending frame,
/// at most until its live-write deadline. A completion that changed what the
/// loop waits on (lane capacity, connectivity) makes the next poll return
/// immediately.
#[cfg(unix)]
fn output_wait_policy(
    (mut client_flags, mut timeout): (PollFlags, Option<Duration>),
    deadline: Option<std::time::Instant>,
    wake: bool,
) -> (PollFlags, Option<Duration>) {
    if let Some(deadline) = deadline {
        client_flags |= PollFlags::OUT;
        timeout = wait_until(timeout, deadline);
    }
    if wake {
        timeout = Some(Duration::ZERO);
    }
    (client_flags, timeout)
}

/// Bound a poll `timeout` so the wait ends by `at`.
#[cfg(unix)]
fn wait_until(timeout: Option<Duration>, at: std::time::Instant) -> Option<Duration> {
    let until = at.saturating_duration_since(std::time::Instant::now());
    Some(timeout.map_or(until, |timeout| timeout.min(until)))
}

/// Upstream leaves the terminal out of `select()` while it cannot take the
/// terminal's output. poll() reports HUP whatever was asked, so a hung-up
/// terminal this pass neither reads nor writes stays out of the set rather
/// than waking the loop at once on every pass.
#[cfg(unix)]
fn terminal_poll_flags(
    accept_output: bool,
    local_write_pending: bool,
    hung_up: bool,
) -> Option<PollFlags> {
    if hung_up && !accept_output && !local_write_pending {
        return None;
    }
    let mut flags = PollFlags::HUP | PollFlags::ERR;
    if accept_output {
        flags |= PollFlags::IN;
    }
    if local_write_pending {
        flags |= PollFlags::OUT;
    }
    Some(flags)
}

fn forward_error(error: et_net::forward::ForwardError) -> SessionError {
    SessionError::Io(io::Error::other(error))
}

/// Bytes on the terminal socket when client input that flushed queued
/// output on interrupt is about to be written to the terminal, or `None`
/// when the input flushed nothing. The bridge writes the input first and
/// then drops at most this much output (see [`drain_discard_terminal`]): the
/// terminal emitted all of it before it could read the interrupt, so it is
/// stale, while anything it writes after that (the echo, a prompt) is not
/// read here. Upstream drains before it writes the input
/// (`TerminalServer.cpp` `runTerminal`, `drainDiscardReadableBytes` then
/// `writeProto`), so the terminal only sees the interrupt after the drain
/// and keeps forwarding the flood until then: with et.rs `etterminal` that
/// was 16 to 40 KB more output ahead of the prompt.
#[cfg(unix)]
fn interrupt_emitted(
    session: &ActiveSession,
    terminal: &LocalStream,
    buffered_bytes: usize,
) -> Result<Option<usize>, SessionError> {
    if !session.take_interrupt_drain()? {
        return Ok(None);
    }
    let emitted =
        rustix::io::ioctl_fionread(terminal).map_err(|error| SessionError::Io(error.into()))?;
    Ok(Some(
        usize::try_from(emitted)
            .unwrap_or(usize::MAX)
            .saturating_add(buffered_bytes),
    ))
}

/// Client input that flushed queued output on interrupt is reaching the
/// terminal. Drop the output the terminal emitted before it (including
/// packets this bridge holds): at most `emitted` bytes of the terminal socket,
/// so the stale tail of a flood does not follow the flush to the client.
/// Packets other than terminal output, such as exit status, are kept in
/// order for normal dispatch. Upstream `drainDiscardReadableBytes`
/// (`TerminalInterruptDrain.hpp`) and `drainDiscardJumphostTerminalBuffers`
/// (`TerminalServer.cpp`), which read until the socket is empty.
fn drain_discard_terminal(
    session: &ActiveSession,
    mode: BridgeMode,
    terminal: &mut LocalStream,
    decoder: &mut BufferedLocalPacketDecoder,
    pending_terminal: &mut Option<Packet>,
    held_terminal: &mut VecDeque<Packet>,
    emitted: usize,
) -> Result<(), SessionError> {
    let mut output = Vec::new();
    let mut preserved = VecDeque::new();
    let mut sort = |packet: Packet| {
        if et_core::flow_control::is_terminal_output(&packet) {
            output.push(packet);
        } else {
            preserved.push_back(packet);
        }
    };
    pending_terminal
        .take()
        .into_iter()
        .chain(held_terminal.drain(..))
        .for_each(&mut sort);
    // Whole packets are counted, prefix included, so a packet the decoder
    // had started before counts in full and the drain stops early, never late.
    let mut drained = 0usize;
    while drained < emitted.min(INTERRUPT_DRAIN_BYTES) {
        match read_terminal_packet(terminal, decoder) {
            Ok(Some(packet)) => {
                drained += LOCAL_PACKET_PREFIX + packet.wire_len();
                if let Some(packet) = accept_terminal_packet(session, mode, packet)? {
                    sort(packet);
                }
            }
            Ok(None) => break,
            // The bridge loop reads EOF again and ends the session there.
            Err(SessionError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        }
    }
    session.discard_drained_terminal(output)?;
    *held_terminal = preserved;
    Ok(())
}

fn read_terminal_packet(
    terminal: &mut LocalStream,
    decoder: &mut BufferedLocalPacketDecoder,
) -> Result<Option<Packet>, SessionError> {
    #[cfg(unix)]
    let result = decoder.read_from_fd(&*terminal);
    #[cfg(windows)]
    let result = decoder.read_from(terminal);
    match result {
        Ok(packet) => Ok(packet),
        Err(et_net::local_packet::LocalPacketError::Io(error)) => Err(SessionError::Io(error)),
        Err(error) => Err(SessionError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            error,
        ))),
    }
}

/// Terminal packets etserver may forward.
///
/// `TERMINAL_EXIT_STATUS` is dropped when the client did not set
/// `supports_exit_status`, because et-v7.0.0 aborts on unknown type 12.
fn accept_terminal_packet(
    session: &ActiveSession,
    mode: BridgeMode,
    packet: Packet,
) -> Result<Option<Packet>, SessionError> {
    let exit_status = packet.header() == TerminalPacketType::TerminalExitStatus as u8;
    if exit_status && !session.forwards_exit_status() {
        return Ok(None);
    }
    if mode == BridgeMode::Jumphost {
        return Ok(Some(jumphost_terminal_packet(session, packet)?));
    }
    if packet.is_encrypted()
        || (packet.header() != TerminalPacketType::TerminalBuffer as u8 && !exit_status)
    {
        return Err(SessionError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "terminal emitted an invalid packet",
        )));
    }
    Ok(Some(packet))
}

fn terminal_input_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

/// Normalize a client packet relayed towards the jump terminal.
///
/// Keep-alive acknowledgements are per-hop: the payload the client sent
/// refers to this hop's connection, so apply it here and relay a payload-less
/// keep-alive. The next hop (`etterminal --jump`) attaches its own sequence
/// for the destination, and a foreign sequence never crosses a hop.
fn jumphost_client_packet(session: &ActiveSession, packet: Packet) -> Result<Packet, SessionError> {
    if packet.header() != TerminalPacketType::KeepAlive as u8 {
        return Ok(packet);
    }
    if let Some(ack) = et_core::keepalive::decode_ack(packet.payload()) {
        session.acknowledge_delivery(ack)?;
    }
    Ok(Packet::new(TerminalPacketType::KeepAlive as u8, Vec::new()))
}

/// Normalize a jump-terminal packet relayed towards the client.
///
/// A keep-alive echo returning from the destination acknowledges the previous
/// hop; replace its payload with this hop's acknowledgement (when it carries
/// news) so the client can trim its own replay backup.
fn jumphost_terminal_packet(
    session: &ActiveSession,
    packet: Packet,
) -> Result<Packet, SessionError> {
    if packet.header() != TerminalPacketType::KeepAlive as u8 {
        return Ok(packet);
    }
    Ok(Packet::new(
        TerminalPacketType::KeepAlive as u8,
        session.keepalive_echo(None)?,
    ))
}

enum ClientForward {
    ToTerminal(Packet),
    KeepAlive(Packet),
    /// Upstream `runTerminal` writes a local `TERMINAL_CLOSE` and ends that
    /// session's terminal loop. The etserver process keeps running.
    CloseSession,
}

/// Classify a decrypted client packet for one terminal session.
///
/// Unknown types stay [`ClientTerminalDisposition::Reject`], which the bridge
/// turns into a connection-local [`SessionError`] (upstream `#848`).
fn client_terminal_disposition(header: u8) -> ClientTerminalDisposition {
    if header == TerminalPacketType::TerminalBuffer as u8
        || header == TerminalPacketType::TerminalInfo as u8
    {
        ClientTerminalDisposition::Relay
    } else if header == TerminalPacketType::KeepAlive as u8 {
        ClientTerminalDisposition::KeepAlive
    } else if header == TerminalPacketType::TerminalClose as u8 {
        ClientTerminalDisposition::CloseSession
    } else {
        ClientTerminalDisposition::Reject
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientTerminalDisposition {
    Relay,
    KeepAlive,
    CloseSession,
    Reject,
}

fn forward_client_packet(
    session: &ActiveSession,
    packet: Packet,
) -> Result<ClientForward, SessionError> {
    note_session_command(session, &packet);
    match client_terminal_disposition(packet.header()) {
        ClientTerminalDisposition::Relay => Ok(ClientForward::ToTerminal(packet)),
        ClientTerminalDisposition::KeepAlive => {
            // The echo acknowledges everything read from the client when that
            // is news, letting an et.rs client trim its own replay backup.
            // Upstream C++ clients never acknowledge and get empty echoes.
            let echo = session.keepalive_echo(et_core::keepalive::decode_ack(packet.payload()))?;
            Ok(ClientForward::KeepAlive(Packet::new(
                TerminalPacketType::KeepAlive as u8,
                echo,
            )))
        }
        ClientTerminalDisposition::CloseSession => Ok(ClientForward::CloseSession),
        ClientTerminalDisposition::Reject => Err(SessionError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "client sent an unsupported terminal packet",
        ))),
    }
}

fn note_session_command(session: &ActiveSession, packet: &Packet) {
    if packet.header() != TerminalPacketType::TerminalInfo as u8 {
        return;
    }
    let Ok(info) = TerminalInfo::decode(packet.payload()) else {
        return;
    };
    if info.command == Some(et_core::proto::terminal_info::Command::KillSession as i32)
        && info.commandversion == Some(et_core::SESSION_KILL_COMMAND_VERSION)
    {
        session.request_kill();
    }
}

fn finish_killed_session(session: &ActiveSession) {
    if !session.kill_requested() {
        return;
    }
    let _ = session.send_packet(
        TerminalPacketType::KeepAlive as u8,
        et_core::SESSION_KILL_ACK.as_bytes(),
    );
}

fn close_expired_disconnect(
    session: &ActiveSession,
    terminal: &mut LocalStream,
    pending_local: &mut Option<PendingLocalFrame>,
    connected: bool,
    framing: RouterFraming,
) -> Result<bool, SessionError> {
    let (live, _) = if connected {
        (true, 0)
    } else {
        session.connection_state()?
    };
    if !session.disconnect_deadline_reached(live) {
        return Ok(false);
    }
    let _ = write_local_terminal_close(terminal, pending_local, framing);
    Ok(true)
}

enum LocalClose {
    /// Frame is fully written; the bridge can end.
    Done,
    /// Frame is held until the terminal socket is writable.
    Pending,
    /// The pty is already gone. Keep reading so `TERMINAL_EXIT_STATUS` is
    /// not abandoned behind a failed close write.
    InputGone,
}

/// Write a local `TERMINAL_CLOSE` in the terminal's framing: upstream writes
/// the bare type byte, et.rs 0.0.43 and older terminals read a packet.
fn write_local_terminal_close(
    terminal: &mut LocalStream,
    pending_local: &mut Option<PendingLocalFrame>,
    framing: RouterFraming,
) -> Result<LocalClose, SessionError> {
    let packet = Packet::new(TerminalPacketType::TerminalClose as u8, Vec::new());
    let mut frame = PendingLocalFrame::new(packet, framing).map_err(SessionError::Io)?;
    match frame.try_write(terminal) {
        Ok(true) => Ok(LocalClose::Done),
        Ok(false) => {
            *pending_local = Some(frame);
            Ok(LocalClose::Pending)
        }
        Err(error) if terminal_input_gone(&error) => Ok(LocalClose::InputGone),
        Err(error) => Err(SessionError::Io(error)),
    }
}

#[cfg(unix)]
fn drain(wake: &mut LocalStream) -> Result<(), SessionError> {
    let mut buffer = [0u8; 64];
    loop {
        match wake.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(SessionError::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use prost::Message;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn bridge_services_inbound_while_forwarding_peer_refuses_to_read() {
        use et_net::connection::Connection;
        use et_net::local_packet::{read_local_packet, write_local_packet};
        use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
        use std::sync::mpsc;
        use std::thread;

        // Given: the actual jumphost bridge relays a large forwarding frame
        // into a tiny TCP window. The remote peer never drains that output.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        rustix::net::sockopt::set_socket_recv_buffer_size(&listener, 4096).unwrap();
        let server = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (client, _) = listener.accept().unwrap();
        let control = server.try_clone().unwrap();
        let connection = Connection::new_server(server, &[19; 32]);
        connection.shrink_transport_window_for_tests(4096).unwrap();
        let mut peer = Connection::new_client(client, &[19; 32]);
        let (terminal, mut terminal_peer) = et_net::local::wake_pair().unwrap();
        let session = Arc::new(ActiveSession::new(connection, &terminal, None).unwrap());
        rustix::net::sockopt::set_socket_send_buffer_size(
            session.try_clone_stream().unwrap().0,
            4096,
        )
        .unwrap();
        session.start_output();
        let bridge_session = Arc::clone(&session);
        let bridge = thread::spawn(move || {
            run_mode(
                bridge_session,
                terminal,
                Forwarder::start(Vec::new()).unwrap(),
                BridgeMode::Jumphost,
            )
        });
        let (sent_tx, sent_rx) = mpsc::sync_channel(1);
        let (received_tx, received_rx) = mpsc::sync_channel(1);
        let local = thread::spawn(move || {
            write_local_packet(
                &mut terminal_peer,
                &Packet::new(
                    TerminalPacketType::PortForwardData as u8,
                    vec![3; 60 * 1024],
                ),
            )
            .unwrap();
            sent_tx.send(()).unwrap();
            received_tx
                .send(read_local_packet(&mut terminal_peer))
                .unwrap();
        });

        // When: local output has entered the bridge, send input requiring a
        // local delivery before releasing any remote output drainage.
        sent_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        peer.write_packet(
            TerminalPacketType::TerminalInfo as u8,
            b"input-before-drain",
        )
        .unwrap();
        let received = received_rx.recv_timeout(Duration::from_secs(1));
        control.shutdown(Shutdown::Both).unwrap();
        session.shutdown().unwrap();
        local.join().unwrap();
        let _bridge_result = bridge.join().unwrap();

        // Then: the bridge delivered input without transport recovery.
        assert!(
            matches!(received, Ok(Ok(ref packet)) if packet.payload() == b"input-before-drain"),
            "bridge starved input behind forwarding output: {received:?}"
        );
    }

    enum WriteStep {
        Accept(usize),
        WouldBlock,
    }

    struct ScriptedWriter {
        steps: VecDeque<WriteStep>,
        bytes: Vec<u8>,
    }

    impl Write for ScriptedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self.steps.pop_front().expect("unexpected write") {
                WriteStep::Accept(limit) => {
                    let count = bytes.len().min(limit);
                    self.bytes.extend_from_slice(&bytes[..count]);
                    Ok(count)
                }
                WriteStep::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
            match self.steps.pop_front().expect("unexpected write") {
                WriteStep::Accept(limit) => {
                    let mut written = 0usize;
                    for buf in bufs {
                        let rem = limit.saturating_sub(written);
                        if rem == 0 {
                            break;
                        }
                        let n = buf.len().min(rem);
                        self.bytes.extend_from_slice(&buf[..n]);
                        written += n;
                    }
                    Ok(written)
                }
                WriteStep::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn local_frame_retains_partial_write_across_backpressure() {
        let packet = Packet::new(
            TerminalPacketType::TerminalBuffer as u8,
            b"ordered".to_vec(),
        );
        let mut upstream = vec![TerminalPacketType::TerminalBuffer as u8];
        upstream.extend_from_slice(&7i64.to_ne_bytes());
        upstream.extend_from_slice(b"ordered");
        for (framing, expected) in [
            (
                RouterFraming::Packets,
                et_net::local_packet::encode_local_packet(&packet).unwrap(),
            ),
            (RouterFraming::Upstream, upstream),
        ] {
            let mut pending = PendingLocalFrame::new(packet.clone(), framing).unwrap();
            let mut writer = ScriptedWriter {
                steps: VecDeque::from([
                    WriteStep::Accept(5),
                    WriteStep::WouldBlock,
                    WriteStep::Accept(usize::MAX),
                ]),
                bytes: Vec::new(),
            };

            assert!(!pending.try_write(&mut writer).unwrap());
            assert_eq!(writer.bytes, expected[..5]);
            assert!(pending.try_write(&mut writer).unwrap());
            assert_eq!(writer.bytes, expected, "{framing:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn pending_local_write_polls_both_terminal_directions() {
        let flags = terminal_poll_flags(true, true, false).unwrap();

        assert!(flags.contains(PollFlags::IN));
        assert!(flags.contains(PollFlags::OUT));
    }

    #[cfg(unix)]
    #[test]
    fn hung_up_terminal_is_polled_only_while_the_bridge_uses_it() {
        // poll() reports HUP for any polled descriptor, so an idle hung-up
        // terminal in the set would wake every pass.
        assert_eq!(terminal_poll_flags(false, false, true), None);
        assert!(terminal_poll_flags(false, false, false).is_some());
        assert!(terminal_poll_flags(true, false, true)
            .unwrap()
            .contains(PollFlags::IN));
        assert!(terminal_poll_flags(false, true, true)
            .unwrap()
            .contains(PollFlags::OUT));
    }

    #[cfg(unix)]
    #[test]
    fn forwarding_retry_timeout_does_not_suppress_client_reads_with_spill_capacity() {
        let (flags, timeout) = client_wait_policy(false, true, false);

        assert!(flags.contains(PollFlags::IN));
        assert_eq!(timeout, Some(Duration::from_millis(10)));
    }

    #[test]
    fn terminal_close_is_session_local_and_unknown_types_stay_rejected() {
        assert_eq!(TerminalPacketType::TerminalClose as u8, 11);
        assert_eq!(et_core::PROTOCOL_VERSION, 6);
        assert_eq!(
            client_terminal_disposition(TerminalPacketType::TerminalClose as u8),
            ClientTerminalDisposition::CloseSession
        );
        assert_eq!(
            client_terminal_disposition(TerminalPacketType::TerminalBuffer as u8),
            ClientTerminalDisposition::Relay
        );
        assert_eq!(
            client_terminal_disposition(TerminalPacketType::KeepAlive as u8),
            ClientTerminalDisposition::KeepAlive
        );
        assert_eq!(
            client_terminal_disposition(4),
            ClientTerminalDisposition::Reject
        );
        // Type 12 is terminal -> server. A client that sends it is still rejected.
        assert_eq!(
            client_terminal_disposition(TerminalPacketType::TerminalExitStatus as u8),
            ClientTerminalDisposition::Reject
        );
    }

    #[test]
    fn exit_status_is_forwarded_only_when_the_client_opted_in() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || std::net::TcpStream::connect(address).unwrap());
        let (stream, _) = listener.accept().unwrap();
        let _peer = peer.join().unwrap();
        let (terminal, _terminal_peer) = et_net::local::wake_pair().unwrap();
        let session = ActiveSession::new(
            et_net::connection::Connection::new_server(stream, &[7; 32]),
            &terminal,
            None,
        )
        .unwrap();
        let packet = Packet::new(
            TerminalPacketType::TerminalExitStatus as u8,
            et_core::proto::TerminalExitStatus {
                exitcode: Some(143),
            }
            .encode_to_vec(),
        );
        assert!(accept_terminal_packet(
            &session,
            BridgeMode::Terminal(RouterFraming::Upstream),
            packet.clone()
        )
        .unwrap()
        .is_none());
        session.set_forward_exit_status(true);
        let forwarded = accept_terminal_packet(
            &session,
            BridgeMode::Terminal(RouterFraming::Upstream),
            packet,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            forwarded.header(),
            TerminalPacketType::TerminalExitStatus as u8
        );
    }

    #[cfg(unix)]
    #[test]
    fn full_forwarding_spill_stops_polling_client_readability() {
        let (flags, timeout) = client_wait_policy(true, true, false);

        assert!(!flags.contains(PollFlags::IN));
        assert_eq!(timeout, Some(Duration::from_millis(10)));
    }

    /// An idle session's thread used to keep every object its last burst
    /// freed in its allocator cache, ~70 KiB per session in `etserver`.
    #[cfg(target_os = "linux")]
    #[test]
    fn quiet_bridge_returns_its_thread_cache() {
        use et_net::connection::Connection;
        use et_net::local_packet::write_local_packet;
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        use std::thread;
        use tikv_jemalloc_ctl::{Access, AsName};

        // Given: a bridge that relayed terminal output to its client.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (client, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (terminal, mut terminal_peer) = et_net::local::wake_pair().unwrap();
        let session = Arc::new(
            ActiveSession::new(Connection::new_server(server, &[23; 32]), &terminal, None).unwrap(),
        );
        let mut peer = Connection::new_client(client, &[23; 32]);
        session.start_output();
        let bridge_session = Arc::clone(&session);
        let bridge = thread::spawn(move || {
            let _ = run_mode(
                bridge_session,
                terminal,
                Forwarder::start(Vec::new()).unwrap(),
                BridgeMode::Jumphost,
            );
            let enabled: bool = b"thread.tcache.enabled\0".name().read().unwrap();
            enabled
        });
        write_local_packet(
            &mut terminal_peer,
            &Packet::new(TerminalPacketType::TerminalBuffer as u8, vec![7; 4096]),
        )
        .unwrap();
        assert_eq!(peer.read_packet().unwrap().payload(), &[7; 4096][..]);

        // When: the session stays quiet past the release delay.
        thread::sleep(crate::idle_memory::IDLE_RELEASE_DELAY + Duration::from_millis(500));
        session.shutdown().unwrap();

        // Then: the bridge thread had handed its cache back.
        assert!(!bridge.join().unwrap(), "idle bridge kept its thread cache");
    }
}
