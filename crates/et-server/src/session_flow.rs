use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::sync::{Arc, Weak};
use std::sync::{Condvar, Mutex};
#[cfg(unix)]
use std::time::Instant;

use et_core::flow_control::{
    is_terminal_output, FlowControlMode, OutputLane, OutputQueue, QueuePushError,
};
use et_core::packet::Packet;
use et_net::connection::ConnError;

#[cfg(windows)]
use super::SessionWriteError;
use super::{ActiveSession, SessionError, FLOW_CONTROL_BUFFER_BYTES};

/// Unsent output staged while the client is connected, summed over both
/// output lanes. Upstream's `TerminalServer` WriteBuffer caps this at 16 MB,
/// but the queue only has to keep the transport fed between writes (its
/// unsent bytes are bounded by `TCP_NOTSENT_LOWAT` on Linux); anything beyond
/// that is resident memory that only grows when the client is slower than
/// the producer, and stale output Ctrl+C must discard. The producer is held
/// back by terminal/pipe backpressure instead of the daemon heap. This bounds
/// admission: output staged while disconnected drains after reconnection
/// rather than being evicted.
pub(super) const CONNECTED_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
/// `OutputQueue` bounds its terminal and control lanes independently, so
/// terminal floods never starve keepalives or forwarding. Each connected lane
/// gets half of [`CONNECTED_OUTPUT_BYTES`]; 1 MiB still spans several
/// transport send-buffer refills and admits the largest single packet a
/// terminal or jump terminal relays.
const CONNECTED_LANE_BYTES: usize = CONNECTED_OUTPUT_BYTES / 2;
/// Terminal output the bridge reads ahead while a default-buffered client is
/// connected. Admission still takes one packet up to the whole lane, but
/// the bridge stops reading the terminal past this, so a keystroke echo
/// waits behind less flood: during a `yes` flood, echo dropped from about
/// 25 to 15 ms against reading up to the 1 MiB lane, throughput unchanged.
/// Eight times the unsent-byte bound still keeps the transport fed.
const CONNECTED_TERMINAL_READ_AHEAD: usize = 256 * 1024;
/// Per-lane bound while no client is connected; both lanes together may
/// stage twice this until reconnection.
const DISCONNECTED_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

#[cfg(test)]
#[path = "session_flow_hook.rs"]
mod test_hook;
#[path = "session_flow_write.rs"]
pub(super) mod writer;
#[cfg(test)]
pub(super) use writer::FlowWriteResult;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopMode {
    Running,
    Graceful,
    Hard,
}

struct WriterState {
    queue: OutputQueue,
    connected: bool,
    paused: bool,
    in_flight: bool,
    pending_live_in_flight: Vec<Packet>,
    pending_live_direct: bool,
    bridge_waiting: BridgeWait,
    stop: StopMode,
    unrecoverable: bool,
    default_buffering: bool,
    input: et_core::output_interrupt::InterruptInput,
    /// An interrupt flush dropped output, so the bridge must drain and
    /// discard what the terminal already emitted before it delivers that
    /// input (upstream `drainDiscardReadableBytes`).
    interrupt_drain: bool,
    /// A blocking writer is parked in [`FlowControl::next_item`]. Only it
    /// needs an enqueue wake: the Unix session loop pumps output itself, and
    /// an unconditional notify costs a futex syscall per packet.
    writer_waiting: bool,
}

/// Refusals the bridge is waiting on; a writer completion signals it once the
/// matching condition clears.
#[derive(Default)]
struct BridgeWait {
    /// The terminal lane refused output.
    terminal: bool,
    /// The control lane (forwarding, keepalive, ...) refused a packet.
    control: bool,
    /// Exit status is held until all preceding output has drained.
    drain: bool,
}

impl WriterState {
    fn has_pending_live(&self) -> bool {
        !self.pending_live_in_flight.is_empty() || self.pending_live_direct
    }

    fn set_connected(&mut self, connected: bool) {
        self.connected = connected;
        if self.default_buffering {
            self.queue.set_limit(if connected {
                CONNECTED_LANE_BYTES
            } else {
                DISCONNECTED_OUTPUT_BYTES
            });
        }
    }

    fn wait_for_lane(&mut self, packet: &Packet) {
        if is_terminal_output(packet) {
            self.bridge_waiting.terminal = true;
        } else {
            self.bridge_waiting.control = true;
        }
    }

    /// Terminal bytes past which the bridge stops reading the terminal, if
    /// that is below the lane bound.
    fn terminal_read_ahead(&self) -> Option<usize> {
        (self.default_buffering && self.connected).then_some(CONNECTED_TERMINAL_READ_AHEAD)
    }

    /// Clears the bridge waits whose refusal has cleared and reports whether
    /// any did. Each refused lane resumes on its own occupancy: half of its
    /// byte budget and packet slots free, so a saturated stream refills in
    /// batches; a fully drained queue releases every wait.
    fn take_ready_bridge_wait(&mut self) -> bool {
        let resume_bytes = (self.queue.limit() / 2).max(32 * 1024);
        let drained = self.queue.is_empty();
        let mut ready = false;
        if self.bridge_waiting.terminal
            && (drained
                || (self.queue.can_resume(OutputLane::Terminal, resume_bytes)
                    && self
                        .terminal_read_ahead()
                        .is_none_or(|ahead| self.queue.terminal_bytes() <= ahead / 2)))
        {
            self.bridge_waiting.terminal = false;
            ready = true;
        }
        if self.bridge_waiting.control
            && (drained || self.queue.can_resume(OutputLane::Control, resume_bytes))
        {
            self.bridge_waiting.control = false;
            ready = true;
        }
        if self.bridge_waiting.drain && drained {
            self.bridge_waiting.drain = false;
            ready = true;
        }
        ready
    }
}

pub(super) struct FlowControl {
    state: Mutex<WriterState>,
    wake: Condvar,
    #[cfg(test)]
    enqueue_hook: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}

impl FlowControl {
    pub(super) fn new(mode: FlowControlMode) -> Self {
        Self::with_limit(mode, FLOW_CONTROL_BUFFER_BYTES)
    }

    pub(super) fn new_default() -> Self {
        Self::with_limit(FlowControlMode::Backpressure, CONNECTED_LANE_BYTES)
    }

    fn with_limit(mode: FlowControlMode, limit: usize) -> Self {
        Self {
            state: Mutex::new(WriterState {
                queue: OutputQueue::new(mode, limit),
                connected: true,
                paused: false,
                in_flight: false,
                pending_live_in_flight: Vec::new(),
                pending_live_direct: false,
                bridge_waiting: BridgeWait::default(),
                stop: StopMode::Running,
                unrecoverable: false,
                default_buffering: limit == CONNECTED_LANE_BYTES,
                input: et_core::output_interrupt::InterruptInput::default(),
                interrupt_drain: false,
                writer_waiting: false,
            }),
            wake: Condvar::new(),
            #[cfg(test)]
            enqueue_hook: Mutex::new(None),
        }
    }

    pub(super) fn enqueue(&self, packet: Packet) -> Result<(), SessionError> {
        self.enqueue_owned(packet).map_err(|(_, error)| error)
    }

    pub(super) fn enqueue_owned(&self, packet: Packet) -> Result<(), (Packet, SessionError)> {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => return Err((packet, SessionError::Unavailable)),
        };
        if state.stop != StopMode::Running {
            return Err((packet, SessionError::Unavailable));
        }
        // The client may exit as soon as it sees status. Do not let the
        // fair control lane overtake preceding terminal output. The bridge
        // retains this packet and retries after the writer's completion wake.
        if packet.header() == et_core::proto::TerminalPacketType::TerminalExitStatus as u8
            && (state.in_flight || state.has_pending_live() || !state.queue.is_empty())
        {
            state.bridge_waiting.drain = true;
            return Err((packet, SessionError::Connection(ConnError::Backpressure)));
        }
        let was_empty = state.queue.is_empty();
        match state.queue.push(packet) {
            Ok(()) => {
                #[cfg(test)]
                self.run_enqueue_hook();
                let should_wake = was_empty && !state.in_flight && state.writer_waiting;
                drop(state);
                if should_wake {
                    self.wake.notify_one();
                }
                Ok(())
            }
            Err(QueuePushError::Full(packet)) => {
                state.wait_for_lane(&packet);
                Err((packet, SessionError::Connection(ConnError::Backpressure)))
            }
            Err(QueuePushError::Oversized(packet)) => {
                Err((packet, SessionError::Connection(ConnError::PacketTooLarge)))
            }
        }
    }

    /// Windows bridge output: writes directly while nothing is queued or in
    /// flight, otherwise stages the packet for the writer thread.
    #[cfg(windows)]
    pub(super) fn enqueue_bridge_owned(
        &self,
        session: &ActiveSession,
        packet: Packet,
    ) -> Result<(), (Packet, SessionWriteError)> {
        let map_before_replay = |(packet, error)| (packet, SessionWriteError::BeforeReplay(error));
        #[cfg(test)]
        if self.enqueue_hook.lock().unwrap().is_some()
            || session.prepared_write_hook.lock().unwrap().is_some()
        {
            return self.enqueue_owned(packet).map_err(map_before_replay);
        }
        if session.recovering.load(Ordering::Acquire) {
            return self.enqueue_owned(packet).map_err(map_before_replay);
        }
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return Err((
                    packet,
                    SessionWriteError::BeforeReplay(SessionError::Unavailable),
                ));
            }
        };
        if state.stop != StopMode::Running {
            return Err((
                packet,
                SessionWriteError::BeforeReplay(SessionError::Unavailable),
            ));
        }
        if packet.header() == et_core::proto::TerminalPacketType::TerminalExitStatus as u8
            && (state.in_flight || state.has_pending_live() || !state.queue.is_empty())
        {
            state.bridge_waiting.drain = true;
            return Err((
                packet,
                SessionWriteError::BeforeReplay(SessionError::Connection(ConnError::Backpressure)),
            ));
        }
        let is_forward_data = matches!(
            packet.header(),
            h if h == et_core::proto::TerminalPacketType::PortForwardData as u8
                || h == et_core::proto::TerminalPacketType::TerminalBuffer as u8
        );
        let was_empty = state.queue.is_empty();
        if was_empty
            && !state.in_flight
            && !state.has_pending_live()
            && state.connected
            && !state.paused
            && packet.header() != et_core::proto::TerminalPacketType::TerminalExitStatus as u8
        {
            if let Ok(_write_serial) = session.write_serial.try_lock() {
                if let Ok(mut connection) = session.connection.try_lock() {
                    if !connection.write_pending() {
                        match state.queue.push(packet) {
                            Ok(()) => {}
                            Err(QueuePushError::Full(packet)) => {
                                state.wait_for_lane(&packet);
                                return Err((
                                    packet,
                                    SessionWriteError::BeforeReplay(SessionError::Connection(
                                        ConnError::Backpressure,
                                    )),
                                ));
                            }
                            Err(QueuePushError::Oversized(packet)) => {
                                return Err((
                                    packet,
                                    SessionWriteError::BeforeReplay(SessionError::Connection(
                                        ConnError::PacketTooLarge,
                                    )),
                                ));
                            }
                        }
                        let packet = state.queue.take().expect("just pushed");
                        match connection
                            .start_write_packet_owned_unprobed(packet.header(), packet.payload())
                        {
                            Ok(()) if !connection.write_pending() => {
                                let connected = connection.connected();
                                drop(connection);
                                drop(_write_serial);
                                state.queue.complete(&packet);
                                if !connected {
                                    state.set_connected(false);
                                }
                                return Ok(());
                            }
                            Ok(()) => {
                                drop(connection);
                                drop(_write_serial);
                                state.pending_live_in_flight.push(packet);
                                let should_wake = !is_forward_data && state.writer_waiting;
                                drop(state);
                                if should_wake {
                                    self.wake.notify_one();
                                }
                                return Ok(());
                            }
                            Err(et_net::connection::WritePacketError::BeforeReplay(
                                ConnError::Backpressure,
                            )) => {
                                state.queue.restore_front(packet);
                                drop(connection);
                                drop(_write_serial);
                                let should_wake = state.writer_waiting;
                                drop(state);
                                if should_wake {
                                    self.wake.notify_one();
                                }
                                return Ok(());
                            }
                            Err(error) => {
                                connection.disconnect();
                                drop(connection);
                                drop(_write_serial);
                                state.queue.complete(&packet);
                                state.set_connected(false);
                                let write_error = match error {
                                    et_net::connection::WritePacketError::BeforeReplay(error) => {
                                        SessionWriteError::BeforeReplay(SessionError::Connection(
                                            error,
                                        ))
                                    }
                                    et_net::connection::WritePacketError::ReplayOwned(error) => {
                                        SessionWriteError::ReplayOwned(SessionError::Connection(
                                            error,
                                        ))
                                    }
                                };
                                return Err((packet, write_error));
                            }
                        }
                    }
                }
            }
        }
        match state.queue.push(packet) {
            Ok(()) => {
                let should_wake =
                    !state.in_flight && !is_forward_data && was_empty && state.writer_waiting;
                drop(state);
                if should_wake {
                    self.wake.notify_one();
                }
                Ok(())
            }
            Err(QueuePushError::Full(packet)) => {
                state.wait_for_lane(&packet);
                Err((
                    packet,
                    SessionWriteError::BeforeReplay(SessionError::Connection(
                        ConnError::Backpressure,
                    )),
                ))
            }
            Err(QueuePushError::Oversized(packet)) => Err((
                packet,
                SessionWriteError::BeforeReplay(SessionError::Connection(
                    ConnError::PacketTooLarge,
                )),
            )),
        }
    }

    #[cfg(windows)]
    pub(super) fn flush_bridge_wake(&self) {
        if let Ok(state) = self.state.lock() {
            if (state.has_pending_live() || !state.queue.is_empty())
                && !state.in_flight
                && state.connected
                && !state.paused
                && state.writer_waiting
            {
                drop(state);
                self.wake.notify_one();
            }
        }
    }

    pub(super) fn observe_input(&self, bytes: &[u8]) -> Result<(), SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        if state.input.feed(bytes) && state.queue.flush_terminal_on_interrupt() > 0 {
            state.interrupt_drain = true;
        }
        self.wake.notify_all();
        Ok(())
    }

    /// Whether input observed since the last call flushed output on
    /// interrupt, so the bridge must drain the terminal before writing it.
    pub(super) fn take_interrupt_drain(&self) -> Result<bool, SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        Ok(std::mem::take(&mut state.interrupt_drain))
    }

    /// Queue terminal output drained after an interrupt flush and drop
    /// every droppable terminal byte; see
    /// [`OutputQueue::discard_drained_terminal`].
    pub(super) fn discard_drained_terminal(
        &self,
        drained: Vec<Packet>,
    ) -> Result<(), SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        state.queue.discard_drained_terminal(drained);
        Ok(())
    }

    pub(super) fn can_accept_terminal(&self, bytes: usize) -> Result<bool, SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        let ok = state.stop == StopMode::Running
            && state.queue.can_accept_terminal(bytes)
            && state
                .terminal_read_ahead()
                .is_none_or(|ahead| state.queue.terminal_bytes().saturating_add(bytes) <= ahead);
        if !ok {
            state.bridge_waiting.terminal = true;
        }
        Ok(ok)
    }

    pub(super) fn pause(&self) -> Result<(), SessionError> {
        let mut state = self.state.lock().map_err(|_| SessionError::Unavailable)?;
        state.paused = true;
        let state = match self.wake.wait_while(state, |state| state.in_flight) {
            Ok(state) => state,
            Err(error) => {
                error.into_inner().paused = false;
                self.wake.notify_all();
                return Err(SessionError::Unavailable);
            }
        };
        drop(state);
        Ok(())
    }

    pub(super) fn resume(&self, connected: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.set_connected(connected);
            state.paused = false;
            if !connected && state.stop == StopMode::Graceful {
                state.unrecoverable = true;
                state.stop = StopMode::Hard;
            }
            self.wake.notify_all();
        }
    }

    pub(super) fn disconnected(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.set_connected(false);
            self.wake.notify_all();
        }
    }

    pub(super) fn stop_gracefully(&self) {
        if let Ok(mut state) = self.state.lock() {
            // A recovery pause owns the connection snapshot until its permit
            // installs the candidate (or safely abandons it). Terminal EOF
            // must not bypass that pause and drain queued output onto the old
            // stream; RecoverPermit::drop resumes the writer atomically.
            if state.stop == StopMode::Running {
                if state.connected || state.paused {
                    state.stop = StopMode::Graceful;
                } else {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
                self.wake.notify_all();
            }
        }
    }

    pub(super) fn unrecoverable(&self) -> bool {
        self.state.lock().map_or(true, |state| state.unrecoverable)
    }

    pub(super) fn stop_hard(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.stop = StopMode::Hard;
            self.wake.notify_all();
        }
    }

    #[cfg(all(test, windows))]
    pub(super) fn wait_in_flight(&self) {
        let state = self.state.lock().unwrap();
        drop(
            self.wake
                .wait_while(state, |state| !state.in_flight)
                .unwrap(),
        );
    }

    #[cfg(test)]
    pub(super) fn wait_for_stop(&self, graceful: bool) {
        let state = self.state.lock().unwrap();
        drop(
            self.wake
                .wait_while(state, |state| {
                    state.stop
                        != if graceful {
                            StopMode::Graceful
                        } else {
                            StopMode::Hard
                        }
                })
                .unwrap(),
        );
    }

    pub(super) fn is_hard_stopped(&self) -> bool {
        self.state
            .lock()
            .map_or(true, |state| state.stop == StopMode::Hard)
    }

    #[cfg(test)]
    pub(super) fn next_packet(&self) -> Option<Packet> {
        match self.next_item() {
            Some(TakenItem::Single(packet, _)) => Some(packet),
            Some(TakenItem::Batch(mut batch)) => batch.pop(),
            Some(TakenItem::DirectLive) | None => None,
        }
    }

    fn next_item(&self) -> Option<TakenItem> {
        let mut state = self.state.lock().ok()?;
        state.writer_waiting = true;
        let mut state = self.wake.wait_while(state, writer_must_wait).ok()?;
        state.writer_waiting = false;
        self.take_item(&mut state, true)
    }

    fn take_item(&self, state: &mut WriterState, terminal: bool) -> Option<TakenItem> {
        match state.stop {
            StopMode::Hard => None,
            StopMode::Graceful if state.queue.is_empty() && !state.has_pending_live() => None,
            StopMode::Running | StopMode::Graceful => {
                if state.pending_live_direct {
                    state.pending_live_direct = false;
                    state.in_flight = true;
                    #[cfg(test)]
                    self.wake.notify_all();
                    return Some(TakenItem::DirectLive);
                }
                if !state.pending_live_in_flight.is_empty() {
                    let mut batch = std::mem::take(&mut state.pending_live_in_flight);
                    state.in_flight = true;
                    #[cfg(test)]
                    self.wake.notify_all();
                    return Some(if batch.len() == 1 {
                        TakenItem::Single(batch.pop().expect("len == 1"), true)
                    } else {
                        TakenItem::Batch(batch)
                    });
                }
                let packet = if terminal {
                    state.queue.take()?
                } else {
                    state.queue.take_control()?
                };
                state.in_flight = true;
                #[cfg(test)]
                self.wake.notify_all();
                Some(TakenItem::Single(packet, false))
            }
        }
    }

    #[cfg(all(test, unix))]
    fn has_enqueue_hook(&self) -> bool {
        self.enqueue_hook.lock().is_ok_and(|hook| hook.is_some())
    }

    /// Take the next single packet or vectored batch of non-interruptible
    /// packets for [`OutputPump`]. Avoids asking the connection for
    /// `output_window_blocked` when no terminal output is queued.
    #[cfg(unix)]
    fn try_take_pump_batch(
        &self,
        terminal_allowed: Option<bool>,
        pipe_mode: bool,
        out: &mut Vec<Packet>,
    ) -> PumpTake {
        const MAX_WRITE_BATCH_PACKETS: usize = 8;
        const MAX_WRITE_BATCH_BYTES: usize = 256 * 1024;
        let Ok(mut state) = self.state.lock() else {
            return PumpTake::Empty {
                terminal_waiting: false,
            };
        };
        if writer_must_wait(&mut state) {
            return PumpTake::Empty {
                terminal_waiting: state.queue.terminal_bytes() > 0,
            };
        }
        match state.stop {
            StopMode::Hard => PumpTake::Empty {
                terminal_waiting: false,
            },
            StopMode::Graceful if state.queue.is_empty() && !state.has_pending_live() => {
                PumpTake::Empty {
                    terminal_waiting: false,
                }
            }
            StopMode::Running | StopMode::Graceful => {
                if state.pending_live_direct {
                    state.pending_live_direct = false;
                    state.in_flight = true;
                    #[cfg(test)]
                    self.wake.notify_all();
                    return PumpTake::DirectLive;
                }
                if !state.pending_live_in_flight.is_empty() {
                    *out = std::mem::take(&mut state.pending_live_in_flight);
                    state.in_flight = true;
                    #[cfg(test)]
                    self.wake.notify_all();
                    return PumpTake::PendingLive;
                }
                let has_terminal = state.queue.terminal_bytes() > 0;
                if terminal_allowed.is_none() && has_terminal {
                    return PumpTake::NeedWindowCheck;
                }
                let allow_terminal = terminal_allowed.unwrap_or(true);
                let Some(first) = (if allow_terminal {
                    state.queue.take()
                } else {
                    state.queue.take_control()
                }) else {
                    return PumpTake::Empty {
                        terminal_waiting: has_terminal,
                    };
                };
                state.in_flight = true;
                #[cfg(test)]
                self.wake.notify_all();
                out.clear();
                let batchable = pipe_mode || !is_terminal_output(&first);
                let mut total_bytes = first.payload().len();
                out.push(first);
                let can_batch_more = if pipe_mode {
                    true
                } else {
                    !allow_terminal || state.queue.terminal_bytes() == 0
                };
                if batchable && can_batch_more {
                    while out.len() < MAX_WRITE_BATCH_PACKETS && total_bytes < MAX_WRITE_BATCH_BYTES
                    {
                        let next = if pipe_mode && allow_terminal {
                            state.queue.take()
                        } else {
                            state.queue.take_control()
                        };
                        let Some(packet) = next else {
                            break;
                        };
                        total_bytes += packet.payload().len();
                        out.push(packet);
                    }
                }
                PumpTake::Ready
            }
        }
    }

    /// Claim exclusive in-flight ownership for a direct zero-copy slice write
    /// when the queue is completely empty and active.
    #[cfg(unix)]
    fn try_begin_direct_live(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.stop != StopMode::Running
            || !state.connected
            || state.paused
            || state.in_flight
            || state.has_pending_live()
            || !state.queue.is_empty()
        {
            return false;
        }
        state.in_flight = true;
        true
    }

    #[cfg(unix)]
    fn abort_direct_live(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            if state.paused || state.stop != StopMode::Running || cfg!(test) {
                self.wake.notify_all();
            }
        }
    }

    #[cfg(unix)]
    fn finish_direct_live(&self, connected: bool, disconnected_err: bool, fatal: bool) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return true;
        };
        state.in_flight = false;
        if fatal {
            state.set_connected(false);
            state.stop = StopMode::Hard;
        } else if disconnected_err || !connected {
            state.set_connected(false);
            if state.stop == StopMode::Graceful {
                state.unrecoverable = true;
                state.stop = StopMode::Hard;
            }
        } else {
            state.set_connected(true);
        }
        let should_signal = state.take_ready_bridge_wait()
            || !connected
            || disconnected_err
            || fatal
            || state.stop == StopMode::Hard;
        if state.paused
            || state.stop != StopMode::Running
            || !connected
            || disconnected_err
            || fatal
            || cfg!(test)
        {
            self.wake.notify_all();
        }
        should_signal
    }

    /// The session loop stopped while one or more frames were still partly on
    /// the wire. The blocking drain that follows finishes them first.
    #[cfg(unix)]
    pub(super) fn hand_back_live_batch(&self, batch: Vec<Packet>) {
        if let Ok(mut state) = self.state.lock() {
            debug_assert!(state.pending_live_in_flight.is_empty());
            state.pending_live_in_flight = batch;
            state.in_flight = false;
            self.wake.notify_all();
        }
    }

    #[cfg(unix)]
    fn hand_back_live_direct(&self) {
        if let Ok(mut state) = self.state.lock() {
            debug_assert!(!state.pending_live_direct);
            state.pending_live_direct = true;
            state.in_flight = false;
            self.wake.notify_all();
        }
    }

    #[cfg(unix)]
    fn restore_unadmitted_tail(&self, unadmitted: Vec<Packet>) {
        if let Ok(mut state) = self.state.lock() {
            for packet in unadmitted.into_iter().rev() {
                state.queue.restore_front(packet);
            }
        }
    }

    /// The session loop took `packet` but the transport had no room to start
    /// its frame: put it back at the front, still droppable on interrupt.
    #[cfg(unix)]
    fn return_unstarted(&self, packet: Packet) {
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            state.queue.restore_front(packet);
            if state.paused {
                self.wake.notify_all();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn complete(
        &self,
        packet: Packet,
        result: &writer::FlowWriteResult,
        connected: bool,
    ) -> bool {
        self.complete_with_signal(packet, result, connected).0
    }

    pub(super) fn complete_with_signal(
        &self,
        packet: Packet,
        result: &writer::FlowWriteResult,
        connected: bool,
    ) -> (bool, bool) {
        let Ok(mut state) = self.state.lock() else {
            return (false, true);
        };
        state.in_flight = false;
        state.set_connected(connected);
        match result {
            writer::FlowWriteResult::Delivered => {
                state.queue.complete(&packet);
                if !connected && state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::BeforeReplay(_error) => {
                state.queue.restore_front(packet);
                state.set_connected(false);
                if state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::ReplayOwned(_error) => {
                state.queue.complete(&packet);
                state.set_connected(false);
                if state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::Fatal(error) => {
                state.queue.complete(&packet);
                crate::diag::info(format!("flow-control writer stopped: {error}"));
                state.stop = StopMode::Hard;
            }
        }
        // Wake a backpressured bridge once the lane that refused it has room
        // for a batch (see `take_ready_bridge_wait`), not after every
        // delivered packet.
        let should_signal = state.take_ready_bridge_wait()
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || state.stop == StopMode::Hard;
        if state.paused
            || state.stop != StopMode::Running
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || cfg!(test)
        {
            self.wake.notify_all();
        }
        (state.stop != StopMode::Hard, should_signal)
    }

    pub(super) fn complete_batch_with_signal(
        &self,
        mut packets: Vec<Packet>,
        admitted: usize,
        result: &writer::FlowWriteResult,
        connected: bool,
    ) -> (bool, bool) {
        let Ok(mut state) = self.state.lock() else {
            return (false, true);
        };
        state.in_flight = false;
        state.set_connected(connected);
        let unadmitted = packets.split_off(admitted.min(packets.len()));
        for packet in unadmitted.into_iter().rev() {
            state.queue.restore_front(packet);
        }
        match result {
            writer::FlowWriteResult::Delivered => {
                for packet in &packets {
                    state.queue.complete(packet);
                }
                if !connected && state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::BeforeReplay(_error) => {
                for packet in packets.into_iter().rev() {
                    state.queue.restore_front(packet);
                }
                state.set_connected(false);
                if state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::ReplayOwned(_error) => {
                for packet in &packets {
                    state.queue.complete(packet);
                }
                state.set_connected(false);
                if state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::Fatal(error) => {
                for packet in &packets {
                    state.queue.complete(packet);
                }
                crate::diag::info(format!("flow-control writer stopped: {error}"));
                state.stop = StopMode::Hard;
            }
        }
        let should_signal = state.take_ready_bridge_wait()
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || state.stop == StopMode::Hard;
        if state.paused
            || state.stop != StopMode::Running
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || cfg!(test)
        {
            self.wake.notify_all();
        }
        (state.stop != StopMode::Hard, should_signal)
    }

    pub(super) fn complete_direct_with_signal(
        &self,
        result: &writer::FlowWriteResult,
        connected: bool,
    ) -> (bool, bool) {
        let Ok(mut state) = self.state.lock() else {
            return (false, true);
        };
        state.in_flight = false;
        state.set_connected(connected);
        match result {
            writer::FlowWriteResult::Delivered => {
                if !connected && state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::BeforeReplay(_error)
            | writer::FlowWriteResult::ReplayOwned(_error) => {
                state.set_connected(false);
                if state.stop == StopMode::Graceful {
                    state.unrecoverable = true;
                    state.stop = StopMode::Hard;
                }
            }
            writer::FlowWriteResult::Fatal(error) => {
                crate::diag::info(format!("flow-control writer stopped: {error}"));
                state.stop = StopMode::Hard;
            }
        }
        let should_signal = state.take_ready_bridge_wait()
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || state.stop == StopMode::Hard;
        if state.paused
            || state.stop != StopMode::Running
            || !connected
            || !matches!(result, writer::FlowWriteResult::Delivered)
            || cfg!(test)
        {
            self.wake.notify_all();
        }
        (state.stop != StopMode::Hard, should_signal)
    }
}

enum TakenItem {
    Single(Packet, bool),
    Batch(Vec<Packet>),
    DirectLive,
}

#[cfg(unix)]
enum PumpTake {
    Empty { terminal_waiting: bool },
    NeedWindowCheck,
    DirectLive,
    PendingLive,
    Ready,
}

/// Whether a writer must wait before taking its next item.
fn writer_must_wait(state: &mut WriterState) -> bool {
    match state.stop {
        StopMode::Hard => false,
        StopMode::Graceful => {
            state.paused
                || (!state.connected && (!state.queue.is_empty() || state.has_pending_live()))
                || (state.queue.is_empty() && !state.has_pending_live() && state.in_flight)
        }
        StopMode::Running => {
            state.paused
                || !state.connected
                || (state.queue.is_empty() && !state.has_pending_live())
        }
    }
}

/// Write one item taken by [`FlowControl::next_item`], blocking until its
/// frame is on the wire or fails. Returns whether the writer keeps running
/// and whether the bridge must re-check backpressure or connection state.
fn write_item(session: &ActiveSession, flow: &FlowControl, item: TakenItem) -> (bool, bool) {
    match item {
        TakenItem::Single(packet, is_pending_live) => {
            let (result, connected) = if is_pending_live {
                writer::finish_pending_packet(session, flow)
            } else {
                writer::write_packet(session, flow, &packet)
            };
            flow.complete_with_signal(packet, &result, connected)
        }
        TakenItem::Batch(packets) => {
            let (result, connected) = writer::finish_pending_packet(session, flow);
            let admitted = packets.len();
            flow.complete_batch_with_signal(packets, admitted, &result, connected)
        }
        TakenItem::DirectLive => {
            let (result, connected) = writer::finish_pending_packet(session, flow);
            flow.complete_direct_with_signal(&result, connected)
        }
    }
}

/// Deliver what the session loop left queued, on the calling thread, until
/// the queue stops. The terminal bridge has exited, so nothing needs waking.
#[cfg(unix)]
pub(super) fn write_until_stopped(session: &ActiveSession, flow: &FlowControl) {
    while let Some(item) = flow.next_item() {
        if flow.is_hard_stopped() || !write_item(session, flow, item).0 {
            return;
        }
    }
}

/// Windows writer thread. The bridge there cannot poll the client socket
/// together with its other sources, so a thread owns blocking writes.
#[cfg(windows)]
pub(super) fn run_writer(session: Weak<ActiveSession>, flow: Arc<FlowControl>) {
    while let Some(item) = flow.next_item() {
        if flow.is_hard_stopped() {
            return;
        }
        let Some(session) = session.upgrade() else {
            return;
        };
        let (running, should_signal) = write_item(&session, &flow, item);
        // In-flight packets still own queue capacity until complete. Wake
        // after releasing it when the bridge observed backpressure or a
        // state transition: a signal before the write can strand the
        // bridge's retained packet.
        if should_signal {
            let _ = session.signal();
        }
        if !running {
            return;
        }
    }
}

/// Outcome of [`OutputPump::try_send_direct_slice`].
#[cfg(unix)]
pub(crate) enum DirectSendOutcome {
    /// Encrypted and sent directly (or sequenced into `pending_live` / replay).
    /// Do not re-enqueue the slice.
    Sent { disconnected: bool },
    /// Direct path declined (queue non-empty, pending write, paused, or
    /// transport error before replay); caller should fall back to queueing.
    Fallback { disconnected: bool },
}

/// Session-loop output (Unix): writes queued packets without blocking, so
/// one thread both reads and writes the client transport, as upstream
/// `TerminalServer::runTerminal` drains its `WriteBuffer` in its select loop.
#[cfg(unix)]
pub(crate) struct OutputPump<'a> {
    session: &'a ActiveSession,
    /// Packet(s) whose frame(s) are partly on the wire. They keep their queue
    /// capacity and the in-flight state recovery waits on until complete.
    live_batch: Vec<Packet>,
    /// True while a frame started via [`Self::try_send_direct_slice`] is still
    /// partly on the wire inside `connection.pending_live`.
    direct_live: bool,
    /// A direct slice completion signalled a state change to re-check.
    direct_wake: bool,
    /// When queued output started waiting for transport room to start its
    /// next frame; see [`writer::write_nonblocking`].
    room_wait: Option<Instant>,
}

#[cfg(unix)]
pub(crate) struct PumpOutcome {
    /// Live-write deadline while a frame, or queued output that has no
    /// transport room to start one, waits for the client socket to drain.
    pub(crate) deadline: Option<Instant>,
    /// A completion changed state the loop waits on (lane capacity,
    /// connectivity, stop); re-check before sleeping.
    pub(crate) wake: bool,
    /// Terminal output waits for the client to acknowledge; the loop must
    /// run again by then, when the output window gives up waiting.
    pub(crate) window_release: Option<Instant>,
}

#[cfg(unix)]
impl<'a> OutputPump<'a> {
    pub(crate) fn new(session: &'a ActiveSession) -> Self {
        Self {
            session,
            live_batch: Vec::new(),
            direct_live: false,
            direct_wake: false,
            room_wait: None,
        }
    }

    /// Zero-copy fast path for non-interruptible forwarding payloads read into
    /// a reusable scratch buffer. Encrypts and sends directly when nothing is
    /// queued or pending on the wire; otherwise returns `Fallback` so the
    /// forwarder stages an owned packet into the normal queue.
    pub(crate) fn try_send_direct_slice(
        &mut self,
        header: u8,
        payload: &[u8],
    ) -> Result<DirectSendOutcome, SessionError> {
        if self.direct_live
            || !self.live_batch.is_empty()
            || self.session.recovering.load(Ordering::Acquire)
        {
            return Ok(DirectSendOutcome::Fallback {
                disconnected: false,
            });
        }
        let Some(flow) = self.session.output_flow() else {
            return Ok(DirectSendOutcome::Fallback {
                disconnected: false,
            });
        };
        #[cfg(test)]
        if flow.has_enqueue_hook()
            || self
                .session
                .prepared_write_hook
                .lock()
                .is_ok_and(|hook| hook.is_some())
        {
            return Ok(DirectSendOutcome::Fallback {
                disconnected: false,
            });
        }
        if !flow.try_begin_direct_live() {
            return Ok(DirectSendOutcome::Fallback {
                disconnected: false,
            });
        }
        match writer::write_nonblocking_direct_slice(self.session, flow, header, payload) {
            writer::DirectSliceWrite::Delivered { connected } => {
                if flow.finish_direct_live(connected, false, false) {
                    self.direct_wake = true;
                }
                Ok(DirectSendOutcome::Sent {
                    disconnected: !connected,
                })
            }
            writer::DirectSliceWrite::Pending => {
                self.direct_live = true;
                Ok(DirectSendOutcome::Sent {
                    disconnected: false,
                })
            }
            writer::DirectSliceWrite::Fallback => {
                flow.abort_direct_live();
                Ok(DirectSendOutcome::Fallback {
                    disconnected: false,
                })
            }
            writer::DirectSliceWrite::BeforeReplay => {
                if flow.finish_direct_live(false, true, false) {
                    self.direct_wake = true;
                }
                Ok(DirectSendOutcome::Fallback { disconnected: true })
            }
            writer::DirectSliceWrite::ReplayOwned => {
                if flow.finish_direct_live(false, true, false) {
                    self.direct_wake = true;
                }
                Ok(DirectSendOutcome::Sent { disconnected: true })
            }
            writer::DirectSliceWrite::Fatal(error) => {
                if flow.finish_direct_live(false, false, true) {
                    self.direct_wake = true;
                }
                Err(error)
            }
        }
    }

    /// Write until the queue is empty or paused, or output waits for
    /// transport room. A partly written frame keeps advancing during a
    /// recovery pause, which waits for it.
    ///
    /// While `bounded`, terminal output also waits whenever the client has
    /// a whole output window unacknowledged (see [`et_core::output_window`]);
    /// control packets still go out. The session loop passes false while it
    /// is not reading the client: acknowledgements could not arrive, and
    /// terminal input it cannot deliver may be waiting on this output.
    pub(crate) fn run(&mut self, bounded: bool) -> PumpOutcome {
        let mut outcome = PumpOutcome {
            deadline: None,
            wake: std::mem::take(&mut self.direct_wake),
            window_release: None,
        };
        let Some(flow) = self.session.output_flow() else {
            return outcome;
        };
        let mut terminal_allowed: Option<bool> = (!bounded).then_some(true);
        loop {
            if self.direct_live {
                let (step, window_release) =
                    writer::advance_pending_direct(self.session, flow, bounded);
                match step {
                    writer::NonblockingWrite::Pending(deadline) => {
                        outcome.deadline = Some(deadline);
                        return outcome;
                    }
                    writer::NonblockingWrite::NoRoom(deadline) => {
                        outcome.deadline = Some(deadline);
                        return outcome;
                    }
                    writer::NonblockingWrite::Done(result, connected) => {
                        self.direct_live = false;
                        if bounded {
                            outcome.window_release = window_release;
                            terminal_allowed = Some(window_release.is_none());
                        }
                        let (running, should_signal) =
                            flow.complete_direct_with_signal(&result, connected);
                        outcome.wake |= should_signal;
                        if !running {
                            return outcome;
                        }
                        continue;
                    }
                }
            }
            if !self.live_batch.is_empty() {
                if self.live_batch.len() == 1 {
                    let (step, window_release) = writer::write_nonblocking_with_window(
                        self.session,
                        flow,
                        &self.live_batch[0],
                        true,
                        bounded,
                        &mut self.room_wait,
                    );
                    match step {
                        writer::NonblockingWrite::Pending(deadline)
                        | writer::NonblockingWrite::NoRoom(deadline) => {
                            outcome.deadline = Some(deadline);
                            return outcome;
                        }
                        writer::NonblockingWrite::Done(result, connected) => {
                            let packet = self.live_batch.pop().expect("len == 1");
                            if bounded {
                                outcome.window_release = window_release;
                                terminal_allowed = Some(window_release.is_none());
                            }
                            let (running, should_signal) =
                                flow.complete_with_signal(packet, &result, connected);
                            outcome.wake |= should_signal;
                            if !running {
                                return outcome;
                            }
                            continue;
                        }
                    }
                }
                match writer::write_nonblocking_batch(
                    self.session,
                    flow,
                    &self.live_batch,
                    true,
                    bounded,
                ) {
                    writer::NonblockingBatchWrite::Pending { deadline, .. } => {
                        outcome.deadline = Some(deadline);
                        return outcome;
                    }
                    writer::NonblockingBatchWrite::Done {
                        admitted,
                        result,
                        connected,
                        window_release,
                    } => {
                        let packets = std::mem::take(&mut self.live_batch);
                        if bounded {
                            outcome.window_release = window_release;
                            terminal_allowed = Some(window_release.is_none());
                        }
                        let (running, should_signal) =
                            flow.complete_batch_with_signal(packets, admitted, &result, connected);
                        outcome.wake |= should_signal;
                        if !running {
                            return outcome;
                        }
                        continue;
                    }
                }
            }
            match flow.try_take_pump_batch(
                terminal_allowed,
                self.session.pipe_mode,
                &mut self.live_batch,
            ) {
                PumpTake::Empty { terminal_waiting } => {
                    self.room_wait = None;
                    if !terminal_waiting {
                        outcome.window_release = None;
                    }
                    return outcome;
                }
                PumpTake::NeedWindowCheck => {
                    let release = match self.session.output_window_blocked() {
                        Ok(release) => release,
                        Err(_) => return outcome,
                    };
                    outcome.window_release = release;
                    terminal_allowed = Some(release.is_none());
                    continue;
                }
                PumpTake::DirectLive => {
                    self.direct_live = true;
                    continue;
                }
                PumpTake::PendingLive => {
                    continue;
                }
                PumpTake::Ready => {
                    if self.live_batch.len() == 1 {
                        let (step, window_release) = writer::write_nonblocking_with_window(
                            self.session,
                            flow,
                            &self.live_batch[0],
                            false,
                            bounded,
                            &mut self.room_wait,
                        );
                        match step {
                            writer::NonblockingWrite::Pending(deadline) => {
                                outcome.deadline = Some(deadline);
                                return outcome;
                            }
                            writer::NonblockingWrite::NoRoom(deadline) => {
                                let packet = self.live_batch.pop().expect("len == 1");
                                flow.return_unstarted(packet);
                                outcome.deadline = Some(deadline);
                                return outcome;
                            }
                            writer::NonblockingWrite::Done(result, connected) => {
                                let packet = self.live_batch.pop().expect("len == 1");
                                if bounded {
                                    outcome.window_release = window_release;
                                    terminal_allowed = Some(window_release.is_none());
                                }
                                let (running, should_signal) =
                                    flow.complete_with_signal(packet, &result, connected);
                                outcome.wake |= should_signal;
                                if !running {
                                    return outcome;
                                }
                            }
                        }
                    } else {
                        self.room_wait = None;
                        match writer::write_nonblocking_batch(
                            self.session,
                            flow,
                            &self.live_batch,
                            false,
                            bounded,
                        ) {
                            writer::NonblockingBatchWrite::Pending { admitted, deadline } => {
                                if admitted < self.live_batch.len() {
                                    let unadmitted = self.live_batch.split_off(admitted);
                                    flow.restore_unadmitted_tail(unadmitted);
                                }
                                outcome.deadline = Some(deadline);
                                return outcome;
                            }
                            writer::NonblockingBatchWrite::Done {
                                admitted,
                                result,
                                connected,
                                window_release,
                            } => {
                                let packets = std::mem::take(&mut self.live_batch);
                                if bounded {
                                    outcome.window_release = window_release;
                                    terminal_allowed = Some(window_release.is_none());
                                }
                                let (running, should_signal) = flow.complete_batch_with_signal(
                                    packets, admitted, &result, connected,
                                );
                                outcome.wake |= should_signal;
                                if !running {
                                    return outcome;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
impl Drop for OutputPump<'_> {
    fn drop(&mut self) {
        let Some(flow) = self.session.output_flow() else {
            return;
        };
        if self.direct_live {
            self.direct_live = false;
            flow.hand_back_live_direct();
        } else if !self.live_batch.is_empty() {
            let batch = std::mem::take(&mut self.live_batch);
            flow.hand_back_live_batch(batch);
        }
    }
}

#[cfg(all(test, unix))]
impl OutputPump<'_> {
    /// Run like the session loop until nothing more can be written now,
    /// waiting on `stream` for room. `wake` reports any completion's wake.
    pub(crate) fn run_until_idle(&mut self, stream: &std::net::TcpStream) -> PumpOutcome {
        let mut woke = false;
        loop {
            let mut outcome = self.run(true);
            woke |= outcome.wake;
            let Some(deadline) = outcome.deadline else {
                outcome.wake = woke;
                return outcome;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout = rustix::time::Timespec::try_from(remaining).unwrap();
            let mut descriptors = [rustix::event::PollFd::new(
                stream,
                rustix::event::PollFlags::OUT,
            )];
            let _ = rustix::event::poll(&mut descriptors, Some(&timeout));
        }
    }
}
