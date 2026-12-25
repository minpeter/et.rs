//! Replay-owned live frame(s), advanced without monopolizing the reader.
use std::collections::VecDeque;
#[cfg(windows)]
use std::io::Write;
use std::io::{self, IoSlice};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use et_core::backed_writer::WriterOutcome;

use super::{ConnError, Connection, PreparedWrite, WritePacketError};
use crate::connection_nonblocking::wait_writable;

// One syscall and at most this many bytes per pump turn, even on a fast socket.
// Sized above a full 64 KiB framed forwarding packet (65,558 bytes) so an ordinary
// data packet never spills 22 leftover bytes across an extra poll/advance cycle.
const WRITE_QUANTUM: usize = 256 * 1024;
const MAX_BATCH_SLICES: usize = 16;

/// What the peer has sent so far: packets this side read (reader sequence)
/// and bytes still queued unread in the kernel.
type InboundMark = (i64, u64);

pub(super) struct PendingWrite {
    stream: Arc<TcpStream>,
    frame: Arc<[u8]>,
    offset: usize,
    tail: VecDeque<Arc<[u8]>>,
    pub(super) deadline: Instant,
    /// What the peer had sent at the last elapsed deadline, and when it was
    /// last known to be sending (see [`Self::defer_while_peer_talks`]).
    heard: Option<(InboundMark, Instant)>,
}

impl PreparedWrite {
    pub(super) fn into_pending(self) -> Option<PendingWrite> {
        self.live.map(|(stream, frame, timeout)| PendingWrite {
            stream,
            frame,
            offset: 0,
            tail: VecDeque::new(),
            deadline: Instant::now() + timeout,
            heard: None,
        })
    }
}

impl PendingWrite {
    fn from_frames(
        stream: Arc<TcpStream>,
        mut frames: VecDeque<Arc<[u8]>>,
        timeout: Duration,
    ) -> Option<Self> {
        let frame = frames.pop_front()?;
        Some(Self {
            stream,
            frame,
            offset: 0,
            tail: frames,
            deadline: Instant::now() + timeout,
            heard: None,
        })
    }

    fn is_done(&self) -> bool {
        self.offset == self.frame.len() && self.tail.is_empty()
    }

    fn consume(&mut self, mut written: usize) -> bool {
        while written > 0 {
            let remaining = self.frame.len() - self.offset;
            if written >= remaining {
                written -= remaining;
                if let Some(next) = self.tail.pop_front() {
                    self.frame = next;
                    self.offset = 0;
                } else {
                    self.offset = self.frame.len();
                    debug_assert_eq!(written, 0);
                    return true;
                }
            } else {
                self.offset += written;
                return false;
            }
        }
        self.is_done()
    }

    /// Moves an elapsed deadline while the peer is still sending, for at
    /// most `silence` after it was last heard, `timeout` at a time. `inbound`
    /// marks what the peer has sent so far (see [`Connection::inbound_mark`]):
    /// it changes iff bytes arrived since the previous check, whether or not
    /// this side has read them. The start of the live-write wait (one
    /// `timeout` before the first deadline) counts as hearing the peer, so a
    /// peer that never speaks fails `silence` after it.
    fn defer_while_peer_talks(
        &mut self,
        inbound: InboundMark,
        now: Instant,
        silence: Duration,
        timeout: Duration,
    ) {
        let heard_at = match self.heard {
            Some((seen, at)) if seen == inbound => at,
            Some(_) => now,
            None => self.deadline.checked_sub(timeout).unwrap_or(now),
        };
        self.heard = Some((inbound, heard_at));
        let limit = heard_at + silence;
        if now < limit {
            self.deadline = limit.min(now + timeout);
        }
    }

    fn advance(&mut self) -> io::Result<bool> {
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "live write deadline elapsed",
            ));
        }
        // Darwin's MSG_DONTWAIT only avoids the send-buffer lock; it does
        // not avoid waiting for buffer space. Keep O_NONBLOCK on all clones
        // permanently; synchronous Connection I/O waits for readiness.
        #[cfg(all(unix, target_vendor = "apple"))]
        let flags = {
            if self.offset == 0 {
                rustix::net::sockopt::set_socket_nosigpipe(&self.stream, true)?;
                self.stream.set_nonblocking(true)?;
            }
            rustix::net::SendFlags::DONTWAIT
        };
        #[cfg(all(unix, not(target_vendor = "apple")))]
        let flags = rustix::net::SendFlags::DONTWAIT | rustix::net::SendFlags::NOSIGNAL;

        if self.tail.is_empty() {
            let end = self.frame.len().min(self.offset + WRITE_QUANTUM);
            #[cfg(unix)]
            match rustix::net::send(&self.stream, &self.frame[self.offset..end], flags) {
                Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => Ok(self.consume(count)),
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(false),
                Err(error) => Err(error.into()),
            }
            #[cfg(windows)]
            {
                // Preparation enabled nonblocking mode before replay admission;
                // cloned Winsock handles keep that shared mode permanently.
                match (&*self.stream).write(&self.frame[self.offset..end]) {
                    Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => Ok(self.consume(count)),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        Ok(false)
                    }
                    Err(error) => Err(error),
                }
            }
        } else {
            let mut slices = [IoSlice::new(&[]); MAX_BATCH_SLICES];
            let mut count = 0usize;
            let mut budget = WRITE_QUANTUM;

            let first_len = (self.frame.len() - self.offset).min(budget);
            slices[0] = IoSlice::new(&self.frame[self.offset..self.offset + first_len]);
            count += 1;
            budget -= first_len;

            for frame in &self.tail {
                if count >= MAX_BATCH_SLICES || budget == 0 {
                    break;
                }
                let take = frame.len().min(budget);
                slices[count] = IoSlice::new(&frame[..take]);
                count += 1;
                budget -= take;
            }

            #[cfg(unix)]
            {
                let mut ancillary = rustix::net::SendAncillaryBuffer::default();
                match rustix::net::sendmsg(&self.stream, &slices[..count], &mut ancillary, flags) {
                    Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                    Ok(written) => Ok(self.consume(written)),
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(false),
                    Err(error) => Err(error.into()),
                }
            }
            #[cfg(windows)]
            match (&*self.stream).write_vectored(&slices[..count]) {
                Ok(0) => Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => Ok(self.consume(written)),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(error),
            }
        }
    }

    // Synchronous callers (including the server's independent output worker)
    // retain their API. The connection mutex is not held by that worker.
    pub(super) fn finish(mut self) -> Result<(), WritePacketError> {
        (|| {
            while !self.advance()? {
                match wait_writable(&self.stream, self.deadline) {
                    Ok(()) => {}
                    // Re-enter advance's absolute-deadline check, preserving
                    // the live-write timeout diagnostic on every platform.
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        })()
        .map_err(ConnError::Io)
        .map_err(WritePacketError::ReplayOwned)
    }
}

impl Drop for PendingWrite {
    fn drop(&mut self) {
        if !self.is_done() {
            // Abandoning a partial record must also abandon its transport.
            // The complete encrypted record remains exclusively in replay.
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }
}

impl Connection {
    /// Admit exactly one packet to replay and advance its live write once.
    /// Success means replay owns it, not that the peer has received it.
    pub fn start_write_packet_owned(
        &mut self,
        header: u8,
        payload: &[u8],
    ) -> Result<(), WritePacketError> {
        self.pending_live = self.prepare_write_packet(header, payload)?.into_pending();
        self.advance_write().map(|_| ())
    }

    pub fn start_write_packet_owned_unprobed(
        &mut self,
        header: u8,
        payload: &[u8],
    ) -> Result<(), WritePacketError> {
        self.pending_live = self
            .prepare_write_packet_unprobed(header, payload)?
            .into_pending();
        self.advance_write().map(|_| ())
    }

    /// Admit a batch of packets to replay and transmit them in a single
    /// vectored nonblocking `sendmsg` (`writev`) syscall.
    ///
    /// Returns `Ok(admitted)` where `admitted` is the prefix of `packets`
    /// committed to replay (all of them on normal connected writes; caller
    /// checks [`Self::write_pending`] for partial transmission). On error,
    /// returns `(admitted, error)` so the caller knows exactly how many
    /// leading packets are already owned by replay.
    pub fn start_write_batch_owned_unprobed<'a>(
        &mut self,
        packets: impl IntoIterator<Item = (u8, &'a [u8])>,
    ) -> Result<usize, (usize, WritePacketError)> {
        if self.pending_live.is_some() {
            return Err((0, WritePacketError::BeforeReplay(ConnError::Backpressure)));
        }
        let mut frames = VecDeque::new();
        let mut admitted = 0usize;
        for (header, payload) in packets {
            let outcome = match self.writer.write_packet(header, payload) {
                Ok(outcome) => outcome,
                Err(error) => {
                    if admitted == 0 {
                        return Err((0, WritePacketError::BeforeReplay(ConnError::Encrypt(error))));
                    }
                    break;
                }
            };
            self.note_output(&outcome, header, payload.len());
            match outcome {
                WriterOutcome::Send(frame) => {
                    frames.push_back(frame);
                    admitted += 1;
                }
                WriterOutcome::BufferedOnly => {
                    admitted += 1;
                }
                WriterOutcome::Skipped => {
                    if admitted == 0 {
                        return Err((0, WritePacketError::BeforeReplay(ConnError::Backpressure)));
                    }
                    break;
                }
            }
        }
        if !frames.is_empty() && self.writer.connected() {
            self.pending_live = PendingWrite::from_frames(
                Arc::clone(&self.stream),
                frames,
                self.live_write_timeout,
            );
            if let Err(error) = self.advance_write() {
                return Err((admitted, error));
            }
        }
        Ok(admitted)
    }

    pub fn finish_pending_live_detached(
        &mut self,
    ) -> Option<impl FnOnce() -> Result<(), WritePacketError>> {
        let pending = self.pending_live.take()?;
        Some(move || pending.finish())
    }

    pub fn write_pending(&self) -> bool {
        self.pending_live.is_some()
    }

    /// Whether the transport has room to start another live frame: the
    /// kernel reports the socket writable, which under `TCP_NOTSENT_LOWAT`
    /// means unsent bytes below half the low-water mark. Upstream
    /// `drainWriteBufferToClient` (`TerminalServer.cpp`) checks
    /// `isSocketWritable` before every packet for the same reason: a frame
    /// started without room stays mostly unsent, where an interrupt can no
    /// longer drop it. Errors and hangup count as room, so the write itself
    /// reports them.
    #[cfg(unix)]
    pub fn has_write_room(&self) -> bool {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};
        let mut descriptors = [PollFd::new(&*self.stream, PollFlags::OUT)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        !matches!(poll(&mut descriptors, Some(&now)), Ok(0))
    }

    /// When output that has waited for transport room since `since` must
    /// fail like a stuck frame: one live-write timeout later.
    pub fn live_write_deadline(&self, since: Instant) -> Instant {
        since + self.live_write_timeout
    }

    /// Count the retained frame's live-write deadline from `since`: its
    /// output already waited that long for transport room before it started.
    pub fn backdate_pending_write(&mut self, since: Instant) {
        let deadline = self.live_write_deadline(since);
        if let Some(pending) = self.pending_live.as_mut() {
            pending.deadline = pending.deadline.min(deadline);
        }
    }

    /// Block (bounded by the frame's original deadline) until the retained
    /// partial frame is on the wire. For terminal paths such as a final
    /// `TerminalClose`, which must follow that frame rather than be refused.
    pub fn finish_pending_write(&mut self) -> Result<(), WritePacketError> {
        let Some(pending) = self.pending_live.take() else {
            return Ok(());
        };
        let result = pending.finish();
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    pub fn pending_write_deadline(&self) -> Option<Instant> {
        self.pending_live.as_ref().map(|pending| pending.deadline)
    }

    /// Advance one bounded partial write. Call on writable readiness, or at
    /// its absolute deadline; reads remain independently serviceable.
    pub fn advance_write(&mut self) -> Result<bool, WritePacketError> {
        if let Some(silence) = self.peer_silence {
            let now = Instant::now();
            if self
                .pending_live
                .as_ref()
                .is_some_and(|pending| now >= pending.deadline)
            {
                let inbound = self.inbound_mark();
                let timeout = self.live_write_timeout;
                if let Some(pending) = self.pending_live.as_mut() {
                    pending.defer_while_peer_talks(inbound, now, silence, timeout);
                }
            }
        }
        let Some(pending) = self.pending_live.as_mut() else {
            return Ok(true);
        };
        match pending.advance() {
            Ok(true) => {
                self.pending_live = None;
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(error) => {
                self.disconnect();
                Err(WritePacketError::ReplayOwned(ConnError::Io(error)))
            }
        }
    }

    /// See [`InboundMark`]. A session can stop reading its client while its
    /// own replies are held behind a stuck frame, so packets the peer sent
    /// count whether or not they were read yet.
    fn inbound_mark(&self) -> InboundMark {
        #[cfg(unix)]
        let unread = rustix::io::ioctl_fionread(&*self.stream).unwrap_or(0);
        #[cfg(not(unix))]
        let unread = 0;
        (self.reader().sequence(), unread)
    }
}

#[cfg(test)]
#[path = "connection_pending_tests.rs"]
mod tests;
