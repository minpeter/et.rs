//! Pure state machine mirroring upstream `BackedWriter`: every packet is
//! encrypted and buffered (newest-first) before it is either transmitted or
//! held for reconnect recovery. The core owns no socket; it emits a
//! [`WriterOutcome`] describing the bytes the transport must send, so the
//! reconnect/replay logic is fully testable without I/O.
//!
//! Wire-facing caps match upstream exactly (64 MiB disconnect buffer, 76 MiB
//! recovery total, and the catchup entry limits validated on receive). The
//! hard replay cap is upstream's 64 MiB ([`MAX_BACKUP_BYTES`]). While
//! connected, history the peer has *acknowledged* is additionally trimmed to
//! 8 MiB / 32 Ki packets, so a session whose peer acknowledges does not pin
//! 64 MiB of already-delivered output. Unacknowledged packets are only ever
//! dropped by the hard cap: a peer that stops reading may still need all of
//! them on reconnect, and peers that never acknowledge (upstream clients)
//! get exactly upstream's 64 MiB behavior.

use std::collections::VecDeque;

use crate::crypto::{CryptoHandler, EncryptError, MAC_LEN};

pub const MAX_BACKUP_BYTES: i64 = 64 * 1024 * 1024;
pub const DISCONNECT_BUFFER_BYTES: i64 = 64 * 1024 * 1024;
pub const MAX_RECOVERY_BACKUP_BYTES: i64 = 76 * 1024 * 1024;
pub const MAX_BACKUP_PACKETS: usize = 262_144;
pub const MAX_DISCONNECT_PACKETS: usize = 262_144;
/// Estimated per-entry container and allocator overhead in `backup`:
/// the `VecDeque` slot (`Arc<[u8]>`), the `Arc` control block inline with
/// the slice payload (`2 * usize`), the 4-byte wire length prefix stored in
/// the frame buffer, and allocator metadata for the single heap allocation.
/// Accounting for this keeps actual RSS within [`MAX_BACKUP_BYTES`] even
/// under streams of tiny packets (e.g. keepalives and 1-byte interactive echoes).
pub const PACKET_OVERHEAD_BYTES: i64 =
    (std::mem::size_of::<std::sync::Arc<[u8]>>() + 2 * std::mem::size_of::<usize>() + 4 + 16)
        as i64;

/// Total memory bytes accounted for a queued packet with `payload_len` bytes:
/// 2-byte inner header + payload + AEAD MAC + per-packet container overhead.
fn entry_bytes_for_payload(payload_len: i64) -> Option<i64> {
    if payload_len < 0 {
        return None;
    }
    payload_len
        .checked_add((2 + MAC_LEN) as i64)?
        .checked_add(PACKET_OVERHEAD_BYTES)
}

/// Total memory bytes accounted for a stored `backup` frame (which has a
/// 4-byte length prefix in addition to its encrypted wire length).
fn frame_memory_bytes(frame: &[u8]) -> i64 {
    (frame.len() - 4) as i64 + PACKET_OVERHEAD_BYTES
}
/// Acknowledged replay history kept while connected. Packets the peer has
/// not acknowledged are never trimmed by this cap, only by
/// [`MAX_BACKUP_BYTES`] / [`MAX_BACKUP_PACKETS`].
pub const CONNECTED_BACKUP_BYTES: i64 = 8 * 1024 * 1024;
pub const CONNECTED_BACKUP_PACKETS: usize = 32_768;
/// Unacknowledged bytes after which an acknowledging peer's writer should
/// stop producing until the next acknowledgement. The acknowledged slack kept
/// beside them is at most [`ACK_RETAIN_SLACK_BYTES`], or the
/// [`ACK_RETAIN_FLOOR_PACKETS`] most recent acknowledged frames when those
/// alone are larger (<= 1 MiB of 64 KiB frames), and the replay memory a bulk
/// transfer pins stays bounded regardless of how much the kernel is willing
/// to buffer.
pub const MAX_UNACKNOWLEDGED_BYTES: i64 = 4 * 1024 * 1024;
/// Upper bound on acknowledged packets retained beyond an acknowledged
/// sequence (see [`BackedWriter::acknowledge`]).
pub const ACK_RETAIN_SLACK_PACKETS: usize = 1024;
/// Acknowledged history retained once [`ACK_RETAIN_FLOOR_PACKETS`] are kept.
/// Small interactive packets still keep the full packet slack; bulk
/// forwarding packets (up to 64 KiB) stop at the floor instead of pinning
/// the whole connected cap after every transfer.
pub const ACK_RETAIN_SLACK_BYTES: usize = 256 * 1024;
/// Acknowledged packets always retained, whatever their size.
///
/// An acknowledgement is normally per-hop and exact, but a jumphost that
/// relays keep-alives verbatim can deliver a *different* hop's reader
/// sequence. The two sequence domains only drift by packets the relay
/// injects outside the relayed stream: et.rs jumphosts up to et@0.0.7 relay
/// keep-alives verbatim and inject one proof keep-alive per recovery, so the
/// drift grows by one per recovery. Upstream C++ relays
/// (`TerminalServer::runJumpHost`, `UserJumphostHandler`) inject nothing:
/// recovery replays existing sequence numbers and each hop's
/// `INITIAL_PAYLOAD` is consumed and re-sent one-for-one. Retaining this many
/// packets keeps a foreign acknowledgement from trimming anything a genuine
/// recovery could request for the first 16 recoveries through such a legacy
/// relay, while bounding the bulk-transfer cost to 16 frames (<= 1 MiB).
pub const ACK_RETAIN_FLOOR_PACKETS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriterOutcome {
    Skipped,
    BufferedOnly,
    Send(std::sync::Arc<[u8]>),
}

pub struct ReservedWrite {
    prefix: [u8; 6],
    nonce: [u8; crate::crypto::NONCE_LEN],
    key: [u8; crate::crypto::KEY_LEN],
    packet_wire_len: usize,
    sodium: et_sodium::Initialized,
}

impl ReservedWrite {
    pub fn encrypt(&self, payload: &[u8]) -> std::sync::Arc<[u8]> {
        self.sodium
            .secretbox_with_prefix_arc(&self.prefix, payload, &self.nonce, &self.key)
    }

    pub fn header(&self) -> u8 {
        self.prefix[5]
    }

    pub fn payload_len(&self) -> usize {
        self.packet_wire_len - 2 - MAC_LEN
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverError {
    AheadOfServer,
    TooFarBehind,
}

impl std::fmt::Display for RecoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AheadOfServer => write!(f, "client is ahead of server"),
            Self::TooFarBehind => write!(f, "client is too far behind server"),
        }
    }
}

impl std::error::Error for RecoverError {}

#[derive(Clone)]
pub struct BackedWriter {
    crypto: CryptoHandler,
    backup: VecDeque<std::sync::Arc<[u8]>>,
    backup_size: i64,
    disconnected_bytes: i64,
    disconnected_packets: usize,
    sequence: i64,
    connected: bool,
    /// Latest plausible peer acknowledgement; `None` until the peer proves it
    /// acknowledges at all (legacy peers never do).
    acknowledged: Option<i64>,
    /// Wire bytes written after `acknowledged`, including packets the hard
    /// cap already dropped from `backup`.
    unacknowledged_bytes: i64,
}

impl BackedWriter {
    pub fn new(crypto: CryptoHandler, connected: bool) -> Self {
        Self {
            crypto,
            backup: VecDeque::new(),
            backup_size: 0,
            disconnected_bytes: 0,
            disconnected_packets: 0,
            sequence: 0,
            connected,
            acknowledged: None,
            unacknowledged_bytes: 0,
        }
    }

    fn has_entry_capacity(&self, entry_bytes: i64) -> bool {
        self.connected
            || (self
                .disconnected_bytes
                .checked_add(entry_bytes)
                .is_some_and(|total| total <= DISCONNECT_BUFFER_BYTES)
                && self.disconnected_packets < MAX_DISCONNECT_PACKETS
                && self
                    .backup_size
                    .checked_add(entry_bytes)
                    .is_some_and(|total| total <= MAX_RECOVERY_BACKUP_BYTES))
    }

    pub fn reserve_write(&mut self, header: u8, payload_len: usize) -> Option<ReservedWrite> {
        let entry_bytes = i64::try_from(payload_len)
            .ok()
            .and_then(entry_bytes_for_payload);
        if !self.connected && !entry_bytes.is_some_and(|bytes| self.has_entry_capacity(bytes)) {
            return None;
        }
        let packet_wire_len = 2 + payload_len + MAC_LEN;
        let mut prefix = [0u8; 6];
        prefix[0..4].copy_from_slice(&(packet_wire_len as u32).to_be_bytes());
        prefix[4] = 1;
        prefix[5] = header;
        let (nonce, key) = self.crypto.next_nonce_and_key();
        Some(ReservedWrite {
            prefix,
            nonce,
            key,
            packet_wire_len,
            sodium: self.crypto.sodium(),
        })
    }

    pub fn commit_write(
        &mut self,
        reserved: ReservedWrite,
        frame: std::sync::Arc<[u8]>,
    ) -> WriterOutcome {
        let packet_wire_len = reserved.packet_wire_len;
        let entry_bytes = packet_wire_len as i64 + PACKET_OVERHEAD_BYTES;
        self.unacknowledged_bytes += packet_wire_len as i64;
        if !self.connected {
            self.backup.push_front(frame);
            self.backup_size += entry_bytes;
            self.sequence += 1;
            self.disconnected_bytes += entry_bytes;
            self.disconnected_packets += 1;
            return WriterOutcome::BufferedOnly;
        }
        self.backup.push_front(std::sync::Arc::clone(&frame));
        self.backup_size += entry_bytes;
        self.sequence += 1;
        // Trim acknowledged history to the connected caps; unacknowledged
        // packets (all of them for a peer that never acknowledges) may still
        // be requested on reconnect and only yield to the hard cap.
        let unacknowledged = self.acknowledged.map_or(usize::MAX, |acked| {
            usize::try_from(self.sequence - acked).unwrap_or(usize::MAX)
        });
        while (self.backup_size > CONNECTED_BACKUP_BYTES
            || self.backup.len() > CONNECTED_BACKUP_PACKETS)
            && self.backup.len() > unacknowledged
        {
            let Some(old) = self.backup.pop_back() else {
                break;
            };
            self.backup_size -= frame_memory_bytes(&old);
        }
        while self.backup_size > MAX_BACKUP_BYTES || self.backup.len() > MAX_BACKUP_PACKETS {
            let Some(old) = self.backup.pop_back() else {
                break;
            };
            self.backup_size -= frame_memory_bytes(&old);
        }
        self.release_slack_capacity();
        WriterOutcome::Send(frame)
    }

    pub fn write_packet(
        &mut self,
        header: u8,
        payload: &[u8],
    ) -> Result<WriterOutcome, EncryptError> {
        let Some(reserved) = self.reserve_write(header, payload.len()) else {
            return Ok(WriterOutcome::Skipped);
        };
        let frame = reserved.encrypt(payload);
        Ok(self.commit_write(reserved, frame))
    }
    pub fn recover(&self, last_valid_sequence: i64) -> Result<Vec<Vec<u8>>, RecoverError> {
        let messages_to_recover = self.sequence - last_valid_sequence;
        if messages_to_recover < 0 {
            return Err(RecoverError::AheadOfServer);
        }
        if messages_to_recover == 0 {
            return Ok(Vec::new());
        }
        let count = usize::try_from(messages_to_recover).map_err(|_| RecoverError::TooFarBehind)?;
        if count > self.backup.len() {
            return Err(RecoverError::TooFarBehind);
        }
        let mut out: Vec<Vec<u8>> = Vec::with_capacity(count);
        for frame in self.backup.iter().take(count) {
            out.push(frame[4..].to_vec());
        }
        out.reverse();
        Ok(out)
    }

    /// Drop backup packets the peer has confirmed it consumed.
    ///
    /// `acknowledged` is the peer's reader sequence, delivered on a
    /// keep-alive payload (see [`crate::keepalive`]). The still-unacknowledged
    /// tail is always kept, followed by up to [`ACK_RETAIN_SLACK_PACKETS`]
    /// acknowledged packets: at least [`ACK_RETAIN_FLOOR_PACKETS`] of them,
    /// and beyond that only while they fit [`ACK_RETAIN_SLACK_BYTES`]. An idle
    /// session's backup therefore stays near-empty and a bulk transfer stops
    /// pinning the acknowledged connected cap. Ignored while disconnected (a
    /// reconnect may replay any of it) and for implausible sequences.
    pub fn acknowledge(&mut self, acknowledged: i64) {
        if !self.connected || acknowledged < 0 || acknowledged > self.sequence {
            return;
        }
        let unacknowledged = usize::try_from(self.sequence - acknowledged).unwrap_or(usize::MAX);
        self.acknowledged = Some(acknowledged);
        self.unacknowledged_bytes = self
            .backup
            .iter()
            .take(unacknowledged)
            .map(|frame| (frame.len() - 4) as i64)
            .sum();
        let mut keep = unacknowledged.min(self.backup.len());
        let mut slack_packets = 0;
        let mut slack_bytes = 0;
        while slack_packets < ACK_RETAIN_SLACK_PACKETS {
            let Some(frame) = self.backup.get(keep) else {
                break;
            };
            let wire_len = frame.len() - 4;
            if slack_packets >= ACK_RETAIN_FLOOR_PACKETS
                && slack_bytes + wire_len > ACK_RETAIN_SLACK_BYTES
            {
                break;
            }
            slack_packets += 1;
            slack_bytes += wire_len;
            keep += 1;
        }
        while self.backup.len() > keep {
            if let Some(old) = self.backup.pop_back() {
                self.backup_size -= frame_memory_bytes(&old);
            }
        }
        self.release_slack_capacity();
    }

    /// The peer's latest acknowledged sequence and the wire bytes written
    /// since, or `None` while the peer has never acknowledged delivery.
    pub fn delivery_backlog(&self) -> Option<(i64, i64)> {
        self.acknowledged
            .map(|acknowledged| (acknowledged, self.unacknowledged_bytes))
    }

    /// A disconnect can balloon the deque to the 64 MiB catchup cap; return
    /// that slack once the trimmed length no longer needs it.
    fn release_slack_capacity(&mut self) {
        if self.backup.capacity() > 4096 && self.backup.capacity() / 4 > self.backup.len() {
            self.backup.shrink_to(self.backup.len() * 2);
        }
    }

    pub fn revive(&mut self) {
        self.connected = true;
        self.disconnected_bytes = 0;
        self.disconnected_packets = 0;
        // Drop the oldest history the way a connected write trims, so a quick
        // reconnect cannot stack another disconnect buffer on an untrimmed
        // backup (upstream #890 / e3e49d5). Newest packets stay: they are the
        // catchup a retry may still need. Connected writes keep enforcing the
        // same hard cap plus the acknowledged-history cap.
        while self.backup_size > MAX_BACKUP_BYTES {
            let Some(old) = self.backup.pop_back() else {
                break;
            };
            self.backup_size -= frame_memory_bytes(&old);
        }
        self.release_slack_capacity();
    }

    /// Zero sequence history and rekey from the original passkey.
    pub fn reset(&mut self, salt: &[u8]) -> Result<(), crate::crypto::ProofError> {
        self.crypto.rekey(salt)?;
        self.backup.clear();
        self.backup_size = 0;
        self.disconnected_bytes = 0;
        self.disconnected_packets = 0;
        self.sequence = 0;
        self.connected = false;
        self.acknowledged = None;
        self.unacknowledged_bytes = 0;
        Ok(())
    }

    pub fn invalidate(&mut self) {
        self.connected = false;
    }

    pub fn has_capacity(&self, bytes: i64) -> bool {
        self.connected
            || entry_bytes_for_payload(bytes)
                .is_some_and(|entry_bytes| self.has_entry_capacity(entry_bytes))
    }

    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    pub fn connected(&self) -> bool {
        self.connected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CryptoHandler, DIR_CLIENT_TO_SERVER, KEY_LEN};

    fn writer(connected: bool) -> BackedWriter {
        BackedWriter::new(
            CryptoHandler::new(&[3u8; KEY_LEN], DIR_CLIENT_TO_SERVER),
            connected,
        )
    }

    #[test]
    fn connected_write_emits_frame_and_advances_sequence() {
        let mut w = writer(true);
        let WriterOutcome::Send(frame) = w.write_packet(0, b"hi").unwrap() else {
            panic!("expected Send");
        };
        assert!(frame.len() >= 8 && frame.len() <= 8 + 2 + 16 + 2);
        assert_eq!(w.sequence(), 1);
    }

    #[test]
    fn disconnected_write_buffers_and_advances_sequence() {
        let mut w = writer(false);
        assert_eq!(
            w.write_packet(0, b"x").unwrap(),
            WriterOutcome::BufferedOnly
        );
        assert_eq!(w.sequence(), 1);
    }

    #[test]
    fn disconnected_buffer_overflow_is_skipped_without_advancing() {
        let mut w = writer(false);
        let huge = vec![0u8; (DISCONNECT_BUFFER_BYTES + 1) as usize];
        assert_eq!(w.write_packet(0, &huge).unwrap(), WriterOutcome::Skipped);
        assert_eq!(w.sequence(), 0);
    }

    #[test]
    fn recover_returns_missed_packets_oldest_first() {
        let mut w = writer(true);
        for (h, p) in [
            (1u8, b"a".as_slice()),
            (2, b"bb".as_slice()),
            (3, b"ccc".as_slice()),
        ] {
            w.write_packet(h, p).unwrap();
        }
        assert_eq!(w.sequence(), 3);
        let recovered = w.recover(1).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(w.recover(3).unwrap().len(), 0);
    }

    #[test]
    fn recover_detects_too_far_behind() {
        let mut w = writer(false);
        w.write_packet(0, b"x").unwrap();
        let recovered = w.recover(0).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(w.recover(2), Err(RecoverError::AheadOfServer));
    }

    #[test]
    fn connected_backup_without_acknowledgements_keeps_upstream_cap() {
        // A peer that never acknowledges (upstream client) keeps 64 MiB.
        let mut w = writer(true);
        let chunk = vec![0u8; 4 * 1024 * 1024 - (2 + MAC_LEN + PACKET_OVERHEAD_BYTES as usize)];
        for _ in 0..3 {
            w.write_packet(0, &chunk).unwrap();
        }
        assert_eq!(w.recover(0).unwrap().len(), 3);
        for _ in 3..17 {
            w.write_packet(0, &chunk).unwrap();
        }
        // 17 x 4 MiB exceeds 64 MiB: only the oldest packet is gone.
        assert_eq!(w.recover(0), Err(RecoverError::TooFarBehind));
        assert_eq!(w.recover(1).unwrap().len(), 16);
    }

    #[test]
    fn connected_backup_keeps_unacknowledged_packets_beyond_connected_cap() {
        let mut w = writer(true);
        let chunk = vec![0u8; 1024 * 1024];
        w.write_packet(0, &chunk).unwrap();
        w.acknowledge(1);
        for _ in 0..12 {
            w.write_packet(0, &chunk).unwrap();
        }
        assert_eq!(w.recover(1).unwrap().len(), 12);
    }

    #[test]
    fn connected_backup_trims_acknowledged_history_to_connected_byte_cap() {
        let mut w = writer(true);
        let chunk = vec![0u8; 3 * 1024 * 1024];
        for _ in 0..3 {
            w.write_packet(0, &chunk).unwrap();
        }
        w.acknowledge(2);
        w.write_packet(0, &chunk).unwrap();
        // 12 MiB: acknowledged packets 1 and 2 are trimmed, 3 and 4 stay.
        assert_eq!(w.recover(2).unwrap().len(), 2);
        assert_eq!(w.recover(1), Err(RecoverError::TooFarBehind));
    }

    #[test]
    fn connected_backup_trims_acknowledged_history_to_connected_packet_cap() {
        let mut w = writer(true);
        for _ in 0..CONNECTED_BACKUP_PACKETS + 10 {
            w.write_packet(0, b"").unwrap();
        }
        let acked = w.sequence();
        w.acknowledge(acked);
        for _ in 0..CONNECTED_BACKUP_PACKETS + 10 {
            w.write_packet(0, b"").unwrap();
        }
        assert_eq!(
            w.recover(acked).unwrap().len(),
            CONNECTED_BACKUP_PACKETS + 10
        );
        assert_eq!(w.recover(acked - 1), Err(RecoverError::TooFarBehind));
    }

    #[test]
    fn acknowledge_trims_to_the_unacknowledged_tail_plus_slack() {
        let mut w = writer(true);
        let total = ACK_RETAIN_SLACK_PACKETS + 100;
        for _ in 0..total {
            w.write_packet(0, b"x").unwrap();
        }
        w.acknowledge(w.sequence());
        // Everything is acknowledged; only the slack margin remains.
        let oldest_recoverable = (total - ACK_RETAIN_SLACK_PACKETS) as i64;
        assert_eq!(
            w.recover(oldest_recoverable).unwrap().len(),
            ACK_RETAIN_SLACK_PACKETS
        );
        assert_eq!(
            w.recover(oldest_recoverable - 1),
            Err(RecoverError::TooFarBehind)
        );
    }

    #[test]
    fn acknowledge_keeps_unacknowledged_packets() {
        let mut w = writer(true);
        for _ in 0..10 {
            w.write_packet(0, b"x").unwrap();
        }
        w.acknowledge(4);
        // Nothing may be dropped: 6 unacknowledged + slack exceeds the 10 kept.
        assert_eq!(w.recover(0).unwrap().len(), 10);
    }

    #[test]
    fn acknowledge_bounds_bulk_slack_to_the_packet_floor() {
        let mut w = writer(true);
        let chunk = vec![0u8; 64 * 1024];
        let total = 100;
        for _ in 0..total {
            w.write_packet(0, &chunk).unwrap();
        }
        let unacknowledged = 5;
        w.acknowledge(w.sequence() - unacknowledged);
        // Every unacknowledged frame plus exactly the floor of acknowledged
        // ones survive, even though the floor alone exceeds the byte slack.
        let kept = unacknowledged as usize + ACK_RETAIN_FLOOR_PACKETS;
        let oldest_recoverable = w.sequence() - kept as i64;
        assert_eq!(w.recover(oldest_recoverable).unwrap().len(), kept);
        assert_eq!(
            w.recover(oldest_recoverable - 1),
            Err(RecoverError::TooFarBehind)
        );
    }

    #[test]
    fn acknowledge_keeps_acknowledged_packets_within_the_byte_slack() {
        let mut w = writer(true);
        let payload = vec![0u8; 4 * 1024];
        for _ in 0..ACK_RETAIN_SLACK_PACKETS {
            w.write_packet(0, &payload).unwrap();
        }
        w.acknowledge(w.sequence());
        let wire_len = 2 + payload.len() + MAC_LEN;
        let kept = ACK_RETAIN_SLACK_BYTES / wire_len;
        assert!(kept > ACK_RETAIN_FLOOR_PACKETS);
        let oldest_recoverable = w.sequence() - kept as i64;
        assert_eq!(w.recover(oldest_recoverable).unwrap().len(), kept);
        assert_eq!(
            w.recover(oldest_recoverable - 1),
            Err(RecoverError::TooFarBehind)
        );
    }

    #[test]
    fn delivery_backlog_counts_bytes_written_after_the_latest_acknowledgement() {
        let mut w = writer(true);
        let payload = vec![0u8; 1000];
        let wire_len = (2 + payload.len() + MAC_LEN) as i64;
        for _ in 0..10 {
            w.write_packet(0, &payload).unwrap();
        }
        // A peer that never acknowledged is a legacy peer: no backlog signal.
        assert_eq!(w.delivery_backlog(), None);
        w.acknowledge(4);
        assert_eq!(w.delivery_backlog(), Some((4, 6 * wire_len)));
        w.write_packet(0, &payload).unwrap();
        assert_eq!(w.delivery_backlog(), Some((4, 7 * wire_len)));
        w.acknowledge(w.sequence());
        assert_eq!(w.delivery_backlog(), Some((11, 0)));
    }

    #[test]
    fn acknowledge_ignores_implausible_and_disconnected_states() {
        let mut w = writer(true);
        for _ in 0..ACK_RETAIN_SLACK_PACKETS + 50 {
            w.write_packet(0, b"x").unwrap();
        }
        let len = |w: &BackedWriter| w.recover(0).map(|out| out.len());
        let full = len(&w).unwrap();
        w.acknowledge(w.sequence() + 1); // ahead of what was written
        assert_eq!(len(&w), Ok(full));
        w.acknowledge(-1);
        assert_eq!(len(&w), Ok(full));
        w.invalidate();
        w.acknowledge(w.sequence());
        w.revive();
        assert_eq!(len(&w), Ok(full));
    }

    #[test]
    fn disconnected_backup_keeps_full_catchup_history() {
        let mut w = writer(false);
        let chunk = vec![0u8; 3 * 1024 * 1024];
        for _ in 0..3 {
            assert_eq!(
                w.write_packet(0, &chunk).unwrap(),
                WriterOutcome::BufferedOnly
            );
        }
        // Beyond the connected cap, but every packet must stay replayable.
        assert_eq!(w.recover(0).unwrap().len(), 3);
    }

    #[test]
    fn revive_trims_oldest_history_above_the_backup_cap() {
        let mut writer = writer(true);
        let old = vec![0u8; 1024 * 1024];
        for _ in 0..6 {
            writer.write_packet(0, &old).unwrap();
        }
        writer.invalidate();
        let chunk = vec![0u8; 20 * 1024 * 1024];
        for _ in 0..3 {
            assert_eq!(
                writer.write_packet(0, &chunk).unwrap(),
                WriterOutcome::BufferedOnly
            );
        }
        let before = writer.recover(0).unwrap().len();
        assert!(before > 3);
        let sequence = writer.sequence();
        writer.revive();
        assert!(writer.recover(0).is_err());
        assert_eq!(writer.recover(sequence - 3).unwrap().len(), 3);
        assert!(matches!(
            writer.write_packet(0, b"y").unwrap(),
            WriterOutcome::Send(_)
        ));
    }

    #[test]
    fn revive_allows_sending_again() {
        let mut w = writer(false);
        w.write_packet(0, b"x").unwrap();
        w.revive();
        assert!(matches!(
            w.write_packet(0, b"y").unwrap(),
            WriterOutcome::Send(_)
        ));
    }

    #[test]
    fn backup_size_accounts_for_per_packet_overhead() {
        // Upstream #946: backup byte accounting includes per-packet container
        // overhead, and stays balanced across acknowledge/eviction cycles.
        let mut w = writer(true);
        let wire_len = (2 + 1 + MAC_LEN) as i64;
        for _ in 0..10 {
            w.write_packet(0, b"x").unwrap();
        }
        assert_eq!(w.backup_size, 10 * (wire_len + PACKET_OVERHEAD_BYTES));
        w.acknowledge(w.sequence());
        assert_eq!(w.backup_size, 10 * (wire_len + PACKET_OVERHEAD_BYTES));
        // Writing enough tiny packets to push past the slack trims cleanly
        // without underflowing or drifting `backup_size`.
        let total = ACK_RETAIN_SLACK_PACKETS + 50;
        for _ in 10..total {
            w.write_packet(0, b"x").unwrap();
        }
        w.acknowledge(w.sequence());
        assert_eq!(
            w.backup_size,
            ACK_RETAIN_SLACK_PACKETS as i64 * (wire_len + PACKET_OVERHEAD_BYTES)
        );
    }

    #[test]
    fn has_capacity_matches_reserve_write_at_disconnect_buffer_boundary() {
        let mut w = writer(false);
        let per_packet_overhead = entry_bytes_for_payload(0).unwrap();
        assert_eq!(
            per_packet_overhead,
            (2 + MAC_LEN) as i64 + PACKET_OVERHEAD_BYTES
        );

        // Fill `disconnected_bytes` in three chunks plus a remainder so that
        // exactly one empty packet (`per_packet_overhead`) still fits.
        let chunk = vec![0u8; 20 * 1024 * 1024];
        for _ in 0..3 {
            assert!(w.has_capacity(chunk.len() as i64));
            assert_eq!(
                w.write_packet(0, &chunk).unwrap(),
                WriterOutcome::BufferedOnly
            );
        }
        let target_before_last = DISCONNECT_BUFFER_BYTES - per_packet_overhead;
        let remainder_payload_len =
            (target_before_last - w.disconnected_bytes - per_packet_overhead) as usize;
        assert!(w.has_capacity(remainder_payload_len as i64));
        assert_eq!(
            w.write_packet(0, &vec![0u8; remainder_payload_len])
                .unwrap(),
            WriterOutcome::BufferedOnly
        );
        assert_eq!(w.disconnected_bytes, target_before_last);
        assert_eq!(w.backup_size, target_before_last);

        // 1 payload byte exceeds the boundary once framing + MAC + overhead are
        // included; both `has_capacity` and `reserve_write` must agree.
        assert!(!w.has_capacity(1));
        assert_eq!(w.write_packet(0, b"x").unwrap(), WriterOutcome::Skipped);

        // An empty packet fits the exact remaining overhead budget.
        assert!(w.has_capacity(0));
        assert_eq!(w.write_packet(0, b"").unwrap(), WriterOutcome::BufferedOnly);
        assert_eq!(w.disconnected_bytes, DISCONNECT_BUFFER_BYTES);
        assert_eq!(w.backup_size, DISCONNECT_BUFFER_BYTES);

        // Now even an empty packet is rejected by both `has_capacity` and `write_packet`.
        assert!(!w.has_capacity(0));
        assert_eq!(w.write_packet(0, b"").unwrap(), WriterOutcome::Skipped);
    }
}
