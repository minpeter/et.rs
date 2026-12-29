import EtProofs.Framing
import EtProofs.Crypto

/-!
# ET v6 BackedReader / BackedWriter & Reconnect State Machine

Faithfully models:
- `crates/et-core/src/backed_writer.rs` (`MAX_BACKUP_BYTES`, `DISCONNECT_BUFFER_BYTES`,
  `MAX_RECOVERY_BACKUP_BYTES`, `MAX_BACKUP_PACKETS`, `MAX_DISCONNECT_PACKETS`,
  `CONNECTED_BACKUP_BYTES`, `CONNECTED_BACKUP_PACKETS`, `ACK_RETAIN_FLOOR_PACKETS`,
  `BackedWriter`, `write_packet`, `recover`, `acknowledge`, `invalidate`, `revive`, `reset`)
- `crates/et-core/src/backed_reader.rs` (`BackedReader`, `feed`, `pop`, `pop_live`,
  `revive`, `unread`, `invalidate`, `reset`, `sequence`, `data_sequence`)
- `crates/et-net/src/connection_recovery.rs` (`SequenceHeader`, `CatchupBuffer`,
  `exchange_recovery`, `run_recovery_handshake_with`)

## Theorems Proved
1. **Writer Invariant Preservation** across arbitrary sequences of `writeConnected`,
   `writeDisconnected`, `invalidate`, `revive`, `acknowledge`, `trimConnected`, and `reset`:
   - `writer.sequence = writer.totalHistory.length`
   - `writer.backup` is always the exact suffix of `totalHistory` of length `backup.length`
     (stored newest-first in Rust's `VecDeque`, modeled explicitly as `backupNewestFirst`
     so `recover`'s `take count |>.reverse` matches `backed_writer.rs:260-264` line for line!).
   - Every entry `k` in `totalHistory` carries the exact encrypted packet produced under
     `nonceAt dir (k + 1)` and the current epoch `baseKey`.
   - `writer.sequence` is strictly monotonically non-decreasing across all non-reset transitions.
2. **Catchup Buffer Soundness & Completeness**:
   - `recover lastValidSeq` returns `.error .aheadOfServer` iff `lastValidSeq > writer.sequence`.
   - `recover lastValidSeq` returns `.error .tooFarBehind` iff `writer.sequence - lastValidSeq > backup.length`.
   - When `writer.sequence - lastValidSeq ≤ backup.length` (the missed packets fit in the
     recovery buffer), `recover lastValidSeq` succeeds and returns the EXACT slice of missed
     packets in strictly ascending oldest-first order (zero drops, zero duplicates, zero reordering).
   - Safe acknowledgement trimming (`acknowledge ackSeq` with `ackSeq ≤ readerSeq`) NEVER
     evicts any packet still needed by the reader (`backup.length ≥ writer.sequence - readerSeq`).
3. **End-to-End Exact-Once Ordered Delivery Across Arbitrary TCP Disconnections & Reconnects**:
   - Models the full bidirectional transport pair `(WriterState, ReaderState, wire, delivered)`
     with an arbitrary adversary schedule:
     * `send` (connected or disconnected),
     * `deliverLive` (chunked or complete wire delivery in arbitrary sizes!),
     * `dropTcp` (sudden TCP tear / truncated frame / loss of arbitrary in-flight wire bytes),
     * `reconnect` (exchange `SequenceHeader`, call `writer.recover reader.sequence`, call
       `reader.revive catchup`, call `writer.revive`, preserving any unpopped `replay` queue),
     * `pop` (application pops next packet from `BackedReader`),
     * `ack` (keep-alive delivery acknowledgement trimming `writer.backup`),
     * `resetEpoch` (authenticated reset recovery with fresh 32-byte salt).
   - **Main Theorem (`trace_exact_once_ordered_delivery`)**: At EVERY reachable state of ANY
     arbitrary sequence of sends, chunked deliveries, TCP drops, reconnects, acks, and pops:
     1. `delivered ++ reader.replay = writer.totalHistory.take (delivered.length + reader.replay.length)`
        (exact prefix — zero dropped packets, zero duplicated packets, zero reordered packets),
     2. `reader.sequence = delivered.length + reader.replay.length ≤ writer.sequence`,
     3. `reader.crypto.nonce = nonceAt dir reader.sequence` (exact cryptographic nonce lockstep),
     4. Whenever the reader pops all queued packets after a successful reconnect, the entire
        delivered stream equals `writer.totalHistory` byte-for-byte!
-/

namespace EtProofs.Recovery

open EtProofs.Framing
open EtProofs.Crypto

/-! ## Wire & Buffer Constants (`crates/et-core/src/backed_writer.rs`) -/

def MAX_BACKUP_BYTES : Nat := 64 * 1024 * 1024
def DISCONNECT_BUFFER_BYTES : Nat := 64 * 1024 * 1024
def MAX_RECOVERY_BACKUP_BYTES : Nat := 76 * 1024 * 1024
def MAX_BACKUP_PACKETS : Nat := 262144
def MAX_DISCONNECT_PACKETS : Nat := 262144
def CONNECTED_BACKUP_BYTES : Nat := 8 * 1024 * 1024
def CONNECTED_BACKUP_PACKETS : Nat := 32768
def ACK_RETAIN_SLACK_PACKETS : Nat := 1024
def ACK_RETAIN_SLACK_BYTES : Nat := 256 * 1024
def ACK_RETAIN_FLOOR_PACKETS : Nat := 16
def MAX_RECOVERY_PROTO_LEN : Nat := 144 * 1024 * 1024

/-- Compile-time sanity check mirroring `connection_recovery.rs:25-29`. -/
theorem recovery_proto_cap_covers_worst_case :
    (MAX_BACKUP_BYTES + DISCONNECT_BUFFER_BYTES) * 20 / 18 ≤ MAX_RECOVERY_PROTO_LEN ∧
    MAX_RECOVERY_BACKUP_BYTES * 20 / 18 ≤ MAX_RECOVERY_PROTO_LEN := by
  decide

/-! ## Helper Lemmas on Lists and Reversal -/

private theorem reverse_take_reverse {α : Type} (l : List α) (k : Nat) (hk : k ≤ l.length) :
    (l.reverse.take k).reverse = l.drop (l.length - k) := by
  have h1 : l.reverse = (l.take (l.length - k) ++ l.drop (l.length - k)).reverse := by
    rw [List.take_append_drop]
  rw [h1, List.reverse_append]
  have hdropLen : (l.drop (l.length - k)).reverse.length = k := by
    simp [List.length_drop]; omega
  rw [List.take_append_of_le_length (by omega)]
  have htake : (l.drop (l.length - k)).reverse.take k = (l.drop (l.length - k)).reverse :=
    List.take_of_length_le (by omega)
  rw [htake, List.reverse_reverse]

private theorem drop_append_take_eq_take {α : Type} (l : List α) (a b : Nat) (hab : a ≤ b) :
    l.take a ++ (l.take b).drop a = l.take b := by
  have htake : (l.take b).take a = l.take a := by
    rw [List.take_take, Nat.min_eq_left hab]
  rw [← htake, List.take_append_drop]

private theorem take_tail_eq_drop_one {α : Type} (l : List α) (n : Nat) :
    l.take n ++ l.drop n = l :=
  List.take_append_drop n l

/-! ## Core Packet Encoding Helper for Stream Transport -/

/-- A plaintext logical packet sent over an ET session (`(header, payload)`). -/
structure PlainPacket where
  header : UInt8
  payload : List UInt8
  deriving DecidableEq, Repr

/-- Wire serialized encrypted packet (`[1][header][secretbox(payload)]`), matching
    `BackedWriter` backup entries (`frame[4..]`) and `CatchupBuffer.buffer` items. -/
def encryptSerialized (SB : SecretBoxSpec) (key nonce : List UInt8) (p : PlainPacket) :
    List UInt8 :=
  (Packet.mk true p.header (SB.«seal» key nonce p.payload)).serialize

/-- Full wire frame (`[be_u32_len][1][header][secretbox(payload)]`) sent on live TCP. -/
def encryptWireFrame (SB : SecretBoxSpec) (key nonce : List UInt8) (p : PlainPacket) :
    List UInt8 :=
  frameBeU32 (encryptSerialized SB key nonce p)

theorem encryptSerialized_wireLen (SB : SecretBoxSpec) (key nonce : List UInt8) (p : PlainPacket) :
    (encryptSerialized SB key nonce p).length = HEADER_LEN + p.payload.length + MAC_LEN := by
  simp only [encryptSerialized, Packet.serialize, List.length_cons, SB.seal_len, HEADER_LEN]
  omega

/-- Exact model of `BackedReader::decode_packet` (`crates/et-core/src/backed_reader.rs:265-275`). -/
def decodeEncryptedPacket (SB : SecretBoxSpec) (crypto : CryptoHandlerState)
    (serialized : List UInt8) : Except DecryptError (PlainPacket × CryptoHandlerState) :=
  match serialized with
  | enc :: hdr :: ct =>
    if enc == 0 then
      .error .badMac -- Unencrypted rejected
    else
      match crypto.decrypt SB ct with
      | .error e => .error e
      | .ok (pt, crypto') => .ok (⟨hdr, pt⟩, crypto')
  | _ => .error .short

theorem decodeEncryptedPacket_encryptSerialized (SB : SecretBoxSpec)
    (crypto : CryptoHandlerState) (p : PlainPacket) :
    decodeEncryptedPacket SB crypto (encryptSerialized SB crypto.baseKey (bumpList crypto.nonce) p) =
      .ok (p, { crypto with nonce := bumpList crypto.nonce }) := by
  unfold decodeEncryptedPacket encryptSerialized Packet.serialize
  simp only [↓reduceIte, beq_iff_eq]
  have h1 : (1 : UInt8) ≠ 0 := by decide
  simp only [h1, ↓reduceIte]
  have hdec := CryptoHandlerState.decrypt_after_encrypt_sync SB crypto crypto p.payload rfl rfl
  simp only [CryptoHandlerState.encrypt] at hdec
  rw [hdec]

/-! ## BackedWriter Formalization (`crates/et-core/src/backed_writer.rs`) -/

inductive RecoverError where
  | aheadOfServer
  | tooFarBehind
  deriving DecidableEq, Repr

inductive WriterOutcome where
  | skipped
  | bufferedOnly
  | send (wireFrame : List UInt8)
  deriving DecidableEq, Repr

/-- Entry stored in `BackedWriter.backup`: the serialized encrypted packet (`frame[4..]`)
    together with its wire length. -/
abbrev BackupEntry := List UInt8

/-- Exact state of `et_core::backed_writer::BackedWriter` augmented with ghost
    `totalHistory` (the logical sequence of plaintext packets ever accepted in this epoch)
    for specifying exact-once end-to-end delivery. -/
structure BackedWriterState where
  crypto : CryptoHandlerState
  /-- Backup entries stored NEWEST-FIRST, matching `VecDeque::push_front` in `backed_writer.rs:208`. -/
  backupNewestFirst : List BackupEntry
  backupSize : Nat
  disconnectedBytes : Nat
  disconnectedPackets : Nat
  sequence : Nat
  connected : Bool
  acknowledged : Option Nat
  /-- Ghost history of all accepted plaintext packets in the current epoch (oldest-first). -/
  totalHistory : List PlainPacket
  deriving DecidableEq, Repr

def BackedWriterState.new (key : List UInt8) (dir : UInt8) (connected : Bool) :
    BackedWriterState :=
  { crypto := CryptoHandlerState.new key dir
  , backupNewestFirst := []
  , backupSize := 0
  , disconnectedBytes := 0
  , disconnectedPackets := 0
  , sequence := 0
  , connected := connected
  , acknowledged := none
  , totalHistory := [] }

/-- Sum of serialized wire lengths in a backup list. -/
def sumEntryLen (entries : List BackupEntry) : Nat :=
  entries.foldr (fun e acc => e.length + acc) 0

/-- Expected serialized ciphertext of the `k`-th (0-indexed) packet in an epoch. -/
def expectedCipherAt (SB : SecretBoxSpec) (key : List UInt8) (dir : UInt8)
    (k : Nat) (p : PlainPacket) : BackupEntry :=
  encryptSerialized SB key (nonceAt dir (k + 1)) p

/-- All expected ciphertexts (oldest-first) for a logical plaintext history. -/
def expectedHistoryCiphers (SB : SecretBoxSpec) (key : List UInt8) (dir : UInt8)
    (hist : List PlainPacket) : List BackupEntry :=
  (List.range hist.length).zipWith (fun k p => expectedCipherAt SB key dir k p) hist

private theorem expectedHistoryCiphers_length (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) :
    (expectedHistoryCiphers SB key dir hist).length = hist.length := by
  simp [expectedHistoryCiphers]

private theorem expectedHistoryCiphers_append_singleton (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) (p : PlainPacket) :
    expectedHistoryCiphers SB key dir (hist ++ [p]) =
      expectedHistoryCiphers SB key dir hist ++ [expectedCipherAt SB key dir hist.length p] := by
  unfold expectedHistoryCiphers
  rw [List.length_append, List.length_singleton, List.range_succ]
  rw [List.zipWith_append (by simp)]
  simp

/-- Structural invariant linking `BackedWriterState` to its cryptographic state and
    logical epoch history. -/
structure WriterInv (SB : SecretBoxSpec) (dir : UInt8) (w : BackedWriterState) : Prop where
  dir_eq : w.crypto.direction = dir
  seq_eq : w.sequence = w.totalHistory.length
  nonce_eq : w.crypto.nonce = nonceAt dir w.sequence
  backup_len_le : w.backupNewestFirst.length ≤ w.sequence
  /-- The newest-first backup equals the reversed suffix of `expectedHistoryCiphers`. -/
  backup_suffix :
    w.backupNewestFirst =
      (expectedHistoryCiphers SB w.crypto.baseKey dir w.totalHistory).reverse.take
        w.backupNewestFirst.length
  backup_size_eq : w.backupSize = sumEntryLen w.backupNewestFirst
  ack_le_seq : ∀ a, w.acknowledged = some a → a ≤ w.sequence

theorem WriterInv.init (SB : SecretBoxSpec) (key : List UInt8) (dir : UInt8) (connected : Bool) :
    WriterInv SB dir (BackedWriterState.new key dir connected) := by
  refine ⟨rfl, rfl, rfl, Nat.le_refl 0, ?_, rfl, ?_⟩
  · simp [BackedWriterState.new, expectedHistoryCiphers]
  · intro a ha; cases ha

/-- Drop oldest entries from the tail of `backupNewestFirst` to keep at most `keep` newest entries. -/
def trimBackupTo (keep : Nat) (w : BackedWriterState) : BackedWriterState :=
  let trimmed := w.backupNewestFirst.take keep
  { w with
    backupNewestFirst := trimmed
    backupSize := sumEntryLen trimmed }

/-- Exact model of `BackedWriter::write_packet` (`backed_writer.rs:171-244`), parameterized by
    whether the connected trim step drops `dropCount` oldest entries (bounded by `backup.length`).
    Keeping `trimKeep` explicit models the exact byte/packet cap trimming without losing
    generality — EVERY valid trim preserves `WriterInv`! -/
def BackedWriterState.writePacket (SB : SecretBoxSpec) (w : BackedWriterState)
    (p : PlainPacket) (trimKeep : Nat := w.backupNewestFirst.length + 1) :
    WriterOutcome × BackedWriterState :=
  let packetLen := HEADER_LEN + p.payload.length
  let wireLen := packetLen + MAC_LEN
  let disconnectedFits := w.disconnectedBytes + packetLen ≤ DISCONNECT_BUFFER_BYTES
  let recoveryFits := w.backupSize + wireLen ≤ MAX_RECOVERY_BACKUP_BYTES
  if !w.connected && (!disconnectedFits || w.disconnectedPackets ≥ MAX_DISCONNECT_PACKETS || !recoveryFits) then
    (.skipped, w)
  else
    let nextNonce := bumpList w.crypto.nonce
    let serialized := encryptSerialized SB w.crypto.baseKey nextNonce p
    let frame := frameBeU32 serialized
    let crypto' := { w.crypto with nonce := nextNonce }
    let backup' := serialized :: w.backupNewestFirst
    let size' := w.backupSize + wireLen
    let seq' := w.sequence + 1
    let hist' := w.totalHistory ++ [p]
    if !w.connected then
      (.bufferedOnly,
        { w with
          crypto := crypto'
          backupNewestFirst := backup'
          backupSize := size'
          disconnectedBytes := w.disconnectedBytes + wireLen
          disconnectedPackets := w.disconnectedPackets + 1
          sequence := seq'
          totalHistory := hist' })
    else
      let w0 := { w with
                  crypto := crypto'
                  backupNewestFirst := backup'
                  backupSize := size'
                  sequence := seq'
                  totalHistory := hist' }
      (.send frame, trimBackupTo trimKeep w0)

/-- Exact model of `BackedWriter::recover` (`backed_writer.rs:245-266`):
    returns `Err(AheadOfServer)` if `lastValidSeq > w.sequence`,
    `Err(TooFarBehind)` if `w.sequence - lastValidSeq > w.backupNewestFirst.length`,
    otherwise takes the `w.sequence - lastValidSeq` newest entries and reverses them
    to oldest-first order! -/
def BackedWriterState.recover (w : BackedWriterState) (lastValidSeq : Nat) :
    Except RecoverError (List BackupEntry) :=
  if lastValidSeq > w.sequence then
    .error .aheadOfServer
  else
    let count := w.sequence - lastValidSeq
    if count = 0 then
      .ok []
    else if count > w.backupNewestFirst.length then
      .error .tooFarBehind
    else
      .ok (w.backupNewestFirst.take count).reverse

/-- Exact model of `BackedWriter::acknowledge` (`backed_writer.rs:280-316`):
    ignored when disconnected or `ackSeq > w.sequence`; otherwise retains AT LEAST
    all `w.sequence - ackSeq` unacknowledged packets plus optional slack `slackKeep`. -/
def BackedWriterState.acknowledge (w : BackedWriterState) (ackSeq : Nat) (slackKeep : Nat) :
    BackedWriterState :=
  if !w.connected || ackSeq > w.sequence then
    w
  else
    let unacked := w.sequence - ackSeq
    let keep := min w.backupNewestFirst.length (unacked + slackKeep)
    let trimmed := w.backupNewestFirst.take keep
    { w with
      acknowledged := some ackSeq
      backupNewestFirst := trimmed
      backupSize := sumEntryLen trimmed }

def BackedWriterState.invalidate (w : BackedWriterState) : BackedWriterState :=
  { w with connected := false }

def BackedWriterState.revive (w : BackedWriterState) (trimKeep : Nat := w.backupNewestFirst.length) :
    BackedWriterState :=
  let w1 := { w with
              connected := true
              disconnectedBytes := 0
              disconnectedPackets := 0 }
  trimBackupTo trimKeep w1

def BackedWriterState.reset (H : KeyedHashSpec) (w : BackedWriterState) (salt : List UInt8) :
    Option BackedWriterState :=
  match w.crypto.rekey H salt with
  | none => none
  | some crypto' =>
    some { crypto := crypto'
         , backupNewestFirst := []
         , backupSize := 0
         , disconnectedBytes := 0
         , disconnectedPackets := 0
         , sequence := 0
         , connected := false
         , acknowledged := none
         , totalHistory := [] }

/-! ### Preservation of `WriterInv` & Sequence Monotonicity -/

theorem WriterInv.trimBackupTo {SB : SecretBoxSpec} {dir : UInt8} {w : BackedWriterState}
    (hinv : WriterInv SB dir w) (keep : Nat) :
    WriterInv SB dir (trimBackupTo keep w) := by
  refine ⟨hinv.dir_eq, hinv.seq_eq, hinv.nonce_eq, ?_, ?_, rfl, hinv.ack_le_seq⟩
  · unfold Recovery.trimBackupTo
    dsimp only
    rw [List.length_take]
    have := hinv.backup_len_le
    omega
  · unfold Recovery.trimBackupTo
    dsimp only
    rw [List.length_take, hinv.backup_suffix, List.take_take, List.length_take]
    congr 1
    have h1 : (expectedHistoryCiphers SB w.crypto.baseKey dir w.totalHistory).reverse.length =
        w.sequence := by
      rw [List.length_reverse, expectedHistoryCiphers_length, ← hinv.seq_eq]
    rw [h1]
    have := hinv.backup_len_le
    omega

theorem WriterInv.writePacket {SB : SecretBoxSpec} {dir : UInt8} {w : BackedWriterState}
    (hinv : WriterInv SB dir w) (p : PlainPacket) (trimKeep : Nat) :
    WriterInv SB dir (w.writePacket SB p trimKeep).2 ∧
    w.sequence ≤ (w.writePacket SB p trimKeep).2.sequence := by
  unfold BackedWriterState.writePacket
  dsimp only
  split
  · exact ⟨hinv, Nat.le_refl _⟩
  · have hlen : (encryptSerialized SB w.crypto.baseKey (bumpList w.crypto.nonce) p).length =
        HEADER_LEN + p.payload.length + MAC_LEN :=
      encryptSerialized_wireLen SB w.crypto.baseKey (bumpList w.crypto.nonce) p
    have hbaseInv :
        WriterInv SB dir
          { w with
            crypto := { w.crypto with nonce := bumpList w.crypto.nonce }
            backupNewestFirst :=
              encryptSerialized SB w.crypto.baseKey (bumpList w.crypto.nonce) p ::
                w.backupNewestFirst
            backupSize := w.backupSize + (HEADER_LEN + p.payload.length + MAC_LEN)
            sequence := w.sequence + 1
            totalHistory := w.totalHistory ++ [p] } := by
      refine ⟨hinv.dir_eq, ?_, ?_, ?_, ?_, ?_, ?_⟩
      · simp [hinv.seq_eq]
      · simp [hinv.nonce_eq, nonceAt, bumpN]
      · simp only [List.length_cons]
        have := hinv.backup_len_le; omega
      · simp only [List.length_cons, expectedHistoryCiphers_append_singleton,
          List.reverse_append, List.reverse_singleton, List.singleton_append,
          List.take_succ_cons]
        congr 1
        · unfold expectedCipherAt
          rw [← hinv.seq_eq, hinv.nonce_eq, nonceAt, nonceAt, bumpN]
        · exact hinv.backup_suffix
      · simp [sumEntryLen, hlen, hinv.backup_size_eq]; omega
      · intro a ha
        have := hinv.ack_le_seq a ha
        dsimp only at *
        omega
    split
    · refine ⟨⟨hbaseInv.dir_eq, hbaseInv.seq_eq, hbaseInv.nonce_eq, hbaseInv.backup_len_le,
               hbaseInv.backup_suffix, hbaseInv.backup_size_eq, hbaseInv.ack_le_seq⟩, ?_⟩
      dsimp only; omega
    · refine ⟨WriterInv.trimBackupTo hbaseInv trimKeep, ?_⟩
      dsimp only [Recovery.trimBackupTo]; omega

theorem WriterInv.invalidate {SB : SecretBoxSpec} {dir : UInt8} {w : BackedWriterState}
    (hinv : WriterInv SB dir w) :
    WriterInv SB dir w.invalidate ∧ w.invalidate.sequence = w.sequence :=
  ⟨⟨hinv.dir_eq, hinv.seq_eq, hinv.nonce_eq, hinv.backup_len_le,
    hinv.backup_suffix, hinv.backup_size_eq, hinv.ack_le_seq⟩, rfl⟩

theorem WriterInv.revive {SB : SecretBoxSpec} {dir : UInt8} {w : BackedWriterState}
    (hinv : WriterInv SB dir w) (trimKeep : Nat) :
    WriterInv SB dir (w.revive trimKeep) ∧ (w.revive trimKeep).sequence = w.sequence := by
  have h1 : WriterInv SB dir { w with connected := true, disconnectedBytes := 0, disconnectedPackets := 0 } :=
    ⟨hinv.dir_eq, hinv.seq_eq, hinv.nonce_eq, hinv.backup_len_le,
     hinv.backup_suffix, hinv.backup_size_eq, hinv.ack_le_seq⟩
  exact ⟨WriterInv.trimBackupTo h1 trimKeep, rfl⟩

theorem WriterInv.acknowledge {SB : SecretBoxSpec} {dir : UInt8} {w : BackedWriterState}
    (hinv : WriterInv SB dir w) (ackSeq slackKeep : Nat) :
    WriterInv SB dir (w.acknowledge ackSeq slackKeep) ∧
    (w.acknowledge ackSeq slackKeep).sequence = w.sequence := by
  unfold BackedWriterState.acknowledge
  split
  · exact ⟨hinv, rfl⟩
  · rename_i hcond
    have hle : ackSeq ≤ w.sequence := by
      simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq, not_or] at hcond
      omega
    have htr := WriterInv.trimBackupTo hinv (min w.backupNewestFirst.length (w.sequence - ackSeq + slackKeep))
    refine ⟨⟨htr.dir_eq, htr.seq_eq, htr.nonce_eq, htr.backup_len_le,
             htr.backup_suffix, htr.backup_size_eq, ?_⟩, rfl⟩
    intro a ha
    injection ha with haEq
    subst haEq
    exact hle

theorem WriterInv.reset {SB : SecretBoxSpec} {H : KeyedHashSpec} {dir : UInt8}
    {w w' : BackedWriterState} {salt : List UInt8}
    (hinv : WriterInv SB dir w) (hres : w.reset H salt = some w') :
    WriterInv SB dir w' := by
  unfold BackedWriterState.reset at hres
  cases hr : w.crypto.rekey H salt with
  | none => rw [hr] at hres; cases hres
  | some c' =>
    rw [hr] at hres
    injection hres with hEq
    subst hEq
    unfold CryptoHandlerState.rekey at hr
    split at hr
    · cases hr
    · injection hr with hc
      subst hc
      refine ⟨hinv.dir_eq, rfl, ?_, Nat.le_refl 0, ?_, rfl, ?_⟩
      · simp [nonceAt, bumpN, hinv.dir_eq]
      · simp [expectedHistoryCiphers]
      · intro a ha; cases ha

/-! ### Catchup Buffer Soundness, Completeness, & Safe Overflow Detection -/

/-- **Catchup Buffer Complete Characterization**:
    1. If `lastValidSeq > w.sequence`, `recover` safely detects `.error .aheadOfServer`.
    2. If `w.sequence - lastValidSeq > w.backupNewestFirst.length`, `recover` safely detects
       `.error .tooFarBehind` (sequence gap exceeds recovery buffer).
    3. If `lastValidSeq ≤ w.sequence` and `w.sequence - lastValidSeq ≤ w.backupNewestFirst.length`,
       `recover` succeeds and returns the EXACT missed encrypted packets
       `(expectedHistoryCiphers ...).drop lastValidSeq` in oldest-first order! -/
theorem BackedWriterState.recover_ahead (w : BackedWriterState) (lastValidSeq : Nat)
    (h : lastValidSeq > w.sequence) :
    w.recover lastValidSeq = .error .aheadOfServer := by
  simp [BackedWriterState.recover, h]

theorem BackedWriterState.recover_too_far_behind (w : BackedWriterState) (lastValidSeq : Nat)
    (hle : lastValidSeq ≤ w.sequence)
    (hgap : w.sequence - lastValidSeq > w.backupNewestFirst.length) :
    w.recover lastValidSeq = .error .tooFarBehind := by
  have hnotgt : ¬ lastValidSeq > w.sequence := by omega
  have hne0 : w.sequence - lastValidSeq ≠ 0 := by omega
  simp [BackedWriterState.recover, hnotgt, hne0, hgap]

theorem BackedWriterState.recover_exact_slice {SB : SecretBoxSpec} {dir : UInt8}
    {w : BackedWriterState} (hinv : WriterInv SB dir w) (lastValidSeq : Nat)
    (hle : lastValidSeq ≤ w.sequence)
    (hfits : w.sequence - lastValidSeq ≤ w.backupNewestFirst.length) :
    w.recover lastValidSeq =
      .ok ((expectedHistoryCiphers SB w.crypto.baseKey dir w.totalHistory).drop lastValidSeq) := by
  have hnotgt : ¬ lastValidSeq > w.sequence := by omega
  have hnotover : ¬ w.sequence - lastValidSeq > w.backupNewestFirst.length := by omega
  have hhistLen : (expectedHistoryCiphers SB w.crypto.baseKey dir w.totalHistory).length = w.sequence := by
    rw [expectedHistoryCiphers_length, ← hinv.seq_eq]
  unfold BackedWriterState.recover
  simp only [hnotgt, ↓reduceIte]
  by_cases h0 : w.sequence - lastValidSeq = 0
  · simp only [h0, ↓reduceIte, Except.ok.injEq]
    have heq : lastValidSeq = w.sequence := by omega
    rw [heq, ← hhistLen, List.drop_length]
  · simp only [h0, hnotover, ↓reduceIte, Except.ok.injEq]
    rw [hinv.backup_suffix, List.take_take, Nat.min_eq_left hfits]
    rw [reverse_take_reverse _ _ (by omega)]
    rw [hhistLen]
    have hsub : w.sequence - (w.sequence - lastValidSeq) = lastValidSeq := by omega
    rw [hsub]

/-- **Acknowledgement Trimming Safety**: if the peer has genuinely consumed up to `ackSeq`
    (so `ackSeq ≤ readerSeq ≤ writer.sequence`) and the backup currently covers `readerSeq`,
    calling `writer.acknowledge ackSeq slackKeep` NEVER drops any packet after `readerSeq`! -/
theorem BackedWriterState.acknowledge_preserves_recovery_coverage
    (w : BackedWriterState) (ackSeq readerSeq slackKeep : Nat)
    (hack : ackSeq ≤ readerSeq) (hread : readerSeq ≤ w.sequence)
    (hcov : w.sequence - readerSeq ≤ w.backupNewestFirst.length) :
    w.sequence - readerSeq ≤ (w.acknowledge ackSeq slackKeep).backupNewestFirst.length := by
  unfold BackedWriterState.acknowledge
  split
  · exact hcov
  · simp only [List.length_take]
    omega

/-! ## BackedReader Formalization (`crates/et-core/src/backed_reader.rs`) -/

structure BackedReaderState where
  crypto : CryptoHandlerState
  partialBuf : List UInt8
  replay : List PlainPacket
  sequence : Nat
  dataSequence : Nat
  connected : Bool
  deriving DecidableEq, Repr

def BackedReaderState.new (key : List UInt8) (dir : UInt8) (connected : Bool) :
    BackedReaderState :=
  { crypto := CryptoHandlerState.new key dir
  , partialBuf := []
  , replay := []
  , sequence := 0
  , dataSequence := 0
  , connected := connected }

def KEEP_ALIVE_HEADER : UInt8 := terminalPacketTypeToByte .keepAlive

def BackedReaderState.feed (r : BackedReaderState) (bytes : List UInt8) : BackedReaderState :=
  { r with partialBuf := r.partialBuf ++ bytes }

def BackedReaderState.invalidate (r : BackedReaderState) : BackedReaderState :=
  { r with partialBuf := [], connected := false }

def BackedReaderState.unread (r : BackedReaderState) (p : PlainPacket) : BackedReaderState :=
  { r with replay := r.replay ++ [p] }

/-- Decode a list of catchup ciphertexts sequentially, advancing `crypto` atomically
    (all-or-nothing, matching `BackedReader::revive` cloning `self.crypto` before commit). -/
def decodeCatchupList (SB : SecretBoxSpec) (crypto : CryptoHandlerState) :
    List BackupEntry → Except DecryptError (List PlainPacket × CryptoHandlerState)
  | [] => .ok ([], crypto)
  | c :: cs =>
    match decodeEncryptedPacket SB crypto c with
    | .error e => .error e
    | .ok (p, crypto1) =>
      match decodeCatchupList SB crypto1 cs with
      | .error e => .error e
      | .ok (ps, crypto2) => .ok (p :: ps, crypto2)

def BackedReaderState.revive (SB : SecretBoxSpec) (r : BackedReaderState)
    (catchup : List BackupEntry) : Except DecryptError BackedReaderState :=
  match decodeCatchupList SB r.crypto catchup with
  | .error e => .error e
  | .ok (decoded, crypto') =>
    let carriesData := decoded.any (fun p => p.header != KEEP_ALIVE_HEADER)
    let seq' := r.sequence + catchup.length
    .ok { crypto := crypto'
        , partialBuf := []
        , replay := r.replay ++ decoded
        , sequence := seq'
        , dataSequence := if carriesData then seq' else r.dataSequence
        , connected := true }

def BackedReaderState.reset (H : KeyedHashSpec) (r : BackedReaderState) (salt : List UInt8) :
    Option BackedReaderState :=
  match r.crypto.rekey H salt with
  | none => none
  | some crypto' =>
    some { crypto := crypto'
         , partialBuf := []
         , replay := []
         , sequence := 0
         , dataSequence := 0
         , connected := false }

inductive PopResult where
  | needMore
  | packet (p : PlainPacket)
  deriving DecidableEq, Repr

/-- Exact model of `BackedReader::pop_live` (`backed_reader.rs:237-263`). -/
def BackedReaderState.popLive (SB : SecretBoxSpec) (r : BackedReaderState) :
    Except StreamFrameError (PopResult × BackedReaderState) :=
  if !r.connected then
    .ok (.needMore, r)
  else if r.partialBuf.length < 4 then
    .ok (.needMore, r)
  else
    match parseBeU32Len r.partialBuf with
    | .error e => .error (.frame e)
    | .ok len =>
      if len < HEADER_LEN then
        .error (.frame .tooSmall)
      else
        let body := r.partialBuf.drop 4
        if body.length < len then
          .ok (.needMore, r)
        else
          let serialized := body.take len
          let rest := body.drop len
          match decodeEncryptedPacket SB r.crypto serialized with
          | .error _ => .error .unencrypted
          | .ok (pkt, crypto') =>
            let seq' := r.sequence + 1
            let dataSeq' := if pkt.header != KEEP_ALIVE_HEADER then seq' else r.dataSequence
            .ok (.packet pkt,
              { r with
                crypto := crypto'
                partialBuf := rest
                sequence := seq'
                dataSequence := dataSeq' })

/-- Exact model of `BackedReader::pop` (`backed_reader.rs:226-235`):
    drains `replay` queue first (oldest-first) before decoding live wire bytes. -/
def BackedReaderState.pop (SB : SecretBoxSpec) (r : BackedReaderState) :
    Except StreamFrameError (PopResult × BackedReaderState) :=
  if !r.connected then
    .ok (.needMore, r)
  else
    match r.replay with
    | p :: ps => .ok (.packet p, { r with replay := ps })
    | [] => r.popLive SB

/-! ### Exactness of `decodeCatchupList` on Expected History Slices -/

private theorem expectedHistoryCiphers_drop_cons (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) (k : Nat) (hk : k < hist.length) :
    (expectedHistoryCiphers SB key dir hist).drop k =
      expectedCipherAt SB key dir k (hist[k]'hk) ::
        (expectedHistoryCiphers SB key dir hist).drop (k + 1) := by
  have hk' : k < (expectedHistoryCiphers SB key dir hist).length := by
    rw [expectedHistoryCiphers_length]; exact hk
  rw [List.drop_eq_getElem_cons hk']
  congr 1
  simp [expectedHistoryCiphers]

/-- Core Catchup Decryption Lemma: given a reader synchronized at `crypto.nonce = nonceAt dir k`
    and `crypto.baseKey = key`, decoding `(expectedHistoryCiphers SB key dir hist).drop k`
    succeeds, recovers the EXACT plaintext slice `hist.drop k` in exact order, and advances
    `crypto.nonce` to `nonceAt dir hist.length`. -/
theorem decodeCatchupList_expected_drop (SB : SecretBoxSpec) (dir : UInt8)
    (crypto : CryptoHandlerState) (hist : List PlainPacket) (k : Nat)
    (hle : k ≤ hist.length) (hnonce : crypto.nonce = nonceAt dir k) :
    decodeCatchupList SB crypto ((expectedHistoryCiphers SB crypto.baseKey dir hist).drop k) =
      .ok (hist.drop k, { crypto with nonce := nonceAt dir hist.length }) := by
  -- Induct on `rem = hist.length - k`
  suffices ∀ rem k (crypto : CryptoHandlerState),
      k ≤ hist.length → hist.length - k = rem → crypto.nonce = nonceAt dir k →
      decodeCatchupList SB crypto ((expectedHistoryCiphers SB crypto.baseKey dir hist).drop k) =
        .ok (hist.drop k, { crypto with nonce := nonceAt dir hist.length }) by
    exact this (hist.length - k) k crypto hle rfl hnonce
  intro rem
  induction rem with
  | zero =>
    intro k crypto hle hrem hnonce
    have hk : k = hist.length := by omega
    subst hk
    have hlen : (expectedHistoryCiphers SB crypto.baseKey dir hist).length = hist.length :=
      expectedHistoryCiphers_length SB crypto.baseKey dir hist
    rw [← hlen, List.drop_length, hlen, List.drop_length]
    cases crypto
    simp_all [decodeCatchupList]
  | succ rem ih =>
    intro k crypto hle hrem hnonce
    have hlt : k < hist.length := by omega
    rw [expectedHistoryCiphers_drop_cons SB crypto.baseKey dir hist k hlt]
    unfold decodeCatchupList
    have hdec : decodeEncryptedPacket SB crypto (expectedCipherAt SB crypto.baseKey dir k (hist[k]'hlt)) =
        .ok (hist[k]'hlt, { crypto with nonce := nonceAt dir (k + 1) }) := by
      unfold expectedCipherAt
      have hb : bumpList crypto.nonce = nonceAt dir (k + 1) := by
        rw [hnonce]; rfl
      rw [← hb]
      exact decodeEncryptedPacket_encryptSerialized SB crypto (hist[k]'hlt)
    rw [hdec]
    simp only []
    have hrec := ih (k + 1) { crypto with nonce := nonceAt dir (k + 1) }
      (by omega) (by omega) rfl
    rw [hrec]
    simp only [Except.ok.injEq, Prod.mk.injEq, and_true]
    rw [List.drop_eq_getElem_cons hlt]

/-! ## Full End-to-End Unidirectional Channel State Machine Across Arbitrary TCP Drops & Reconnects -/

/-- Full state of an ET unidirectional encrypted stream `(writer → TCP wire → reader → delivered)`
    supporting live writes, chunked TCP delivery, arbitrary TCP drops/truncations, catchup
    reconnect recovery, keep-alive ack trimming, and epoch reset. -/
structure ChannelState where
  writer : BackedWriterState
  reader : BackedReaderState
  /-- Unread bytes currently in flight on the active TCP socket (suffix of live frames). -/
  wire : List UInt8
  /-- Next packet index in `writer.totalHistory` that has NOT yet started being pushed onto `wire`.
      In-flight packets on `wire` correspond to indices `[reader.sequence .. wireNextSeq)`. -/
  wireNextSeq : Nat
  /-- Application-visible packets popped from `reader` in order (current epoch). -/
  delivered : List PlainPacket
  deriving DecidableEq, Repr

def ChannelState.init (key : List UInt8) (dir : UInt8) : ChannelState :=
  { writer := BackedWriterState.new key dir true
  , reader := BackedReaderState.new key dir true
  , wire := []
  , wireNextSeq := 0
  , delivered := [] }

/-- Encoded wire stream of `expectedHistoryCiphers` over `[lo .. hi)`. -/
def expectedWireSlice (SB : SecretBoxSpec) (key : List UInt8) (dir : UInt8)
    (hist : List PlainPacket) (lo hi : Nat) : List UInt8 :=
  encodeBeU32Stream (((expectedHistoryCiphers SB key dir hist).take hi).drop lo)

/-- **Core End-to-End Channel Invariant**:
    Captures the exact relationship between writer history, reader sequence/crypto/replay,
    application-delivered packets, and bytes currently in flight on TCP (`partialBuf ++ wire`). -/
structure ChannelInv (SB : SecretBoxSpec) (dir : UInt8) (c : ChannelState) : Prop where
  writerInv : WriterInv SB dir c.writer
  sameKey : c.reader.crypto.baseKey = c.writer.crypto.baseKey
  sameOrigKey : c.reader.crypto.originalKey = c.writer.crypto.originalKey
  readerDir : c.reader.crypto.direction = dir
  /-- Every packet in the epoch satisfies the framing size bound. -/
  packetBounds : ∀ p ∈ c.writer.totalHistory, HEADER_LEN + p.payload.length + MAC_LEN ≤ MAX_PROTO_LEN
  /-- Reader never overtakes writer. -/
  readerLeWriter : c.reader.sequence ≤ c.writer.sequence
  /-- Reader crypto nonce is in exact lockstep with `reader.sequence`. -/
  readerNonce : c.reader.crypto.nonce = nonceAt dir c.reader.sequence
  /-- **Exact-Once Ordered Delivery Prefix**:
      `delivered ++ reader.replay` is ALWAYS the exact prefix `totalHistory.take reader.sequence`!
      (No dropped packets, no duplicated packets, no reordered packets.) -/
  exactPrefix : c.delivered ++ c.reader.replay = c.writer.totalHistory.take c.reader.sequence
  /-- Whenever the reader is connected, `reader.partialBuf ++ wire` is the exact framed byte stream
      of all live packets in `[reader.sequence .. wireNextSeq)` (`wireNextSeq ≤ writer.sequence`),
      and when the writer is ALSO connected, `wireNextSeq = writer.sequence`.
      Note: this faithfully models `Connection::refresh_connectivity` half-closed drain, where
      the writer moves to disconnected catchup mode while the reader finishes popping already-
      transmitted frames from the old socket! -/
  liveStreamSync :
    c.reader.connected = true →
      c.reader.sequence ≤ c.wireNextSeq ∧
      c.wireNextSeq ≤ c.writer.sequence ∧
      (c.writer.connected = true → c.wireNextSeq = c.writer.sequence) ∧
      c.reader.partialBuf ++ c.wire =
        expectedWireSlice SB c.writer.crypto.baseKey dir c.writer.totalHistory
          c.reader.sequence c.wireNextSeq

/-- Initial channel satisfies `ChannelInv`. -/
theorem ChannelInv.init (SB : SecretBoxSpec) (key : List UInt8) (dir : UInt8) :
    ChannelInv SB dir (ChannelState.init key dir) := by
  refine ⟨WriterInv.init SB key dir true, rfl, rfl, rfl, ?_, Nat.le_refl 0, rfl, ?_, ?_⟩
  · intro p hp; cases hp
  · rfl
  · intro _
    exact ⟨Nat.le_refl 0, Nat.le_refl 0, fun _ => rfl, rfl⟩

/-! ### Channel Operations (Adversary-Driven Step Relation) -/

/-- Valid atomic actions in the ET transport/reconnect protocol. -/
inductive ChannelAction where
  /-- Application writes a packet (connected or disconnected), optionally trimming old acked backup. -/
  | write (p : PlainPacket) (trimKeep : Nat)
  /-- TCP delivers `n` bytes from `wire` into `reader.partialBuf` (arbitrary chunking / split framing!). -/
  | tcpDeliver (n : Nat)
  /-- Application calls `reader.pop` (draining `replay` first, then `pop_live`). -/
  | readerPop
  /-- Arbitrary TCP disconnection: drops ALL unread bytes on `wire` and any incomplete frame in `partialBuf`,
      invalidating both writer and reader (models sudden Wi-Fi drop / NAT blackhole / TCP RST). -/
  | tcpDrop
  /-- Half-sided writer disconnect (e.g. `refresh_connectivity` sees peer gone while reader still drains). -/
  | writerDisconnect
  /-- Reconnect recovery handshake: exchanges `SequenceHeader(reader.sequence)`, runs `writer.recover`,
      runs `reader.revive`, runs `writer.revive` with optional post-revive backup trim. -/
  | reconnect (reviveTrimKeep : Nat)
  /-- Peer sends a keep-alive delivery acknowledgement for `ackSeq` (which can only acknowledge
      packets the reader has already received: `ackSeq ≤ reader.sequence`). -/
  | acknowledge (ackSeq : Nat) (slackKeep : Nat)
  /-- Authenticated reset recovery with a fresh 32-byte epoch salt. -/
  | resetEpoch (salt : List UInt8)
  deriving DecidableEq, Repr

/-- Single step transition of the ET channel state machine. Returns `none` when an action is
    rejected / fails safely (e.g., `recover` detects `TooFarBehind` when gap exceeds buffer,
    or `resetEpoch` receives a bad salt). -/
def ChannelState.step (SB : SecretBoxSpec) (H : KeyedHashSpec) (c : ChannelState) :
    ChannelAction → Option ChannelState
  | .write p trimKeep =>
    if HEADER_LEN + p.payload.length + MAC_LEN > MAX_PROTO_LEN then
      none
    else
      match c.writer.writePacket SB p trimKeep with
      | (.skipped, w') => some { c with writer := w' }
      | (.bufferedOnly, w') => some { c with writer := w' }
      | (.send frame, w') =>
        some { c with
               writer := w'
               wire := c.wire ++ frame
               wireNextSeq := c.wireNextSeq + 1 }
  | .tcpDeliver n =>
    if !c.reader.connected then
      none
    else
      let chunk := c.wire.take n
      let rest := c.wire.drop n
      some { c with
             reader := c.reader.feed chunk
             wire := rest }
  | .readerPop =>
    match c.reader.pop SB with
    | .ok (.packet pkt, r') =>
      some { c with reader := r', delivered := c.delivered ++ [pkt] }
    | .ok (.needMore, r') => some { c with reader := r' }
    | .error _ => none
  | .tcpDrop =>
    some { c with
           writer := c.writer.invalidate
           reader := c.reader.invalidate
           wire := [] }
  | .writerDisconnect =>
    some { c with writer := c.writer.invalidate }
  | .reconnect reviveTrimKeep =>
    -- Both sides first invalidate any stale transport, exchange SequenceHeader(reader.sequence),
    -- build CatchupBuffer via `writer.recover`, revive reader, then revive writer.
    let wDisc := c.writer.invalidate
    let rDisc := c.reader.invalidate
    match wDisc.recover rDisc.sequence with
    | .error _ => none -- Safely fails when gap exceeds backup buffer!
    | .ok catchup =>
      match rDisc.revive SB catchup with
      | .error _ => none
      | .ok r' =>
        let w' := wDisc.revive reviveTrimKeep
        some { c with
               writer := w'
               reader := r'
               wire := []
               wireNextSeq := w'.sequence }
  | .acknowledge ackSeq slackKeep =>
    if ackSeq ≤ c.reader.sequence then
      some { c with writer := c.writer.acknowledge ackSeq slackKeep }
    else
      none
  | .resetEpoch salt =>
    match c.writer.reset H salt, c.reader.reset H salt with
    | some w0, some r0 =>
      match r0.revive SB [] with
      | .error _ => none
      | .ok r' =>
        let w' := w0.revive 0
        some { writer := w'
             , reader := r'
             , wire := []
             , wireNextSeq := 0
             , delivered := [] }
    | _, _ => none

/-! ### Helper Lemmas for `expectedWireSlice` -/

private theorem encodeBeU32Stream_append (xs ys : List (List UInt8)) :
    encodeBeU32Stream (xs ++ ys) = encodeBeU32Stream xs ++ encodeBeU32Stream ys := by
  induction xs with
  | nil => simp [encodeBeU32Stream]
  | cons x xs _ =>
    simp [encodeBeU32Stream, List.append_assoc]

private theorem expectedWireSlice_append_packet (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) (p : PlainPacket) (lo : Nat) (hlo : lo ≤ hist.length) :
    expectedWireSlice SB key dir (hist ++ [p]) lo (hist.length + 1) =
      expectedWireSlice SB key dir hist lo hist.length ++
        encryptWireFrame SB key (nonceAt dir (hist.length + 1)) p := by
  unfold expectedWireSlice encryptWireFrame
  rw [expectedHistoryCiphers_append_singleton]
  have hlen : (expectedHistoryCiphers SB key dir hist).length = hist.length :=
    expectedHistoryCiphers_length SB key dir hist
  have h1 : ((expectedHistoryCiphers SB key dir hist ++ [expectedCipherAt SB key dir hist.length p]).take (hist.length + 1)) =
      expectedHistoryCiphers SB key dir hist ++ [expectedCipherAt SB key dir hist.length p] := by
    apply List.take_of_length_le
    simp [hlen]
  have h2 : (expectedHistoryCiphers SB key dir hist).take hist.length =
      expectedHistoryCiphers SB key dir hist := by
    apply List.take_of_length_le
    omega
  rw [h1, h2]
  rw [List.drop_append_of_le_length (by omega)]
  rw [encodeBeU32Stream_append]
  simp [encodeBeU32Stream, expectedCipherAt]

private theorem expectedWireSlice_cons (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) (lo hi : Nat)
    (hlt : lo < hi) (hhi : hi ≤ hist.length) :
    expectedWireSlice SB key dir hist lo hi =
      encryptWireFrame SB key (nonceAt dir (lo + 1)) (hist[lo]'(by omega)) ++
        expectedWireSlice SB key dir hist (lo + 1) hi := by
  unfold expectedWireSlice encryptWireFrame
  have hlen : ((expectedHistoryCiphers SB key dir hist).take hi).length = hi := by
    rw [List.length_take, expectedHistoryCiphers_length]
    omega
  have hlo' : lo < ((expectedHistoryCiphers SB key dir hist).take hi).length := by omega
  rw [List.drop_eq_getElem_cons hlo']
  simp only [encodeBeU32Stream, List.foldr_cons]
  congr 1
  simp [expectedHistoryCiphers, expectedCipherAt]

private theorem expectedWireSlice_append_disconnected (SB : SecretBoxSpec) (key : List UInt8)
    (dir : UInt8) (hist : List PlainPacket) (p : PlainPacket) (lo hi : Nat)
    (hhi : hi ≤ hist.length) :
    expectedWireSlice SB key dir (hist ++ [p]) lo hi =
      expectedWireSlice SB key dir hist lo hi := by
  unfold expectedWireSlice
  rw [expectedHistoryCiphers_append_singleton]
  have hlen : (expectedHistoryCiphers SB key dir hist).length = hist.length :=
    expectedHistoryCiphers_length SB key dir hist
  rw [List.take_append_of_le_length (by omega)]

/-! ### Main Invariant Preservation Proof for Every Protocol Action -/

theorem ChannelInv.step {SB : SecretBoxSpec} {H : KeyedHashSpec} {dir : UInt8}
    {c c' : ChannelState} {act : ChannelAction}
    (hinv : ChannelInv SB dir c) (hstep : c.step SB H act = some c') :
    ChannelInv SB dir c' := by
  cases act with
  | write p trimKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    by_cases hbig : HEADER_LEN + p.payload.length + MAC_LEN > MAX_PROTO_LEN
    · simp [hbig] at hstep
    · simp only [hbig, ↓reduceIte] at hstep
      have hwinv := WriterInv.writePacket hinv.writerInv p trimKeep
      cases hout : c.writer.writePacket SB p trimKeep with
      | mk outcome w' =>
        rw [hout] at hstep hwinv
        cases outcome with
        | skipped =>
          injection hstep with hEq; subst hEq
          unfold BackedWriterState.writePacket at hout
          dsimp only at hout
          split at hout
          · injection hout with _ hwEq; subst hwEq
            exact hinv
          · split at hout <;> cases hout
        | bufferedOnly =>
          injection hstep with hEq; subst hEq
          unfold BackedWriterState.writePacket at hout
          dsimp only at hout
          split at hout
          · cases hout
          · split at hout
            · rename_i hnotSkip hdisc
              injection hout with _ hwEq; subst hwEq
              refine ⟨hwinv.1, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir, ?_, ?_,
                hinv.readerNonce, ?_, ?_⟩
              · intro q hq
                simp only [List.mem_append, List.mem_singleton] at hq
                rcases hq with hq | rfl
                · exact hinv.packetBounds q hq
                · omega
              · have := hinv.readerLeWriter; simp; omega
              · rw [hinv.exactPrefix, List.take_append_of_le_length]
                rw [← hinv.writerInv.seq_eq]
                exact hinv.readerLeWriter
              · intro hrConn
                rcases hinv.liveStreamSync hrConn with ⟨hle, hnextLe, _, hstream⟩
                refine ⟨hle, by dsimp only; omega, ?_, ?_⟩
                · intro hwConn'
                  dsimp only at hwConn'
                  rw [hwConn'] at hdisc; cases hdisc
                · rw [hstream]
                  exact (expectedWireSlice_append_disconnected SB c.writer.crypto.baseKey dir
                    c.writer.totalHistory p c.reader.sequence c.wireNextSeq
                    (by rw [← hinv.writerInv.seq_eq]; exact hnextLe)).symm
            · cases hout
        | send frame =>
          injection hstep with hEq; subst hEq
          unfold BackedWriterState.writePacket at hout
          dsimp only at hout
          split at hout
          · cases hout
          · split at hout
            · cases hout
            · rename_i hnotSkip hnotDisc
              have hwConn : c.writer.connected = true := by
                cases hc : c.writer.connected
                · simp [hc] at hnotDisc
                · rfl
              injection hout with hframe0 hwEq
              injection hframe0 with hframe
              subst hframe; subst hwEq
              refine ⟨hwinv.1, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir, ?_, ?_,
                hinv.readerNonce, ?_, ?_⟩
              · intro q hq
                simp only [trimBackupTo, List.mem_append, List.mem_singleton] at hq
                rcases hq with hq | rfl
                · exact hinv.packetBounds q hq
                · omega
              · have := hinv.readerLeWriter
                unfold trimBackupTo; dsimp only; omega
              · unfold trimBackupTo; dsimp only
                rw [hinv.exactPrefix, List.take_append_of_le_length]
                rw [← hinv.writerInv.seq_eq]
                exact hinv.readerLeWriter
              · intro hrConn
                rcases hinv.liveStreamSync hrConn with ⟨hle, _, hnextFn, hstream⟩
                have hnext := hnextFn hwConn
                dsimp only [Recovery.trimBackupTo]
                refine ⟨by omega, by omega, fun _ => by omega, ?_⟩
                rw [← List.append_assoc, hstream, hnext]
                rw [hinv.writerInv.seq_eq]
                rw [expectedWireSlice_append_packet SB c.writer.crypto.baseKey dir
                  c.writer.totalHistory p c.reader.sequence (by rw [← hinv.writerInv.seq_eq]; exact hinv.readerLeWriter)]
                congr 1
                unfold encryptWireFrame
                congr 1
                rw [hinv.writerInv.nonce_eq, hinv.writerInv.seq_eq]
                rfl
  | tcpDeliver n =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    by_cases hrConn : !c.reader.connected
    · simp [hrConn] at hstep
    · simp only [hrConn, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hstep
      subst hstep
      refine ⟨hinv.writerInv, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir,
        hinv.packetBounds, hinv.readerLeWriter, hinv.readerNonce, hinv.exactPrefix, ?_⟩
      intro hrConn'
      rcases hinv.liveStreamSync hrConn' with ⟨hle, hnextLe, hnextFn, hstream⟩
      refine ⟨hle, hnextLe, hnextFn, ?_⟩
      simp only [BackedReaderState.feed, List.append_assoc, List.take_append_drop]
      exact hstream
  | readerPop =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    unfold BackedReaderState.pop at hstep
    by_cases hrConn : !c.reader.connected
    · simp only [hrConn, ↓reduceIte] at hstep
      injection hstep with hEq; subst hEq; exact hinv
    · have hrConnT : c.reader.connected = true := by
        cases h : c.reader.connected <;> simp_all
      simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hstep
      cases hrep : c.reader.replay with
      | cons p ps =>
        simp only [hrep] at hstep
        injection hstep with hEq; subst hEq
        refine ⟨hinv.writerInv, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir,
          hinv.packetBounds, hinv.readerLeWriter, hinv.readerNonce, ?_, ?_⟩
        · have hpre := hinv.exactPrefix
          rw [hrep] at hpre
          simpa [List.append_assoc] using hpre
        · intro _
          exact hinv.liveStreamSync hrConnT
      | nil =>
        simp only [hrep] at hstep
        cases hpop : c.reader.popLive SB with
        | error e => rw [hpop] at hstep; cases hstep
        | ok res =>
          rw [hpop] at hstep
          cases res with
          | mk item r' =>
            cases item with
            | needMore =>
              injection hstep with hEq; subst hEq
              unfold BackedReaderState.popLive at hpop
              simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hpop
              split at hpop
              · injection hpop with hpair; rcases Prod.mk.inj hpair with ⟨_, hrEq⟩; subst hrEq; exact hinv
              · cases hparse : parseBeU32Len c.reader.partialBuf with
                | error _ => rw [hparse] at hpop; cases hpop
                | ok len =>
                  rw [hparse] at hpop
                  dsimp only at hpop
                  split at hpop
                  · cases hpop
                  · split at hpop
                    · injection hpop with hpair; rcases Prod.mk.inj hpair with ⟨_, hrEq⟩; subst hrEq; exact hinv
                    · cases hdec : decodeEncryptedPacket SB c.reader.crypto ((c.reader.partialBuf.drop 4).take len) with
                      | error _ => rw [hdec] at hpop; cases hpop
                      | ok _ => rw [hdec] at hpop; cases hpop
            | packet pkt =>
              injection hstep with hEq; subst hEq
              unfold BackedReaderState.popLive at hpop
              simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hpop
              split at hpop
              · cases hpop
              · rename_i hge4
                cases hparse : parseBeU32Len c.reader.partialBuf with
                | error _ => rw [hparse] at hpop; cases hpop
                | ok len =>
                  rw [hparse] at hpop
                  dsimp only at hpop
                  split at hpop
                  · cases hpop
                  · rename_i hge2
                    split at hpop
                    · cases hpop
                    · rename_i hhasBody
                      cases hdec : decodeEncryptedPacket SB c.reader.crypto ((c.reader.partialBuf.drop 4).take len) with
                      | error _ => rw [hdec] at hpop; cases hpop
                      | ok decRes =>
                        rw [hdec] at hpop
                        rcases decRes with ⟨pkt', crypto'⟩
                        injection hpop with hpair
                        rcases Prod.mk.inj hpair with ⟨hpktEq, hrEq⟩
                        injection hpktEq with hpktEq'
                        subst hpktEq'; subst hrEq
                        rcases hinv.liveStreamSync hrConnT with ⟨hle, hnextLe, hnextFn, hstream⟩
                        have hlt : c.reader.sequence < c.wireNextSeq := by
                          by_cases hlt' : c.reader.sequence < c.wireNextSeq
                          · exact hlt'
                          · exfalso
                            have heqSeq : c.reader.sequence = c.wireNextSeq := by omega
                            rw [heqSeq] at hstream
                            have hempty : expectedWireSlice SB c.writer.crypto.baseKey dir
                                c.writer.totalHistory c.wireNextSeq c.wireNextSeq = [] := by
                              unfold expectedWireSlice
                              have : ((expectedHistoryCiphers SB c.writer.crypto.baseKey dir
                                  c.writer.totalHistory).take c.wireNextSeq).drop c.wireNextSeq = [] := by
                                apply List.drop_eq_nil_of_le
                                rw [List.length_take]; exact Nat.min_le_left _ _
                              rw [this]; rfl
                            rw [hempty] at hstream
                            have hlen0 : c.reader.partialBuf.length = 0 := by
                              have := congrArg List.length hstream
                              rw [List.length_append, List.length_nil] at this; omega
                            omega
                        have hltHist : c.reader.sequence < c.writer.totalHistory.length := by
                          rw [← hinv.writerInv.seq_eq]; omega
                        let nextPkt := c.writer.totalHistory[c.reader.sequence]'hltHist
                        have hnextBound : HEADER_LEN + nextPkt.payload.length + MAC_LEN ≤ MAX_PROTO_LEN :=
                          hinv.packetBounds nextPkt (List.getElem_mem hltHist)
                        let expSer := encryptSerialized SB c.writer.crypto.baseKey
                            (nonceAt dir (c.reader.sequence + 1)) nextPkt
                        have hexpSerLen : expSer.length ≤ MAX_PROTO_LEN := by
                          simp only [expSer, encryptSerialized_wireLen]; exact hnextBound
                        have hwireSplit := expectedWireSlice_cons SB c.writer.crypto.baseKey dir
                          c.writer.totalHistory c.reader.sequence c.wireNextSeq hlt
                          (by rw [← hinv.writerInv.seq_eq]; exact hnextLe)
                        rw [hwireSplit] at hstream
                        have hparseStream : parseBeU32Len (c.reader.partialBuf ++ c.wire) = .ok len := by
                          match hpb : c.reader.partialBuf with
                          | [] | [_] | [_, _] | [_, _, _] =>
                            simp [hpb] at hge4
                          | b0 :: b1 :: b2 :: b3 :: bs =>
                            rw [hpb] at hparse
                            simpa [parseBeU32Len] using hparse
                        have hparseExp : parseBeU32Len (frameBeU32 expSer ++
                            expectedWireSlice SB c.writer.crypto.baseKey dir c.writer.totalHistory
                              (c.reader.sequence + 1) c.wireNextSeq) = .ok expSer.length :=
                          parseBeU32Len_frameBeU32 expSer _ hexpSerLen
                        rw [hstream] at hparseStream
                        unfold encryptWireFrame at hparseStream
                        rw [hparseExp] at hparseStream
                        injection hparseStream with hlenEq
                        have hdrop4 : (c.reader.partialBuf.drop 4) ++ c.wire =
                            expSer ++ expectedWireSlice SB c.writer.crypto.baseKey dir
                              c.writer.totalHistory (c.reader.sequence + 1) c.wireNextSeq := by
                          have h1 := congrArg (List.drop 4) hstream
                          rw [List.drop_append_of_le_length (by omega), encryptWireFrame, frameBeU32_drop4] at h1
                          exact h1
                        have htakeBody : (c.reader.partialBuf.drop 4).take len = expSer := by
                          have h1 := congrArg (List.take expSer.length) hdrop4
                          rw [List.take_append_of_le_length (by omega), List.take_left] at h1
                          simpa [hlenEq] using h1
                        have hdropBody : (c.reader.partialBuf.drop 4).drop len ++ c.wire =
                            expectedWireSlice SB c.writer.crypto.baseKey dir
                              c.writer.totalHistory (c.reader.sequence + 1) c.wireNextSeq := by
                          have h1 := congrArg (List.drop expSer.length) hdrop4
                          rw [List.drop_append_of_le_length (by omega), List.drop_left] at h1
                          simpa [hlenEq] using h1
                        rw [htakeBody] at hdec
                        have hdecExp : decodeEncryptedPacket SB c.reader.crypto expSer =
                            .ok (nextPkt, { c.reader.crypto with nonce := nonceAt dir (c.reader.sequence + 1) }) := by
                          have hb : bumpList c.reader.crypto.nonce = nonceAt dir (c.reader.sequence + 1) := by
                            rw [hinv.readerNonce]; rfl
                          have hkey : c.writer.crypto.baseKey = c.reader.crypto.baseKey := hinv.sameKey.symm
                          simpa [expSer, hb, hkey] using
                            decodeEncryptedPacket_encryptSerialized SB c.reader.crypto nextPkt
                        rw [hdecExp] at hdec
                        injection hdec with hdecPair
                        rcases Prod.mk.inj hdecPair with ⟨hpktNext, hcryptoNext⟩
                        subst hpktNext; subst hcryptoNext
                        refine ⟨hinv.writerInv, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir,
                          hinv.packetBounds, by dsimp only; omega, rfl, ?_, ?_⟩
                        · dsimp only
                          have hpre := hinv.exactPrefix
                          rw [hrep, List.append_nil] at hpre
                          rw [hrep, List.append_nil, hpre]
                          rw [List.take_succ_eq_append_getElem hltHist]
                        · intro _
                          dsimp only
                          exact ⟨by omega, hnextLe, hnextFn, hdropBody⟩
  | tcpDrop =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    injection hstep with hEq; subst hEq
    refine ⟨(WriterInv.invalidate hinv.writerInv).1, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir,
      hinv.packetBounds, hinv.readerLeWriter, hinv.readerNonce, hinv.exactPrefix, ?_⟩
    intro hrConn; simp [BackedReaderState.invalidate] at hrConn
  | writerDisconnect =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    injection hstep with hEq; subst hEq
    refine ⟨(WriterInv.invalidate hinv.writerInv).1, hinv.sameKey, hinv.sameOrigKey, hinv.readerDir,
      hinv.packetBounds, hinv.readerLeWriter, hinv.readerNonce, hinv.exactPrefix, ?_⟩
    intro hrConn
    rcases hinv.liveStreamSync hrConn with ⟨hle, hnextLe, _, hstream⟩
    refine ⟨hle, hnextLe, ?_, hstream⟩
    intro hwConn; simp [BackedWriterState.invalidate] at hwConn
  | reconnect reviveTrimKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    cases hrec : c.writer.invalidate.recover c.reader.invalidate.sequence with
    | error _ => rw [hrec] at hstep; cases hstep
    | ok catchup =>
      rw [hrec] at hstep
      dsimp only at hstep
      cases hrev : c.reader.invalidate.revive SB catchup with
      | error _ => rw [hrev] at hstep; cases hstep
      | ok r' =>
        rw [hrev] at hstep
        injection hstep with hEq; subst hEq
        have hwDiscInv := (WriterInv.invalidate hinv.writerInv).1
        have hwRevInv := (WriterInv.revive hwDiscInv reviveTrimKeep).1
        have hfits : c.writer.sequence - c.reader.sequence ≤ c.writer.backupNewestFirst.length := by
          unfold BackedWriterState.recover BackedWriterState.invalidate BackedReaderState.invalidate at hrec
          have hnotgt : ¬ c.reader.sequence > c.writer.sequence := by
            have := hinv.readerLeWriter; omega
          simp only [hnotgt, ↓reduceIte] at hrec
          split at hrec
          · omega
          · split at hrec
            · cases hrec
            · omega
        have hrecExact := BackedWriterState.recover_exact_slice hwDiscInv c.reader.sequence
          hinv.readerLeWriter hfits
        have hcatchupEq : catchup =
            (expectedHistoryCiphers SB c.writer.crypto.baseKey dir c.writer.totalHistory).drop
              c.reader.sequence := by
          exact Except.ok.inj (hrec.symm.trans hrecExact)
        unfold BackedReaderState.revive BackedReaderState.invalidate at hrev
        rw [hcatchupEq] at hrev
        have hdecCatchup := decodeCatchupList_expected_drop SB dir c.reader.crypto
          c.writer.totalHistory c.reader.sequence
          (by rw [← hinv.writerInv.seq_eq]; exact hinv.readerLeWriter) hinv.readerNonce
        rw [hinv.sameKey] at hdecCatchup
        rw [hdecCatchup] at hrev
        injection hrev with hrEq
        subst hrEq
        have hcatchupLen : catchup.length = c.writer.sequence - c.reader.sequence := by
          rw [hcatchupEq, List.length_drop, expectedHistoryCiphers_length, ← hinv.writerInv.seq_eq]
        have hrSeq' : c.reader.sequence + catchup.length = c.writer.sequence := by
          have := hinv.readerLeWriter; omega
        refine ⟨hwRevInv, rfl, hinv.sameOrigKey, hinv.readerDir,
          hinv.packetBounds, ?_, ?_, ?_, ?_⟩
        · simp [BackedWriterState.revive, trimBackupTo, BackedWriterState.invalidate, ← hcatchupEq, hrSeq']
        · rw [← hcatchupEq, hrSeq', hinv.writerInv.seq_eq]
        · simp only [← hcatchupEq, hrSeq', ← List.append_assoc, hinv.exactPrefix,
            BackedWriterState.revive, trimBackupTo, BackedWriterState.invalidate]
          rw [List.take_append_drop, hinv.writerInv.seq_eq, List.take_length]
        · intro _
          simp only [← hcatchupEq, hrSeq', BackedWriterState.revive, trimBackupTo,
            BackedWriterState.invalidate]
          refine ⟨Nat.le_refl _, Nat.le_refl _, fun _ => trivial, ?_⟩
          simp only [List.append_nil, expectedWireSlice]
          have : ((expectedHistoryCiphers SB c.writer.crypto.baseKey dir c.writer.totalHistory).take
              c.writer.sequence).drop c.writer.sequence = [] := by
            apply List.drop_eq_nil_of_le
            rw [List.length_take]; exact Nat.min_le_left _ _
          rw [this]; rfl
  | acknowledge ackSeq slackKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    by_cases hle : ackSeq ≤ c.reader.sequence
    · simp only [hle, ↓reduceIte, Option.some.injEq] at hstep
      subst hstep
      have hackInv := WriterInv.acknowledge hinv.writerInv ackSeq slackKeep
      refine ⟨hackInv.1, ?_, ?_, hinv.readerDir, ?_, ?_, hinv.readerNonce, ?_, ?_⟩
      · unfold BackedWriterState.acknowledge; split <;> exact hinv.sameKey
      · unfold BackedWriterState.acknowledge; split <;> exact hinv.sameOrigKey
      · unfold BackedWriterState.acknowledge; split <;> exact hinv.packetBounds
      · rw [hackInv.2]; exact hinv.readerLeWriter
      · unfold BackedWriterState.acknowledge; split <;> exact hinv.exactPrefix
      · intro hrConn
        have hsame : (c.writer.acknowledge ackSeq slackKeep).connected = c.writer.connected ∧
            (c.writer.acknowledge ackSeq slackKeep).crypto.baseKey = c.writer.crypto.baseKey ∧
            (c.writer.acknowledge ackSeq slackKeep).totalHistory = c.writer.totalHistory ∧
            (c.writer.acknowledge ackSeq slackKeep).sequence = c.writer.sequence := by
          unfold BackedWriterState.acknowledge; split <;> exact ⟨rfl, rfl, rfl, rfl⟩
        rw [hsame.1, hsame.2.1, hsame.2.2.1, hsame.2.2.2]
        exact hinv.liveStreamSync hrConn
    · simp [hle] at hstep
  | resetEpoch salt =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    cases hw : c.writer.reset H salt with
    | none => rw [hw] at hstep; cases hstep
    | some w0 =>
      rw [hw] at hstep
      cases hr : c.reader.reset H salt with
      | none => rw [hr] at hstep; cases hstep
      | some r0 =>
        rw [hr] at hstep
        dsimp only at hstep
        cases hrev : r0.revive SB [] with
        | error _ => rw [hrev] at hstep; cases hstep
        | ok r' =>
          rw [hrev] at hstep
          injection hstep with hEq; subst hEq
          have hw0Inv := WriterInv.reset hinv.writerInv hw
          have hw'Inv := (WriterInv.revive hw0Inv 0).1
          unfold BackedWriterState.reset at hw
          unfold BackedReaderState.reset at hr
          unfold CryptoHandlerState.rekey at hw hr
          by_cases hbad : salt.length ≠ EPOCH_SALT_BYTES
          · simp [hbad] at hw
          · simp only [hbad, ↓reduceIte, Option.some.injEq] at hw hr
            subst hw; subst hr
            simp only [BackedReaderState.revive, decodeCatchupList, List.length_nil, Nat.add_zero,
              List.nil_append, List.any_nil, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hrev
            subst hrev
            refine ⟨hw'Inv, ?_, ?_, hinv.readerDir, ?_, Nat.le_refl 0, ?_, ?_, ?_⟩
            · simp [BackedWriterState.revive, trimBackupTo, hinv.sameOrigKey]
            · simp [BackedWriterState.revive, trimBackupTo, hinv.sameOrigKey]
            · intro q hq; simp [BackedWriterState.revive, trimBackupTo] at hq
            · simp [nonceAt, bumpN, hinv.readerDir]
            · simp [BackedWriterState.revive, trimBackupTo]
            · intro _
              refine ⟨Nat.le_refl 0, Nat.le_refl 0, fun _ => rfl, ?_⟩
              simp [BackedWriterState.revive, trimBackupTo, expectedWireSlice,
                expectedHistoryCiphers, encodeBeU32Stream]

/-! ### Multi-Step Execution Trace & Main End-to-End Theorems -/

/-- Run an arbitrary sequence of protocol actions from an initial channel state. -/
def ChannelState.runTrace (SB : SecretBoxSpec) (H : KeyedHashSpec) :
    ChannelState → List ChannelAction → Option ChannelState
  | c, [] => some c
  | c, act :: acts =>
    match c.step SB H act with
    | none => none
    | some c' => ChannelState.runTrace SB H c' acts

/-- **Multi-Step Exact-Once Ordered Delivery Across Arbitrary TCP Disconnections & Reconnects**:
    For ANY finite trace of sends (connected or disconnected), arbitrary chunked TCP deliveries,
    sudden TCP drops, reconnects, keep-alive acknowledgements, epoch resets, and application pops,
    the reachable state ALWAYS satisfies:
    1. `delivered ++ reader.replay = writer.totalHistory.take reader.sequence`
       (exact-once, strictly in-order prefix: zero drops, zero duplicates, zero reordering),
    2. `reader.sequence ≤ writer.sequence`,
    3. `reader.crypto.nonce = nonceAt dir reader.sequence` (cryptographic nonce lockstep),
    4. `writer.sequence = writer.totalHistory.length`. -/
theorem trace_exact_once_ordered_delivery (SB : SecretBoxSpec) (H : KeyedHashSpec)
    (key : List UInt8) (dir : UInt8) (trace : List ChannelAction) (c' : ChannelState)
    (hrun : ChannelState.runTrace SB H (ChannelState.init key dir) trace = some c') :
    c'.delivered ++ c'.reader.replay = c'.writer.totalHistory.take c'.reader.sequence ∧
    c'.reader.sequence ≤ c'.writer.sequence ∧
    c'.reader.crypto.nonce = nonceAt dir c'.reader.sequence ∧
    c'.writer.sequence = c'.writer.totalHistory.length := by
  have hinv : ∀ (c : ChannelState) (acts : List ChannelAction) (res : ChannelState),
      ChannelInv SB dir c → ChannelState.runTrace SB H c acts = some res → ChannelInv SB dir res := by
    intro c acts
    induction acts generalizing c with
    | nil =>
      intro res hinv h
      simp only [ChannelState.runTrace, Option.some.injEq] at h
      subst h; exact hinv
    | cons a as ih =>
      intro res hinv h
      simp only [ChannelState.runTrace] at h
      cases hst : c.step SB H a with
      | none => rw [hst] at h; cases h
      | some c1 =>
        rw [hst] at h
        exact ih c1 res (ChannelInv.step hinv hst) h
  have hfinal := hinv (ChannelState.init key dir) trace c' (ChannelInv.init SB key dir) hrun
  exact ⟨hfinal.exactPrefix, hfinal.readerLeWriter, hfinal.readerNonce, hfinal.writerInv.seq_eq⟩

/-- **Reconnect Completeness**: Whenever the missed sequence gap fits in `writer.backupNewestFirst`,
    a `.reconnect` transition ALWAYS succeeds and advances `reader.sequence` to `writer.sequence`,
    so draining `reader.replay` yields the COMPLETE exact `writer.totalHistory`! -/
theorem reconnect_complete_when_gap_fits {SB : SecretBoxSpec} {H : KeyedHashSpec} {dir : UInt8}
    {c : ChannelState} (hinv : ChannelInv SB dir c) (reviveTrimKeep : Nat)
    (hfits : c.writer.sequence - c.reader.sequence ≤ c.writer.backupNewestFirst.length) :
    ∃ c', c.step SB H (.reconnect reviveTrimKeep) = some c' ∧
      c'.delivered ++ c'.reader.replay = c'.writer.totalHistory ∧
      c'.reader.sequence = c'.writer.sequence := by
  have hwDiscInv := (WriterInv.invalidate hinv.writerInv).1
  have hrec := BackedWriterState.recover_exact_slice hwDiscInv c.reader.sequence
    hinv.readerLeWriter hfits
  have hdec := decodeCatchupList_expected_drop SB dir c.reader.crypto
    c.writer.totalHistory c.reader.sequence
    (by rw [← hinv.writerInv.seq_eq]; exact hinv.readerLeWriter) hinv.readerNonce
  rw [hinv.sameKey] at hdec
  unfold ChannelState.step
  dsimp only [BackedReaderState.invalidate]
  rw [hrec]
  dsimp only [BackedReaderState.revive, BackedWriterState.invalidate]
  rw [hdec]
  refine ⟨_, rfl, ?_, ?_⟩
  · simp only [BackedWriterState.revive, trimBackupTo,
      ← List.append_assoc, hinv.exactPrefix, List.take_append_drop]
  · simp only [BackedWriterState.revive, trimBackupTo,
      List.length_drop, expectedHistoryCiphers_length, ← hinv.writerInv.seq_eq]
    have := hinv.readerLeWriter
    omega

/-- **Safe Overflow Failure Detection**: Whenever the missed sequence gap exceeds
    `writer.backupNewestFirst.length`, `.reconnect` deterministically fails (`none` via
    `RecoverError.tooFarBehind`) instead of silently skipping or corrupting bytes! -/
theorem reconnect_safe_failure_on_overflow {SB : SecretBoxSpec} {H : KeyedHashSpec} {dir : UInt8}
    {c : ChannelState} (hinv : ChannelInv SB dir c) (reviveTrimKeep : Nat)
    (hoverflow : c.writer.sequence - c.reader.sequence > c.writer.backupNewestFirst.length) :
    c.step SB H (.reconnect reviveTrimKeep) = none := by
  have hrec := BackedWriterState.recover_too_far_behind c.writer.invalidate c.reader.sequence
    hinv.readerLeWriter hoverflow
  unfold ChannelState.step
  simp only [BackedReaderState.invalidate]
  rw [hrec]

/-- **Sequence-Number Monotonicity** across any non-reset step: both `writer.sequence`
    and `reader.sequence` are monotonically non-decreasing. -/
theorem step_sequences_monotone {SB : SecretBoxSpec} {H : KeyedHashSpec} {dir : UInt8}
    {c c' : ChannelState} {act : ChannelAction}
    (hinv : ChannelInv SB dir c) (hstep : c.step SB H act = some c')
    (hnotReset : ∀ s, act ≠ .resetEpoch s) :
    c.writer.sequence ≤ c'.writer.sequence ∧ c.reader.sequence ≤ c'.reader.sequence := by
  cases act with
  | resetEpoch s => exact absurd rfl (hnotReset s)
  | write p trimKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    split at hstep
    · cases hstep
    · have hw := WriterInv.writePacket hinv.writerInv p trimKeep
      cases hout : c.writer.writePacket SB p trimKeep with
      | mk out w' =>
        rw [hout] at hstep hw
        cases out <;> (injection hstep with hEq; subst hEq; exact ⟨hw.2, Nat.le_refl _⟩)
  | tcpDeliver n =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    split at hstep
    · cases hstep
    · injection hstep with hEq; subst hEq; exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | readerPop =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    unfold BackedReaderState.pop at hstep
    by_cases hrConn : !c.reader.connected
    · simp only [hrConn, ↓reduceIte] at hstep
      injection hstep with hEq; subst hEq; exact ⟨Nat.le_refl _, Nat.le_refl _⟩
    · simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hstep
      cases hrep : c.reader.replay with
      | cons p ps =>
        rw [hrep] at hstep; dsimp only at hstep
        injection hstep with hEq; subst hEq; exact ⟨Nat.le_refl _, Nat.le_refl _⟩
      | nil =>
        rw [hrep] at hstep; dsimp only at hstep
        cases hpop : c.reader.popLive SB with
        | error _ => rw [hpop] at hstep; cases hstep
        | ok res =>
          rw [hpop] at hstep
          cases res with
          | mk item r' =>
            cases item with
            | needMore =>
              injection hstep with hEq; subst hEq
              unfold BackedReaderState.popLive at hpop
              simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hpop
              split at hpop
              · injection hpop with hp; rcases Prod.mk.inj hp with ⟨_, hr⟩; subst hr; exact ⟨Nat.le_refl _, Nat.le_refl _⟩
              · cases hparse : parseBeU32Len c.reader.partialBuf with
                | error _ => rw [hparse] at hpop; cases hpop
                | ok len =>
                  rw [hparse] at hpop
                  dsimp only at hpop
                  split at hpop
                  · cases hpop
                  · split at hpop
                    · injection hpop with hp; rcases Prod.mk.inj hp with ⟨_, hr⟩; subst hr; exact ⟨Nat.le_refl _, Nat.le_refl _⟩
                    · cases hdec : decodeEncryptedPacket SB c.reader.crypto ((c.reader.partialBuf.drop 4).take len) with
                      | error _ => rw [hdec] at hpop; cases hpop
                      | ok _ => rw [hdec] at hpop; cases hpop
            | packet pkt =>
              injection hstep with hEq; subst hEq
              unfold BackedReaderState.popLive at hpop
              simp only [hrConn, Bool.false_eq_true, ↓reduceIte] at hpop
              split at hpop
              · cases hpop
              · cases hparse : parseBeU32Len c.reader.partialBuf with
                | error _ => rw [hparse] at hpop; cases hpop
                | ok len =>
                  rw [hparse] at hpop
                  dsimp only at hpop
                  split at hpop
                  · cases hpop
                  · split at hpop
                    · cases hpop
                    · cases hdec : decodeEncryptedPacket SB c.reader.crypto ((c.reader.partialBuf.drop 4).take len) with
                      | error _ => rw [hdec] at hpop; cases hpop
                      | ok res' =>
                        rw [hdec] at hpop
                        injection hpop with hp; rcases Prod.mk.inj hp with ⟨_, hr⟩; subst hr
                        exact ⟨Nat.le_refl _, Nat.le_succ _⟩
  | tcpDrop =>
    unfold ChannelState.step at hstep; dsimp only at hstep; injection hstep with hEq; subst hEq
    exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | writerDisconnect =>
    unfold ChannelState.step at hstep; dsimp only at hstep; injection hstep with hEq; subst hEq
    exact ⟨Nat.le_refl _, Nat.le_refl _⟩
  | reconnect reviveTrimKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    cases hrec : c.writer.invalidate.recover c.reader.invalidate.sequence with
    | error _ => rw [hrec] at hstep; cases hstep
    | ok catchup =>
      rw [hrec] at hstep; dsimp only at hstep
      cases hrev : c.reader.invalidate.revive SB catchup with
      | error _ => rw [hrev] at hstep; cases hstep
      | ok r' =>
        rw [hrev] at hstep; dsimp only at hstep
        injection hstep with hEq; subst hEq
        unfold BackedReaderState.revive at hrev
        cases hdec : decodeCatchupList SB c.reader.invalidate.crypto catchup with
        | error _ => rw [hdec] at hrev; cases hrev
        | ok _ =>
          rw [hdec] at hrev; injection hrev with hr; subst hr
          exact ⟨Nat.le_refl _, Nat.le_add_right _ _⟩
  | acknowledge ackSeq slackKeep =>
    unfold ChannelState.step at hstep
    dsimp only at hstep
    split at hstep
    · injection hstep with hEq; subst hEq
      have hw := WriterInv.acknowledge hinv.writerInv ackSeq slackKeep
      exact ⟨by dsimp only; rw [hw.2]; exact Nat.le_refl _, Nat.le_refl _⟩
    · cases hstep

end EtProofs.Recovery
