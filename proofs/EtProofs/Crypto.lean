/-!
# ET v6 CryptoHandler Nonce Schedule, Rekeying, & Passkey / Proof Binding

Faithfully models:
- `crates/et-core/src/crypto.rs` (`KEY_LEN`, `NONCE_LEN`, `MAC_LEN`, `DIR_CLIENT_TO_SERVER`,
  `DIR_SERVER_TO_CLIENT`, `CryptoHandler`, `bump`, `rekey`, `encrypt`, `decrypt`,
  `constant_time_eq`, `connection_proof_message`, `reset_decision_message`)
- `crates/et-core/src/keys.rs` (`ID_LEN`, `PASSKEY_LEN`, `passkey_to_key`, `parse_id_passkey`)
- `crates/et-sodium/src/lib.rs` (tag-prepended `crypto_secretbox_easy` interface)

## Key Protocol Boundary Discovered
`CryptoHandler::bump` performs a 24-byte little-endian increment with carry across ALL
24 bytes, including byte 23 (`direction`). Therefore:
- Within a single direction, nonces are strictly unique across all `2^192` steps.
- Across opposite directions (`DIR_CLIENT_TO_SERVER = 0` vs `DIR_SERVER_TO_CLIENT = 1`),
  nonces are strictly disjoint for all steps `< 2^184` (23 lower counter bytes), and
  collide at the exact boundary `nonceAt 0 (2^184) = nonceAt 1 0`.
Both the safety bound and the exact boundary collision are proved below.
-/

namespace EtProofs.Crypto

def KEY_LEN : Nat := 32
def NONCE_LEN : Nat := 24
def MAC_LEN : Nat := 16
def AUTH_CHALLENGE_BYTES : Nat := 32
def EPOCH_SALT_BYTES : Nat := 32
def PROOF_BYTES : Nat := 32
def ID_LEN : Nat := 16
def PASSKEY_LEN : Nat := 32

def DIR_CLIENT_TO_SERVER : UInt8 := 0
def DIR_SERVER_TO_CLIENT : UInt8 := 1

/-! ## Exact 24-Byte Little-Endian Nonce Counter (`CryptoHandler::bump`) -/

/-- Exact byte-by-byte model of `CryptoHandler::bump` (`crates/et-core/src/crypto.rs:321-328`):
    little-endian increment with carry across the byte slice. -/
def bumpList : List UInt8 → List UInt8
  | [] => []
  | b :: bs =>
    let b' := b + 1
    if b' != 0 then b' :: bs else 0 :: bumpList bs

/-- Exact little-endian unsigned integer interpretation of a byte list. -/
def leVal : List UInt8 → Nat
  | [] => 0
  | b :: bs => b.toNat + 256 * leVal bs

theorem bumpList_length (bs : List UInt8) : (bumpList bs).length = bs.length := by
  induction bs with
  | nil => rfl
  | cons b bs ih =>
    simp only [bumpList]
    by_cases h : (b + 1 != 0) = true <;> simp [h, ih]

theorem leVal_lt (bs : List UInt8) : leVal bs < 256 ^ bs.length := by
  induction bs with
  | nil => simp [leVal]
  | cons b bs ih =>
    have hb : b.toNat < 256 := b.toNat_lt
    simp only [leVal, List.length_cons, Nat.pow_succ]
    omega

theorem leVal_append (xs ys : List UInt8) :
    leVal (xs ++ ys) = leVal xs + 256 ^ xs.length * leVal ys := by
  induction xs with
  | nil => simp [leVal]
  | cons x xs ih =>
    simp only [List.cons_append, leVal, ih, List.length_cons, Nat.pow_succ]
    rw [Nat.mul_add, ← Nat.add_assoc, ← Nat.mul_assoc, Nat.mul_comm 256 (256 ^ xs.length)]

theorem leVal_replicate_zero (k : Nat) : leVal (List.replicate k (0 : UInt8)) = 0 := by
  induction k with
  | zero => rfl
  | succ k ih =>
    simp [List.replicate_succ, leVal, ih]

private theorem uint8_eq_of_toNat_eq {x y : UInt8} (h : x.toNat = y.toNat) : x = y := by
  have hbv : x.toBitVec = y.toBitVec := BitVec.eq_of_toNat_eq h
  cases x; cases y; cases hbv; rfl

/-- `leVal` is injective on same-length byte lists. -/
theorem leVal_injective (xs ys : List UInt8) (hlen : xs.length = ys.length)
    (hval : leVal xs = leVal ys) : xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => rfl
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases ys with
    | nil => simp at hlen
    | cons y ys =>
      simp only [leVal] at hval
      have hx : x.toNat < 256 := x.toNat_lt
      have hy : y.toNat < 256 := y.toNat_lt
      have hxy : x.toNat = y.toNat := by omega
      have htail : leVal xs = leVal ys := by omega
      have hlen' : xs.length = ys.length := by simpa using hlen
      rw [uint8_eq_of_toNat_eq hxy, ih ys hlen' htail]

/-- Exact arithmetic semantics of `CryptoHandler::bump`:
    `leVal (bumpList bs) = (leVal bs + 1) % 256 ^ bs.length`. -/
theorem leVal_bumpList (bs : List UInt8) :
    leVal (bumpList bs) = (leVal bs + 1) % 256 ^ bs.length := by
  induction bs with
  | nil => simp [bumpList, leVal]
  | cons b bs ih =>
    have hb : b.toNat < 256 := b.toNat_lt
    have hbs : leVal bs < 256 ^ bs.length := leVal_lt bs
    have hadd : (b + 1).toNat = (b.toNat + 1) % 256 := by
      simp [UInt8.toNat_add]
    unfold bumpList
    by_cases hnz : (b + 1 != 0) = true
    · simp only [hnz, ↓reduceIte, leVal, List.length_cons, Nat.pow_succ]
      have hne0 : (b + 1).toNat ≠ 0 := by
        intro h0
        have hzero : b + 1 = 0 := uint8_eq_of_toNat_eq h0
        simp [hzero] at hnz
      have hlt255 : b.toNat < 255 := by omega
      have hb1 : (b + 1).toNat = b.toNat + 1 := by omega
      rw [hb1]
      have hsum : b.toNat + 256 * leVal bs + 1 < 256 ^ bs.length * 256 := by omega
      rw [Nat.mod_eq_of_lt hsum]
      omega
    · simp only [hnz, Bool.false_eq_true, ↓reduceIte, leVal, ih, List.length_cons, Nat.pow_succ]
      have hzero : b + 1 = 0 := by
        simpa [bne_iff_ne] using hnz
      have hb255 : b.toNat = 255 := by
        have : (b + 1).toNat = 0 := by simp [hzero]
        omega
      rw [hb255]
      have h0 : (0 : UInt8).toNat = 0 := rfl
      rw [h0]
      have hmul : 255 + 256 * leVal bs + 1 = 256 * (leVal bs + 1) := by omega
      rw [hmul]
      have hcomm : 256 ^ bs.length * 256 = 256 * 256 ^ bs.length := by omega
      rw [hcomm, Nat.mul_mod_mul_left]
      omega

/-- Iterate `bumpList` `step` times. -/
def bumpN : Nat → List UInt8 → List UInt8
  | 0, bs => bs
  | n + 1, bs => bumpList (bumpN n bs)

theorem bumpN_length (n : Nat) (bs : List UInt8) : (bumpN n bs).length = bs.length := by
  induction n with
  | zero => rfl
  | succ n ih => simp [bumpN, bumpList_length, ih]

theorem leVal_bumpN (n : Nat) (bs : List UInt8) :
    leVal (bumpN n bs) = (leVal bs + n) % 256 ^ bs.length := by
  induction n with
  | zero =>
    simp only [bumpN, Nat.add_zero]
    exact (Nat.mod_eq_of_lt (leVal_lt bs)).symm
  | succ n ih =>
    simp only [bumpN, leVal_bumpList, bumpN_length, ih]
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod, Nat.add_assoc]

/-- Initial 24-byte nonce (`nonce = [0; 24]; nonce[23] = direction`), matching `CryptoHandler::new`. -/
def initNonce (dir : UInt8) : List UInt8 :=
  List.replicate 23 (0 : UInt8) ++ [dir]

/-- Nonce after `step` increments (`step`-th encrypted message uses `nonceAt dir step` for `step ≥ 1`). -/
def nonceAt (dir : UInt8) (step : Nat) : List UInt8 :=
  bumpN step (initNonce dir)

theorem initNonce_length (dir : UInt8) : (initNonce dir).length = NONCE_LEN := by
  simp [initNonce, NONCE_LEN]

theorem nonceAt_length (dir : UInt8) (step : Nat) : (nonceAt dir step).length = NONCE_LEN := by
  simp [nonceAt, bumpN_length, initNonce_length]

private theorem pow256_23 : (256 : Nat) ^ 23 = 2 ^ 184 := by
  rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_mul]

private theorem pow256_nonce : (256 : Nat) ^ NONCE_LEN = 2 ^ 192 := by
  unfold NONCE_LEN
  rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_mul]

private theorem mul_256_pow184 : 256 * 2 ^ 184 = 2 ^ 192 := by
  rw [show (256 : Nat) = 2 ^ 8 by decide, ← Nat.pow_add]

private theorem add_mod_cancel_left {M base i j : Nat}
    (hbase : base < M) (hi : i < M) (hj : j < M)
    (h : (base + i) % M = (base + j) % M) : i = j := by
  have h1 : (base + i) % M = if base + i < M then base + i else base + i - M := by
    split
    · exact Nat.mod_eq_of_lt ‹_›
    · rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
  have h2 : (base + j) % M = if base + j < M then base + j else base + j - M := by
    split
    · exact Nat.mod_eq_of_lt ‹_›
    · rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
  rw [h1, h2] at h
  split at h <;> split at h <;> omega

theorem leVal_initNonce (dir : UInt8) :
    leVal (initNonce dir) = dir.toNat * 2 ^ 184 := by
  unfold initNonce
  rw [leVal_append, leVal_replicate_zero]
  simp only [List.length_replicate, leVal, Nat.mul_zero, Nat.add_zero, Nat.zero_add]
  rw [pow256_23, Nat.mul_comm]

theorem leVal_nonceAt (dir : UInt8) (step : Nat) :
    leVal (nonceAt dir step) = (dir.toNat * 2 ^ 184 + step) % 2 ^ 192 := by
  unfold nonceAt
  rw [leVal_bumpN, initNonce_length, leVal_initNonce, pow256_nonce]

/-- **Single-Direction Nonce Injectivity**: within any fixed direction, sequential
    increments never repeat a nonce for any `i, j < 2^192`. -/
theorem nonce_unique_same_dir (dir : UInt8) (i j : Nat)
    (hi : i < 2 ^ 192) (hj : j < 2 ^ 192)
    (heq : nonceAt dir i = nonceAt dir j) : i = j := by
  have hval : leVal (nonceAt dir i) = leVal (nonceAt dir j) := congrArg leVal heq
  rw [leVal_nonceAt, leVal_nonceAt] at hval
  have hd : dir.toNat < 256 := dir.toNat_lt
  have hBpos : 0 < (2 : Nat) ^ 184 := Nat.pow_pos (by decide)
  have hbase : dir.toNat * 2 ^ 184 < 2 ^ 192 := by
    rw [← mul_256_pow184]
    exact Nat.mul_lt_mul_of_pos_right hd hBpos
  exact add_mod_cancel_left hbase hi hj hval

/-- **Bidirectional Nonce Disjointness**: client→server (`0`) and server→client (`1`)
    nonces NEVER collide for all counter values `< 2^184` (exact 23-byte counter bound). -/
theorem nonce_bidirectional_disjoint (i j : Nat)
    (hi : i < 2 ^ 184) (hj : j < 2 ^ 184) :
    nonceAt DIR_CLIENT_TO_SERVER i ≠ nonceAt DIR_SERVER_TO_CLIENT j := by
  intro heq
  have hval : leVal (nonceAt DIR_CLIENT_TO_SERVER i) = leVal (nonceAt DIR_SERVER_TO_CLIENT j) :=
    congrArg leVal heq
  rw [leVal_nonceAt, leVal_nonceAt] at hval
  simp only [DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT] at hval
  have h0 : (0 : UInt8).toNat = 0 := rfl
  have h1 : (1 : UInt8).toNat = 1 := rfl
  rw [h0, h1, ← mul_256_pow184] at hval
  generalize (2 : Nat) ^ 184 = B at hi hj hval
  have hlt1 : 0 * B + i < 256 * B := by omega
  have hlt2 : 1 * B + j < 256 * B := by omega
  rw [Nat.mod_eq_of_lt hlt1, Nat.mod_eq_of_lt hlt2] at hval
  omega

/-- Exact sharpness of the `2^184` bidirectional bound: because `CryptoHandler::bump`
    carries into byte 23 (`direction`), the `2^184`-th client→server nonce wraps into
    the initial server→client nonce (`direction = 1`). -/
theorem nonce_bidirectional_wrap_collision :
    nonceAt DIR_CLIENT_TO_SERVER (2 ^ 184) = nonceAt DIR_SERVER_TO_CLIENT 0 := by
  apply leVal_injective
  · rw [nonceAt_length, nonceAt_length]
  · rw [leVal_nonceAt, leVal_nonceAt]
    simp [DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT]

/-- Below `2^184` increments, byte 23 of `nonceAt dir step` remains equal to `dir`. -/
theorem nonce_direction_byte_preserved (dir : UInt8) (step : Nat) (hstep : step < 2 ^ 184) :
    (nonceAt dir step).getLast? = some dir := by
  let low := bumpN step (List.replicate 23 (0 : UInt8))
  have hlow_len : low.length = 23 := by
    simp [low, bumpN_length]
  have hlow_val : leVal low = step := by
    simp only [low, leVal_bumpN, List.length_replicate, leVal_replicate_zero, Nat.zero_add]
    rw [pow256_23, Nat.mod_eq_of_lt hstep]
  have hEq : nonceAt dir step = low ++ [dir] := by
    apply leVal_injective
    · simp [nonceAt_length, hlow_len, NONCE_LEN]
    · rw [leVal_nonceAt, leVal_append, hlow_len, hlow_val]
      simp only [leVal, Nat.mul_zero, Nat.add_zero]
      rw [pow256_23, ← mul_256_pow184]
      have hd : dir.toNat < 256 := dir.toNat_lt
      generalize (2 : Nat) ^ 184 = B at hstep ⊢
      have hlt : dir.toNat * B + step < 256 * B := by
        have h1 : dir.toNat * B + B ≤ 256 * B := by
          have h2 : (dir.toNat + 1) * B ≤ 256 * B := Nat.mul_le_mul_right B (by omega)
          simpa [Nat.add_mul] using h2
        omega
      rw [Nat.mod_eq_of_lt hlt, Nat.add_comm, Nat.mul_comm]
  rw [hEq, List.getLast?_append]
  rfl

/-! ## CryptoHandler State Machine, Tamper Rollback, & Epoch Rekeying -/

/-- Abstract interface for libsodium `crypto_secretbox_easy` / `crypto_secretbox_open_easy`
    (passed explicitly as a parameter — zero custom axioms). -/
structure SecretBoxSpec where
  «seal» : List UInt8 → List UInt8 → List UInt8 → List UInt8
  openBox : List UInt8 → List UInt8 → List UInt8 → Option (List UInt8)
  seal_len : ∀ key nonce pt, («seal» key nonce pt).length = pt.length + MAC_LEN
  open_seal : ∀ key nonce pt, openBox key nonce («seal» key nonce pt) = some pt

/-- Abstract interface for libsodium keyed BLAKE2b-256 (`crypto_generichash`). -/
structure KeyedHashSpec where
  hash : List UInt8 → List UInt8 → List UInt8
  hash_len : ∀ key msg, (hash key msg).length = PROOF_BYTES

inductive DecryptError where
  | short
  | badMac
  deriving DecidableEq, Repr

/-- Exact state of `et_core::crypto::CryptoHandler` (`crates/et-core/src/crypto.rs:205-214`). -/
structure CryptoHandlerState where
  originalKey : List UInt8
  baseKey : List UInt8
  nonce : List UInt8
  direction : UInt8
  deriving DecidableEq, Repr

def CryptoHandlerState.new (key : List UInt8) (direction : UInt8) : CryptoHandlerState :=
  { originalKey := key
  , baseKey := key
  , nonce := initNonce direction
  , direction := direction }

/-- Exact model of `CryptoHandler::rekey`: derives the new epoch key from `originalKey`
    (never from `baseKey`) and resets the nonce counter to `initNonce direction`. -/
def CryptoHandlerState.rekey (H : KeyedHashSpec) (st : CryptoHandlerState) (salt : List UInt8) :
    Option CryptoHandlerState :=
  if salt.length ≠ EPOCH_SALT_BYTES then
    none
  else
    some { originalKey := st.originalKey
         , baseKey := H.hash st.originalKey salt
         , nonce := initNonce st.direction
         , direction := st.direction }

/-- Exact model of `CryptoHandler::encrypt`: bumps nonce *before* sealing. -/
def CryptoHandlerState.encrypt (SB : SecretBoxSpec) (st : CryptoHandlerState)
    (pt : List UInt8) : List UInt8 × CryptoHandlerState :=
  let nextNonce := bumpList st.nonce
  let ct := SB.«seal» st.baseKey nextNonce pt
  (ct, { st with nonce := nextNonce })

/-- Exact model of `CryptoHandler::decrypt`: checks `ct.length ≥ MAC_LEN`, bumps nonce,
    opens box, and rolls back `st.nonce` on authentication failure. -/
def CryptoHandlerState.decrypt (SB : SecretBoxSpec) (st : CryptoHandlerState)
    (ct : List UInt8) : Except DecryptError (List UInt8 × CryptoHandlerState) :=
  if ct.length < MAC_LEN then
    .error .short
  else
    let nextNonce := bumpList st.nonce
    match SB.openBox st.baseKey nextNonce ct with
    | some pt => .ok (pt, { st with nonce := nextNonce })
    | none => .error .badMac

/-- Synchronized encrypt/decrypt round-trip preserves exact plaintext and nonce sync. -/
theorem CryptoHandlerState.decrypt_after_encrypt_sync (SB : SecretBoxSpec)
    (enc dec : CryptoHandlerState) (pt : List UInt8)
    (hkey : enc.baseKey = dec.baseKey) (hnonce : enc.nonce = dec.nonce) :
    let (ct, enc') := enc.encrypt SB pt
    dec.decrypt SB ct = .ok (pt, { dec with nonce := enc'.nonce }) := by
  simp only [CryptoHandlerState.encrypt, CryptoHandlerState.decrypt]
  have hlen : ¬ (SB.«seal» enc.baseKey (bumpList enc.nonce) pt).length < MAC_LEN := by
    rw [SB.seal_len]; omega
  simp only [hlen, ↓reduceIte, ← hkey, ← hnonce, SB.open_seal]

/-- A rejected ciphertext (too short or invalid MAC) leaves the receiver's `CryptoHandlerState`
    strictly untouched — preventing nonce desynchronization under injection/tampering. -/
theorem CryptoHandlerState.decrypt_failure_preserves_state (SB : SecretBoxSpec)
    (dec : CryptoHandlerState) (ct : List UInt8) :
    match dec.decrypt SB ct with
    | .ok (_, dec') => dec'.nonce = bumpList dec.nonce ∧ dec'.baseKey = dec.baseKey
    | .error _ => True := by
  unfold CryptoHandlerState.decrypt
  by_cases hlen : ct.length < MAC_LEN
  · simp [hlen]
  · simp only [hlen, ↓reduceIte]
    cases SB.openBox dec.baseKey (bumpList dec.nonce) ct <;> simp

/-- `rekey` rejects any salt whose length is not `EPOCH_SALT_BYTES` (32). -/
theorem CryptoHandlerState.rekey_rejects_bad_salt (H : KeyedHashSpec)
    (st : CryptoHandlerState) (salt : List UInt8) (h : salt.length ≠ EPOCH_SALT_BYTES) :
    st.rekey H salt = none := by
  simp [CryptoHandlerState.rekey, h]

/-- **Repeated-Rekey Fresh-Peer Parity**: after any number of prior encryptions or epoch
    rekeys on a server handler, rekeying with `salt` produces the EXACT same key and nonce
    state as a freshly started client process rekeying once from `originalKey`. -/
theorem CryptoHandlerState.rekey_matches_fresh_peer (H : KeyedHashSpec)
    (server : CryptoHandlerState) (salt : List UInt8) (hlen : salt.length = EPOCH_SALT_BYTES) :
    server.rekey H salt =
      (CryptoHandlerState.new server.originalKey server.direction).rekey H salt := by
  simp [CryptoHandlerState.rekey, CryptoHandlerState.new, hlen]

/-- Under a collision-resistant / injective keyed hash on 32-byte salts, distinct salts
    produce distinct epoch keys so resetting the nonce counter on rekey never reuses `(key, nonce)`. -/
theorem CryptoHandlerState.rekey_distinct_salts_distinct_keys (H : KeyedHashSpec)
    (hCR : ∀ k s1 s2, s1.length = EPOCH_SALT_BYTES → s2.length = EPOCH_SALT_BYTES →
      H.hash k s1 = H.hash k s2 → s1 = s2)
    (st st1 st2 : CryptoHandlerState) (s1 s2 : List UInt8)
    (h1 : st.rekey H s1 = some st1) (h2 : st.rekey H s2 = some st2)
    (hne : s1 ≠ s2) :
    st1.baseKey ≠ st2.baseKey := by
  unfold CryptoHandlerState.rekey at h1 h2
  by_cases hs1 : s1.length ≠ EPOCH_SALT_BYTES
  · simp [hs1] at h1
  · by_cases hs2 : s2.length ≠ EPOCH_SALT_BYTES
    · simp [hs2] at h2
    · simp only [hs1, hs2, ↓reduceIte, Option.some.injEq] at h1 h2
      subst h1; subst h2
      intro heq
      exact hne (hCR st.originalKey s1 s2 (by omega) (by omega) heq)

/-! ## Constant-Time Equality (`crates/et-core/src/crypto.rs:77-86`) -/

def xorDiff : List UInt8 → List UInt8 → UInt8
  | [], [] => 0
  | a :: as, b :: bs => (a ^^^ b) ||| xorDiff as bs
  | _, _ => 1

def constantTimeEq (left right : List UInt8) : Bool :=
  if left.length != right.length then false
  else xorDiff left right == 0

private theorem uint8_or_eq_zero {x y : UInt8} (h : (x ||| y) = 0) : x = 0 ∧ y = 0 := by
  have hn : x.toNat ||| y.toNat = 0 := by
    simpa [UInt8.toNat_or] using congrArg UInt8.toNat h
  have hx : x.toNat = 0 := by
    apply Nat.eq_of_testBit_eq
    intro i
    have := congrArg (fun n => n.testBit i) hn
    simp only [Nat.testBit_or, Nat.zero_testBit, Bool.or_eq_false_iff] at this
    simpa [Nat.zero_testBit] using this.1
  have hy : y.toNat = 0 := by
    apply Nat.eq_of_testBit_eq
    intro i
    have := congrArg (fun n => n.testBit i) hn
    simp only [Nat.testBit_or, Nat.zero_testBit, Bool.or_eq_false_iff] at this
    simpa [Nat.zero_testBit] using this.2
  exact ⟨uint8_eq_of_toNat_eq hx, uint8_eq_of_toNat_eq hy⟩

private theorem uint8_xor_eq_zero {x y : UInt8} (h : (x ^^^ y) = 0) : x = y := by
  have hn : x.toNat ^^^ y.toNat = 0 := by
    simpa [UInt8.toNat_xor] using congrArg UInt8.toNat h
  apply uint8_eq_of_toNat_eq
  apply Nat.eq_of_testBit_eq
  intro i
  have := congrArg (fun n => n.testBit i) hn
  simp only [Nat.testBit_xor, Nat.zero_testBit] at this
  cases hx : x.toNat.testBit i <;> cases hy : y.toNat.testBit i <;> simp_all

private theorem xorDiff_eq_zero_iff (xs ys : List UInt8) (hlen : xs.length = ys.length) :
    xorDiff xs ys = 0 ↔ xs = ys := by
  induction xs generalizing ys with
  | nil =>
    cases ys with
    | nil => simp [xorDiff]
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases ys with
    | nil => simp at hlen
    | cons y ys =>
      constructor
      · intro h
        simp only [xorDiff] at h
        rcases uint8_or_eq_zero h with ⟨hxor, hrest⟩
        have hxy := uint8_xor_eq_zero hxor
        have hxs := (ih ys (by simpa using hlen)).mp hrest
        rw [hxy, hxs]
      · intro h
        injection h with hxy hxs
        subst hxy; subst hxs
        simp only [xorDiff]
        have hself : x ^^^ x = 0 := by
          apply uint8_eq_of_toNat_eq
          apply Nat.eq_of_testBit_eq
          intro i
          simp
        rw [hself, (ih xs rfl).mpr rfl]
        rfl

theorem constantTimeEq_iff (left right : List UInt8) :
    constantTimeEq left right = true ↔ left = right := by
  unfold constantTimeEq
  by_cases hlen : left.length = right.length
  · have hne : (left.length != right.length) = false := by simp [hlen]
    simp only [hne, Bool.false_eq_true, ↓reduceIte, beq_iff_eq]
    exact xorDiff_eq_zero_iff left right hlen
  · have hne : (left.length != right.length) = true := by simp [hlen]
    simp only [hne, ↓reduceIte, Bool.false_eq_true, false_iff]
    intro heq
    exact hlen (congrArg List.length heq)

/-! ## Passkey Binding & Keyed Proof Message Injectivity (`keys.rs` & `crypto.rs`) -/

def isAsciiAlnum (b : UInt8) : Bool :=
  (48 ≤ b.toNat && b.toNat ≤ 57) ||
  (65 ≤ b.toNat && b.toNat ≤ 90) ||
  (97 ≤ b.toNat && b.toNat ≤ 122)

def isValidClientId (id : List UInt8) : Bool :=
  id.length == ID_LEN && id.all isAsciiAlnum

def isValidPasskey (pk : List UInt8) : Bool :=
  pk.length == PASSKEY_LEN && pk.all isAsciiAlnum

/-- Exact model of `et_core::keys::passkey_to_key`: raw 32 ASCII alphanumeric bytes
    ARE the 32-byte `crypto_secretbox` key. -/
def passkeyToKey (pk : List UInt8) : Option (List UInt8) :=
  if isValidPasskey pk then some pk else none

/-- **Passkey-to-Key Injectivity**: distinct valid passkeys always map to distinct keys. -/
theorem passkeyToKey_injective (p1 p2 k : List UInt8)
    (h1 : passkeyToKey p1 = some k) (h2 : passkeyToKey p2 = some k) :
    p1 = p2 := by
  unfold passkeyToKey at h1 h2
  split at h1
  · split at h2
    · injection h1 with hk1
      injection h2 with hk2
      rw [hk1, ← hk2]
    · cases h2
  · cases h1

/-- Slash (`0x2f = 47`) is never ASCII alphanumeric. -/
theorem slash_not_alnum : isAsciiAlnum 47 = false := rfl

/-- NUL (`0x00 = 0`) is never ASCII alphanumeric. -/
theorem nul_not_alnum : isAsciiAlnum 0 = false := rfl

/-- Valid client IDs never contain a NUL byte. -/
theorem validClientId_no_nul (id : List UInt8) (h : isValidClientId id = true) :
    (0 : UInt8) ∉ id := by
  unfold isValidClientId at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  intro hmem
  have := h.2 0 hmem
  simp [nul_not_alnum] at this

/-- Split a byte list at the first `'/'` (`0x2f = 47`), matching `str::split_once('/')`. -/
def splitOnceSlash : List UInt8 → Option (List UInt8 × List UInt8)
  | [] => none
  | b :: bs =>
    if b == 47 then some ([], bs)
    else (splitOnceSlash bs).map (fun (l, r) => (b :: l, r))

def parseIdPasskey (s : List UInt8) : Option (List UInt8 × List UInt8) :=
  match splitOnceSlash s with
  | none => none
  | some (id, pk) =>
    if isValidClientId id && isValidPasskey pk then some (id, pk) else none

private theorem splitOnceSlash_append (id pk : List UInt8) (hno : (47 : UInt8) ∉ id) :
    splitOnceSlash (id ++ 47 :: pk) = some (id, pk) := by
  induction id with
  | nil => simp [splitOnceSlash]
  | cons b bs ih =>
    have hne : b ≠ 47 := fun h => hno (by simp [h])
    have hno' : (47 : UInt8) ∉ bs := fun h => hno (by simp [h])
    simp [List.cons_append, splitOnceSlash, hne, ih hno']

/-- Round-trip parsing of `id/passkey` credentials (`et_core::keys::parse_id_passkey`). -/
theorem parseIdPasskey_roundtrip (id pk : List UInt8)
    (hid : isValidClientId id = true) (hpk : isValidPasskey pk = true) :
    parseIdPasskey (id ++ 47 :: pk) = some (id, pk) := by
  have hno : (47 : UInt8) ∉ id := by
    unfold isValidClientId at hid
    simp only [Bool.and_eq_true, List.all_eq_true] at hid
    intro hmem
    have := hid.2 47 hmem
    simp [slash_not_alnum] at this
  simp [parseIdPasskey, splitOnceSlash_append id pk hno, hid, hpk]

/-! ### Canonical Proof-Transcript Formatting & Injectivity (`crypto.rs:88-133`) -/

/-- Canonical decimal ASCII bytes of a natural number (no leading zeros except `0`). -/
def natToDecBytesAux (n : Nat) : List UInt8 :=
  if n < 10 then
    [UInt8.ofNat (48 + n)]
  else
    natToDecBytesAux (n / 10) ++ [UInt8.ofNat (48 + n % 10)]
termination_by n

def natToDecBytes (n : Nat) : List UInt8 := natToDecBytesAux n

/-- Canonical signed decimal ASCII bytes of an integer (`i32::to_string`). -/
def intToDecBytes (z : Int) : List UInt8 :=
  match z with
  | .ofNat n => natToDecBytes n
  | .negSucc n => 45 :: natToDecBytes (n + 1) -- '-' = 45

private theorem natToDecBytesAux_digits (n : Nat) :
    ∀ b ∈ natToDecBytesAux n, 48 ≤ b.toNat ∧ b.toNat ≤ 57 := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    rw [natToDecBytesAux]
    by_cases h : n < 10
    · simp only [h, ↓reduceIte, List.mem_singleton]
      rintro b rfl
      simp only [UInt8.toNat_ofNat']; omega
    · simp only [h, ↓reduceIte, List.mem_append, List.mem_singleton]
      intro b hb
      rcases hb with hb | rfl
      · exact ih (n / 10) (by omega) b hb
      · simp only [UInt8.toNat_ofNat']; omega

private theorem natToDecBytesAux_nonempty (n : Nat) : natToDecBytesAux n ≠ [] := by
  rw [natToDecBytesAux]
  split <;> simp

private theorem natToDecBytesAux_head_ne_zero (n : Nat) (hpos : n > 0) :
    (natToDecBytesAux n).head? ≠ some 48 := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    rw [natToDecBytesAux]
    by_cases h : n < 10
    · simp only [h, ↓reduceIte, List.head?_cons, ne_eq, Option.some.injEq]
      intro heq
      have := congrArg UInt8.toNat heq
      simp only [UInt8.toNat_ofNat'] at this
      have h48 : (48 : UInt8).toNat = 48 := rfl
      omega
    · simp only [h, ↓reduceIte]
      cases hcons : natToDecBytesAux (n / 10) with
      | nil => exact absurd hcons (natToDecBytesAux_nonempty (n / 10))
      | cons x xs =>
        have hih := ih (n / 10) (by omega) (by omega)
        rw [hcons] at hih
        simpa using hih

theorem natToDecBytes_no_nul (n : Nat) : (0 : UInt8) ∉ natToDecBytes n := by
  intro hmem
  have := natToDecBytesAux_digits n 0 hmem
  have h0 : (0 : UInt8).toNat = 0 := rfl
  omega

theorem intToDecBytes_no_nul (z : Int) : (0 : UInt8) ∉ intToDecBytes z := by
  cases z with
  | ofNat n => exact natToDecBytes_no_nul n
  | negSucc n =>
    simp only [intToDecBytes, List.mem_cons, not_or]
    exact ⟨by decide, natToDecBytes_no_nul (n + 1)⟩

/-- Decimal parsing of a digit byte list back into `Nat`. -/
def decVal : List UInt8 → Nat
  | [] => 0
  | b :: bs => (b.toNat - 48) * 10 ^ bs.length + decVal bs

private theorem decVal_append_singleton (xs : List UInt8) (b : UInt8) :
    decVal (xs ++ [b]) = 10 * decVal xs + (b.toNat - 48) := by
  induction xs with
  | nil => simp [decVal]
  | cons x xs ih =>
    simp only [List.cons_append, decVal, ih, List.length_append, List.length_singleton,
      Nat.pow_succ]
    have hmul : (x.toNat - 48) * (10 ^ xs.length * 10) = 10 * ((x.toNat - 48) * 10 ^ xs.length) := by
      rw [Nat.mul_comm (10 ^ xs.length) 10, Nat.mul_left_comm]
    rw [hmul]
    omega

private theorem decVal_natToDecBytesAux (n : Nat) : decVal (natToDecBytesAux n) = n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    rw [natToDecBytesAux]
    by_cases h : n < 10
    · simp only [h, ↓reduceIte, decVal, List.length_nil, Nat.pow_zero, Nat.mul_one, Nat.add_zero,
        UInt8.toNat_ofNat']
      omega
    · simp only [h, ↓reduceIte, decVal_append_singleton, ih (n / 10) (by omega),
        UInt8.toNat_ofNat']
      omega

theorem natToDecBytes_injective : Function.Injective natToDecBytes := by
  intro a b h
  have := congrArg decVal h
  simpa [natToDecBytes, decVal_natToDecBytesAux] using this

theorem intToDecBytes_injective : Function.Injective intToDecBytes := by
  intro a b h
  cases a with
  | ofNat m =>
    cases b with
    | ofNat n => exact congrArg Int.ofNat (natToDecBytes_injective h)
    | negSucc n =>
      have hmem : (45 : UInt8) ∈ natToDecBytes m := by
        change (45 : UInt8) ∈ intToDecBytes (Int.ofNat m)
        rw [h]; simp [intToDecBytes]
      have hdig := natToDecBytesAux_digits m 45 hmem
      have h45 : (45 : UInt8).toNat = 45 := rfl
      omega
  | negSucc m =>
    cases b with
    | ofNat n =>
      have hmem : (45 : UInt8) ∈ natToDecBytes n := by
        change (45 : UInt8) ∈ intToDecBytes (Int.ofNat n)
        rw [← h]; simp [intToDecBytes]
      have hdig := natToDecBytesAux_digits n 45 hmem
      have h45 : (45 : UInt8).toNat = 45 := rfl
      omega
    | negSucc n =>
      simp only [intToDecBytes, List.cons.injEq] at h
      have hmn := natToDecBytes_injective h.2
      exact congrArg Int.negSucc (by omega)

/-- Helper: NUL-separated prefix splitting is unambiguous when the prefix contains no NUL byte. -/
private theorem nul_split_unique (a1 a2 b1 b2 : List UInt8)
    (h1 : (0 : UInt8) ∉ a1) (h2 : (0 : UInt8) ∉ a2)
    (heq : a1 ++ 0 :: b1 = a2 ++ 0 :: b2) :
    a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at heq
      exact ⟨rfl, heq.2⟩
    | cons y ys =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at heq
      exact absurd (by simp [← heq.1]) h2
  | cons x xs ih =>
    cases a2 with
    | nil =>
      simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
      exact absurd (by simp [heq.1]) h1
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at heq
      have h1' : (0 : UInt8) ∉ xs := fun hm => h1 (by simp [hm])
      have h2' : (0 : UInt8) ∉ ys := fun hm => h2 (by simp [hm])
      rcases ih ys h1' h2' heq.2 with ⟨hxs, hb⟩
      exact ⟨by rw [heq.1, hxs], hb⟩

/-- Exact byte-for-byte transcript of `et_core::crypto::connection_proof_message`
    (`crates/et-core/src/crypto.rs:88-106`): ASCII `"EternalTerminal connect auth v2"`. -/
def connectAuthDomain : List UInt8 :=
  ['E','t','e','r','n','a','l','T','e','r','m','i','n','a','l',' ',
   'c','o','n','n','e','c','t',' ','a','u','t','h',' ','v','2'].map (fun c => UInt8.ofNat c.toNat)

/-- ASCII `"EternalTerminal reset decision v3"`. -/
def resetDecisionDomain : List UInt8 :=
  ['E','t','e','r','n','a','l','T','e','r','m','i','n','a','l',' ',
   'r','e','s','e','t',' ','d','e','c','i','s','i','o','n',' ','v','3'].map (fun c => UInt8.ofNat c.toNat)

def connectionProofMessage (clientId : List UInt8) (protocolVersion : Int)
    (challenge : List UInt8) (resetIntent : Bool) : List UInt8 :=
  connectAuthDomain ++ [0]
  ++ intToDecBytes protocolVersion ++ [0]
  ++ natToDecBytes clientId.length ++ [0]
  ++ clientId ++ [0]
  ++ natToDecBytes challenge.length ++ [0]
  ++ challenge ++ [0]
  ++ [if resetIntent then 49 else 48]

/-- Exact byte-for-byte transcript of `et_core::crypto::reset_decision_message`
    (`crates/et-core/src/crypto.rs:108-133`). -/
def resetDecisionMessage (clientId : List UInt8) (protocolVersion : Int)
    (challenge : List UInt8) (status : Int) (resetRequired : Bool)
    (resetSalt : List UInt8) : List UInt8 :=
  resetDecisionDomain ++ [0]
  ++ intToDecBytes protocolVersion ++ [0]
  ++ clientId ++ [0]
  ++ natToDecBytes challenge.length ++ [0]
  ++ challenge ++ [0]
  ++ intToDecBytes status ++ [0]
  ++ [if resetRequired then 49 else 48] ++ [0]
  ++ natToDecBytes resetSalt.length ++ [0]
  ++ resetSalt

/-- **ConnectAuth Transcript Injectivity**: `connection_proof_message` unambiguously
    binds `(clientId, protocolVersion, challenge, resetIntent)` even for arbitrary bytes
    (including arbitrary NUL bytes inside `clientId` or `challenge`), thanks to length prefixes. -/
theorem connectionProofMessage_injective
    (id1 id2 : List UInt8) (v1 v2 : Int) (ch1 ch2 : List UInt8) (r1 r2 : Bool)
    (heq : connectionProofMessage id1 v1 ch1 r1 = connectionProofMessage id2 v2 ch2 r2) :
    id1 = id2 ∧ v1 = v2 ∧ ch1 = ch2 ∧ r1 = r2 := by
  unfold connectionProofMessage at heq
  have norm : ∀ (id : List UInt8) (v : Int) (ch : List UInt8) (r : Bool),
      connectAuthDomain ++ [0]
      ++ intToDecBytes v ++ [0]
      ++ natToDecBytes id.length ++ [0]
      ++ id ++ [0]
      ++ natToDecBytes ch.length ++ [0]
      ++ ch ++ [0]
      ++ [if r then 49 else 48] =
      connectAuthDomain ++ 0 :: (intToDecBytes v ++ 0 :: (natToDecBytes id.length ++ 0 ::
        (id ++ 0 :: (natToDecBytes ch.length ++ 0 :: (ch ++ [0, if r then 49 else 48]))))) := by
    intro id v ch r
    repeat rw [List.append_assoc]
    rfl
  rw [norm, norm] at heq
  have heq := (List.cons.inj (List.append_cancel_left heq)).2
  rcases nul_split_unique _ _ _ _ (intToDecBytes_no_nul v1) (intToDecBytes_no_nul v2) heq
    with ⟨hv, h2⟩
  have hvEq : v1 = v2 := intToDecBytes_injective hv
  rcases nul_split_unique _ _ _ _ (natToDecBytes_no_nul id1.length) (natToDecBytes_no_nul id2.length) h2
    with ⟨hidLen, h3⟩
  have hidLenEq : id1.length = id2.length := natToDecBytes_injective hidLen
  have hidPair := List.append_inj h3 hidLenEq
  have hidEq : id1 = id2 := hidPair.1
  have h4 := (List.cons.inj hidPair.2).2
  rcases nul_split_unique _ _ _ _ (natToDecBytes_no_nul ch1.length) (natToDecBytes_no_nul ch2.length) h4
    with ⟨hchLen, h5⟩
  have hchLenEq : ch1.length = ch2.length := natToDecBytes_injective hchLen
  have hchPair := List.append_inj h5 hchLenEq
  have hchEq : ch1 = ch2 := hchPair.1
  have h6 : (if r1 then (49 : UInt8) else 48) = (if r2 then 49 else 48) :=
    (List.cons.inj (List.cons.inj hchPair.2).2).1
  have hrEq : r1 = r2 := by
    cases r1 <;> cases r2 <;> first | rfl | (simp at h6)
  exact ⟨hidEq, hvEq, hchEq, hrEq⟩

/-- **Reset-Decision Transcript Injectivity** (under valid NUL-free `clientId`):
    Note that unlike `connection_proof_message`, `reset_decision_message` does NOT
    length-prefix `client_id`, so its ambiguity-freedom relies on `valid_id` enforcing
    alphanumeric (hence NUL-free) client IDs! -/
theorem resetDecisionMessage_injective_valid_id
    (id1 id2 : List UInt8) (v1 v2 : Int) (ch1 ch2 : List UInt8)
    (st1 st2 : Int) (rr1 rr2 : Bool) (s1 s2 : List UInt8)
    (hvalid1 : isValidClientId id1 = true) (hvalid2 : isValidClientId id2 = true)
    (heq : resetDecisionMessage id1 v1 ch1 st1 rr1 s1 =
           resetDecisionMessage id2 v2 ch2 st2 rr2 s2) :
    id1 = id2 ∧ v1 = v2 ∧ ch1 = ch2 ∧ st1 = st2 ∧ rr1 = rr2 ∧ s1 = s2 := by
  unfold resetDecisionMessage at heq
  have norm : ∀ (id : List UInt8) (v : Int) (ch : List UInt8) (st : Int) (rr : Bool) (s : List UInt8),
      resetDecisionDomain ++ [0]
      ++ intToDecBytes v ++ [0]
      ++ id ++ [0]
      ++ natToDecBytes ch.length ++ [0]
      ++ ch ++ [0]
      ++ intToDecBytes st ++ [0]
      ++ [if rr then 49 else 48] ++ [0]
      ++ natToDecBytes s.length ++ [0]
      ++ s =
      resetDecisionDomain ++ 0 :: (intToDecBytes v ++ 0 :: (id ++ 0 ::
        (natToDecBytes ch.length ++ 0 :: (ch ++ 0 :: (intToDecBytes st ++ 0 ::
          ((if rr then 49 else 48) :: 0 :: (natToDecBytes s.length ++ 0 :: s))))))) := by
    intro id v ch st rr s
    repeat rw [List.append_assoc]
    rfl
  rw [norm, norm] at heq
  have heq := (List.cons.inj (List.append_cancel_left heq)).2
  rcases nul_split_unique _ _ _ _ (intToDecBytes_no_nul v1) (intToDecBytes_no_nul v2) heq
    with ⟨hv, h2⟩
  have hvEq : v1 = v2 := intToDecBytes_injective hv
  rcases nul_split_unique _ _ _ _ (validClientId_no_nul id1 hvalid1) (validClientId_no_nul id2 hvalid2) h2
    with ⟨hidEq, h3⟩
  rcases nul_split_unique _ _ _ _ (natToDecBytes_no_nul ch1.length) (natToDecBytes_no_nul ch2.length) h3
    with ⟨hchLen, h4⟩
  have hchLenEq : ch1.length = ch2.length := natToDecBytes_injective hchLen
  have hchPair := List.append_inj h4 hchLenEq
  have hchEq : ch1 = ch2 := hchPair.1
  have h5 := (List.cons.inj hchPair.2).2
  rcases nul_split_unique _ _ _ _ (intToDecBytes_no_nul st1) (intToDecBytes_no_nul st2) h5
    with ⟨hst, h6⟩
  have hstEq : st1 = st2 := intToDecBytes_injective hst
  have hrrByte : (if rr1 then (49 : UInt8) else 48) = (if rr2 then 49 else 48) :=
    (List.cons.inj h6).1
  have hrrEq : rr1 = rr2 := by
    cases rr1 <;> cases rr2 <;> first | rfl | (simp at hrrByte)
  have h7 := (List.cons.inj (List.cons.inj h6).2).2
  rcases nul_split_unique _ _ _ _ (natToDecBytes_no_nul s1.length) (natToDecBytes_no_nul s2.length) h7
    with ⟨_, hsEq⟩
  exact ⟨hidEq, hvEq, hchEq, hstEq, hrrEq, hsEq⟩

private theorem connectAuthDomain_len : connectAuthDomain.length = 31 := by decide
private theorem resetDecisionDomain_len : resetDecisionDomain.length = 33 := by decide
private theorem connectAuthDomain_16 : connectAuthDomain[16]? = some 99 := by decide
private theorem resetDecisionDomain_16 : resetDecisionDomain[16]? = some 114 := by decide

/-- **Domain Separation**: `connection_proof_message` and `reset_decision_message`
    can never collide because their domain separator strings differ at byte 16. -/
theorem proof_domains_disjoint
    (id1 id2 : List UInt8) (v1 v2 : Int) (ch1 ch2 : List UInt8)
    (r1 : Bool) (st2 : Int) (rr2 : Bool) (s2 : List UInt8) :
    connectionProofMessage id1 v1 ch1 r1 ≠
      resetDecisionMessage id2 v2 ch2 st2 rr2 s2 := by
  intro h
  have h16 := congrArg (fun l => l[16]?) h
  unfold connectionProofMessage resetDecisionMessage at h16
  repeat rw [List.append_assoc] at h16
  rw [List.getElem?_append_left (by rw [connectAuthDomain_len]; decide)] at h16
  rw [List.getElem?_append_left (by rw [resetDecisionDomain_len]; decide)] at h16
  rw [connectAuthDomain_16, resetDecisionDomain_16] at h16
  cases h16

end EtProofs.Crypto
