/-!
# ET v6 Wire Framing, Packet Serialization, & Header Disjointness

Faithfully models:
- `crates/et-core/src/framing.rs` (`MAX_PROTO_LEN`, `FrameError`, `frame_native_i64`,
  `parse_native_i64_len`, `frame_be_u32`, `parse_be_u32_len`)
- `crates/et-core/src/packet.rs` (`HEADER_LEN`, `Packet`, `PacketError`,
  `serialize`, `from_serialized`, `encode_terminal_buffer`, `decode_terminal_buffer`)
- `crates/et-core/src/keepalive.rs` (`ACK_PAYLOAD_LEN`, `encode_ack`, `decode_ack`)
- `crates/et-core/proto/ET.proto` (`EtPacketType`)
- `crates/et-core/proto/ETerminal.proto` (`TerminalPacketType`)
-/

namespace EtProofs.Framing

/-- Maximum framed protobuf/packet length: 128 MiB (`crates/et-core/src/framing.rs`). -/
def MAX_PROTO_LEN : Nat := 128 * 1024 * 1024

/-- Fixed 2-byte packet header `[encrypted_flag:1][header:1]` (`crates/et-core/src/packet.rs`). -/
def HEADER_LEN : Nat := 2

/-- Keep-alive acknowledgement wire payload length (`crates/et-core/src/keepalive.rs`). -/
def ACK_PAYLOAD_LEN : Nat := 8

/-- Framing errors matching `et_core::framing::FrameError`. -/
inductive FrameError where
  | short
  | negative
  | tooLarge
  | tooSmall
  deriving DecidableEq, Repr

/-- Packet deserialization errors matching `et_core::packet::PacketError`. -/
inductive PacketError where
  | short
  deriving DecidableEq, Repr

/-- Stream-level frame decode errors combining framing, packet, and encryption checks
    (`et_core::backed_reader::ReadError`). -/
inductive StreamFrameError where
  | frame (e : FrameError)
  | packet (e : PacketError)
  | unencrypted
  deriving DecidableEq, Repr

/-! ## Big-Endian 32-bit Length Codec (`frame_be_u32` / `parse_be_u32_len`) -/

def encodeBeU32 (n : Nat) : List UInt8 :=
  [ UInt8.ofNat (n / 16777216)
  , UInt8.ofNat (n / 65536)
  , UInt8.ofNat (n / 256)
  , UInt8.ofNat n ]

def decodeBeU32 (b0 b1 b2 b3 : UInt8) : Nat :=
  b0.toNat * 16777216 + b1.toNat * 65536 + b2.toNat * 256 + b3.toNat

theorem encodeBeU32_length (n : Nat) : (encodeBeU32 n).length = 4 := rfl

private theorem toNat_ofNat_256 (n : Nat) : (UInt8.ofNat n).toNat = n % 256 :=
  UInt8.toNat_ofNat'

theorem decodeBeU32_encodeBeU32 (n : Nat) (h : n < 2 ^ 32) :
    decodeBeU32
      (UInt8.ofNat (n / 16777216))
      (UInt8.ofNat (n / 65536))
      (UInt8.ofNat (n / 256))
      (UInt8.ofNat n) = n := by
  unfold decodeBeU32
  simp only [toNat_ofNat_256]
  have htop : n / 16777216 < 256 := by
    have hpow : (2 : Nat) ^ 32 = 16777216 * 256 := rfl
    rw [hpow] at h
    exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact h)
  rw [Nat.mod_eq_of_lt htop]
  let q1 := n / 256
  let q2 := q1 / 256
  let q3 := q2 / 256
  have e2 : n / 65536 = q2 := by rw [show (65536 : Nat) = 256 * 256 from rfl, ← Nat.div_div_eq_div_mul]
  have e3 : n / 16777216 = q3 := by rw [show (16777216 : Nat) = 65536 * 256 from rfl, ← Nat.div_div_eq_div_mul, e2]
  rw [e2, e3]
  change q3 * 16777216 + q2 % 256 * 65536 + q1 % 256 * 256 + n % 256 = n
  have d0 : n % 256 + q1 * 256 = n := by rw [Nat.mul_comm]; exact Nat.mod_add_div n 256
  have d1 : q1 % 256 + q2 * 256 = q1 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q1 256
  have d2 : q2 % 256 + q3 * 256 = q2 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q2 256
  have s2 : q3 * 16777216 + q2 % 256 * 65536 = q2 * 65536 := by
    calc q3 * 16777216 + q2 % 256 * 65536
        = (q2 % 256 + q3 * 256) * 65536 := by rw [Nat.add_mul, Nat.mul_assoc, Nat.add_comm]
      _ = q2 * 65536 := by rw [d2]
  have s1 : q2 * 65536 + q1 % 256 * 256 = q1 * 256 := by
    calc q2 * 65536 + q1 % 256 * 256
        = (q1 % 256 + q2 * 256) * 256 := by rw [Nat.add_mul, Nat.mul_assoc, Nat.add_comm]
      _ = q1 * 256 := by rw [d1]
  rw [s2, s1, Nat.add_comm, d0]

def parseBeU32Len (buf : List UInt8) : Except FrameError Nat :=
  match buf with
  | b0 :: b1 :: b2 :: b3 :: _ =>
    let len := decodeBeU32 b0 b1 b2 b3
    if len > MAX_PROTO_LEN then .error .tooLarge else .ok len
  | _ => .error .short

def frameBeU32 (payload : List UInt8) : List UInt8 :=
  encodeBeU32 payload.length ++ payload

/-- Decode a single length-prefixed BE-u32 frame from a byte stream, returning
    `(payload, remainder)` on success. -/
def decodeBeU32Frame (buf : List UInt8) : Except FrameError (List UInt8 × List UInt8) :=
  match parseBeU32Len buf with
  | .error e => .error e
  | .ok len =>
    let body := buf.drop 4
    if body.length < len then
      .error .short
    else
      .ok (body.take len, body.drop len)

theorem parseBeU32Len_rejects_short (buf : List UInt8) (h : buf.length < 4) :
    parseBeU32Len buf = .error .short := by
  match buf with
  | [] | [_] | [_, _] | [_, _, _] => rfl
  | _ :: _ :: _ :: _ :: _ => simp only [List.length_cons] at h; omega

theorem parseBeU32Len_rejects_tooLarge (b0 b1 b2 b3 : UInt8) (rest : List UInt8)
    (h : decodeBeU32 b0 b1 b2 b3 > MAX_PROTO_LEN) :
    parseBeU32Len (b0 :: b1 :: b2 :: b3 :: rest) = .error .tooLarge := by
  simp [parseBeU32Len, h]

theorem parseBeU32Len_frameBeU32 (payload rest : List UInt8)
    (hlen : payload.length ≤ MAX_PROTO_LEN) :
    parseBeU32Len (frameBeU32 payload ++ rest) = .ok payload.length := by
  have hlt : payload.length < 2 ^ 32 := by
    unfold MAX_PROTO_LEN at hlen; omega
  have hdec := decodeBeU32_encodeBeU32 payload.length hlt
  simp only [frameBeU32, encodeBeU32, List.cons_append, List.nil_append, parseBeU32Len]
  rw [hdec]
  have hnot : ¬ payload.length > MAX_PROTO_LEN := by omega
  simp [hnot]

theorem frameBeU32_drop4 (payload rest : List UInt8) :
    (frameBeU32 payload ++ rest).drop 4 = payload ++ rest := by
  rw [frameBeU32, List.append_assoc, ← encodeBeU32_length payload.length, List.drop_left]

private theorem decodeBeU32Frame_of_parse (buf payload rest : List UInt8)
    (hp : parseBeU32Len buf = .ok payload.length)
    (hdrop : buf.drop 4 = payload ++ rest) :
    decodeBeU32Frame buf = .ok (payload, rest) := by
  unfold decodeBeU32Frame
  rw [hp]
  dsimp only
  rw [hdrop]
  have hge : ¬ (payload ++ rest).length < payload.length := by simp
  simp only [hge, ↓reduceIte, List.take_left, List.drop_left]

/-- Left-inverse theorem for `frame_be_u32`: any payload within `MAX_PROTO_LEN`
    decodes cleanly even when followed by arbitrary trailing stream bytes. -/
theorem decodeBeU32Frame_frameBeU32 (payload rest : List UInt8)
    (hlen : payload.length ≤ MAX_PROTO_LEN) :
    decodeBeU32Frame (frameBeU32 payload ++ rest) = .ok (payload, rest) :=
  decodeBeU32Frame_of_parse (frameBeU32 payload ++ rest) payload rest
    (parseBeU32Len_frameBeU32 payload rest hlen)
    (frameBeU32_drop4 payload rest)

/-- Prefix-free unambiguous frame boundary parsing for `frame_be_u32`. -/
theorem frameBeU32_prefix_free (p1 p2 r1 r2 : List UInt8)
    (h1 : p1.length ≤ MAX_PROTO_LEN) (h2 : p2.length ≤ MAX_PROTO_LEN)
    (heq : frameBeU32 p1 ++ r1 = frameBeU32 p2 ++ r2) :
    p1 = p2 ∧ r1 = r2 := by
  have d1 := decodeBeU32Frame_frameBeU32 p1 r1 h1
  have d2 := decodeBeU32Frame_frameBeU32 p2 r2 h2
  rw [heq] at d1
  rw [d1] at d2
  injection d2 with hpair
  exact Prod.mk.inj hpair

/-- Length strictly decreases across `decodeBeU32Frame` because the 4-byte prefix is consumed. -/
theorem decodeBeU32Frame_rest_lt (buf payload rest : List UInt8)
    (h : decodeBeU32Frame buf = .ok (payload, rest)) :
    rest.length < buf.length := by
  unfold decodeBeU32Frame at h
  cases hparse : parseBeU32Len buf with
  | error e => rw [hparse] at h; cases h
  | ok len =>
    rw [hparse] at h
    have hge4 : buf.length ≥ 4 := by
      match buf with
      | [] | [_] | [_, _] | [_, _, _] => simp [parseBeU32Len] at hparse
      | _ :: _ :: _ :: _ :: _ => simp
    dsimp only at h
    by_cases hshort : (buf.drop 4).length < len
    · simp only [hshort, ↓reduceIte] at h; cases h
    · simp only [hshort, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩
      simp only [List.length_drop]
      omega

def encodeBeU32Stream (frames : List (List UInt8)) : List UInt8 :=
  frames.foldr (fun p acc => frameBeU32 p ++ acc) []

/-- Total well-founded multi-frame BE-u32 stream decoder. -/
def decodeBeU32Stream (buf : List UInt8) : Except FrameError (List (List UInt8)) :=
  if buf.isEmpty then
    .ok []
  else
    match h : decodeBeU32Frame buf with
    | .error e => .error e
    | .ok (payload, rest) =>
      have _ : rest.length < buf.length := decodeBeU32Frame_rest_lt buf payload rest h
      match decodeBeU32Stream rest with
      | .error e => .error e
      | .ok tail => .ok (payload :: tail)
termination_by buf.length

private theorem decodeBeU32Stream_step (buf p rest : List UInt8)
    (hne : buf.isEmpty = false)
    (hdec : decodeBeU32Frame buf = .ok (p, rest)) :
    decodeBeU32Stream buf =
      match decodeBeU32Stream rest with
      | .error e => .error e
      | .ok tail => .ok (p :: tail) := by
  rw [decodeBeU32Stream]
  simp only [hne, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i e heq
    rw [hdec] at heq; cases heq
  · rename_i payload rest' heq
    rw [hdec] at heq
    injection heq with hpair
    rcases Prod.mk.inj hpair with ⟨rfl, rfl⟩
    rfl

/-- Multi-frame stream round-trip: concatenating any sequence of bounded BE-u32
    frames and decoding recovers the exact original frame list. -/
theorem decodeBeU32Stream_encodeBeU32Stream (frames : List (List UInt8))
    (hbound : ∀ p ∈ frames, p.length ≤ MAX_PROTO_LEN) :
    decodeBeU32Stream (encodeBeU32Stream frames) = .ok frames := by
  induction frames with
  | nil =>
    rw [decodeBeU32Stream]
    rfl
  | cons p ps ih =>
    have hp : p.length ≤ MAX_PROTO_LEN := hbound p (by simp)
    have hps : ∀ q ∈ ps, q.length ≤ MAX_PROTO_LEN := fun q hq => hbound q (by simp [hq])
    have hne : (encodeBeU32Stream (p :: ps)).isEmpty = false := rfl
    have hdec : decodeBeU32Frame (encodeBeU32Stream (p :: ps)) =
        .ok (p, encodeBeU32Stream ps) :=
      decodeBeU32Frame_frameBeU32 p (encodeBeU32Stream ps) hp
    rw [decodeBeU32Stream_step _ p (encodeBeU32Stream ps) hne hdec, ih hps]

/-! ## Little-Endian Signed 64-bit Length Codec (`frame_native_i64` / `parse_native_i64_len`) -/

def encodeLeU64 (n : Nat) : List UInt8 :=
  [ UInt8.ofNat n
  , UInt8.ofNat (n / 256)
  , UInt8.ofNat (n / 65536)
  , UInt8.ofNat (n / 16777216)
  , UInt8.ofNat (n / 4294967296)
  , UInt8.ofNat (n / 1099511627776)
  , UInt8.ofNat (n / 281474976710656)
  , UInt8.ofNat (n / 72057594037927936) ]

def decodeLeU64 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) : Nat :=
  b0.toNat
  + b1.toNat * 256
  + b2.toNat * 65536
  + b3.toNat * 16777216
  + b4.toNat * 4294967296
  + b5.toNat * 1099511627776
  + b6.toNat * 281474976710656
  + b7.toNat * 72057594037927936

theorem encodeLeU64_length (n : Nat) : (encodeLeU64 n).length = 8 := rfl

theorem decodeLeU64_encodeLeU64 (n : Nat) (h : n < 2 ^ 64) :
    decodeLeU64
      (UInt8.ofNat n)
      (UInt8.ofNat (n / 256))
      (UInt8.ofNat (n / 65536))
      (UInt8.ofNat (n / 16777216))
      (UInt8.ofNat (n / 4294967296))
      (UInt8.ofNat (n / 1099511627776))
      (UInt8.ofNat (n / 281474976710656))
      (UInt8.ofNat (n / 72057594037927936)) = n := by
  unfold decodeLeU64
  simp only [toNat_ofNat_256]
  have h7 : n / 72057594037927936 < 256 := by
    have hpow : (2 : Nat) ^ 64 = 72057594037927936 * 256 := rfl
    rw [hpow] at h
    exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact h)
  rw [Nat.mod_eq_of_lt h7]
  let q1 := n / 256
  let q2 := q1 / 256
  let q3 := q2 / 256
  let q4 := q3 / 256
  let q5 := q4 / 256
  let q6 := q5 / 256
  let q7 := q6 / 256
  have e2 : n / 65536 = q2 := by rw [show (65536 : Nat) = 256 * 256 from rfl, ← Nat.div_div_eq_div_mul]
  have e3 : n / 16777216 = q3 := by rw [show (16777216 : Nat) = 65536 * 256 from rfl, ← Nat.div_div_eq_div_mul, e2]
  have e4 : n / 4294967296 = q4 := by rw [show (4294967296 : Nat) = 16777216 * 256 from rfl, ← Nat.div_div_eq_div_mul, e3]
  have e5 : n / 1099511627776 = q5 := by rw [show (1099511627776 : Nat) = 4294967296 * 256 from rfl, ← Nat.div_div_eq_div_mul, e4]
  have e6 : n / 281474976710656 = q6 := by rw [show (281474976710656 : Nat) = 1099511627776 * 256 from rfl, ← Nat.div_div_eq_div_mul, e5]
  have e7 : n / 72057594037927936 = q7 := by rw [show (72057594037927936 : Nat) = 281474976710656 * 256 from rfl, ← Nat.div_div_eq_div_mul, e6]
  rw [e2, e3, e4, e5, e6, e7]
  change n % 256 + q1 % 256 * 256 + q2 % 256 * 65536 + q3 % 256 * 16777216
    + q4 % 256 * 4294967296 + q5 % 256 * 1099511627776
    + q6 % 256 * 281474976710656 + q7 * 72057594037927936 = n
  have d0 : n % 256 + q1 * 256 = n := by rw [Nat.mul_comm]; exact Nat.mod_add_div n 256
  have d1 : q1 % 256 + q2 * 256 = q1 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q1 256
  have d2 : q2 % 256 + q3 * 256 = q2 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q2 256
  have d3 : q3 % 256 + q4 * 256 = q3 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q3 256
  have d4 : q4 % 256 + q5 * 256 = q4 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q4 256
  have d5 : q5 % 256 + q6 * 256 = q5 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q5 256
  have d6 : q6 % 256 + q7 * 256 = q6 := by rw [Nat.mul_comm]; exact Nat.mod_add_div q6 256
  have s6 : q6 % 256 * 281474976710656 + q7 * 72057594037927936 = q6 * 281474976710656 := by
    calc q6 % 256 * 281474976710656 + q7 * 72057594037927936
        = q6 % 256 * 281474976710656 + q7 * (256 * 281474976710656) := by
            rw [show (72057594037927936 : Nat) = 256 * 281474976710656 from rfl]
      _ = (q6 % 256 + q7 * 256) * 281474976710656 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q6 * 281474976710656 := by rw [d6]
  have s5 : q5 % 256 * 1099511627776 + q6 * 281474976710656 = q5 * 1099511627776 := by
    calc q5 % 256 * 1099511627776 + q6 * 281474976710656
        = q5 % 256 * 1099511627776 + q6 * (256 * 1099511627776) := by
            rw [show (281474976710656 : Nat) = 256 * 1099511627776 from rfl]
      _ = (q5 % 256 + q6 * 256) * 1099511627776 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q5 * 1099511627776 := by rw [d5]
  have s4 : q4 % 256 * 4294967296 + q5 * 1099511627776 = q4 * 4294967296 := by
    calc q4 % 256 * 4294967296 + q5 * 1099511627776
        = q4 % 256 * 4294967296 + q5 * (256 * 4294967296) := by
            rw [show (1099511627776 : Nat) = 256 * 4294967296 from rfl]
      _ = (q4 % 256 + q5 * 256) * 4294967296 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q4 * 4294967296 := by rw [d4]
  have s3 : q3 % 256 * 16777216 + q4 * 4294967296 = q3 * 16777216 := by
    calc q3 % 256 * 16777216 + q4 * 4294967296
        = q3 % 256 * 16777216 + q4 * (256 * 16777216) := by
            rw [show (4294967296 : Nat) = 256 * 16777216 from rfl]
      _ = (q3 % 256 + q4 * 256) * 16777216 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q3 * 16777216 := by rw [d3]
  have s2 : q2 % 256 * 65536 + q3 * 16777216 = q2 * 65536 := by
    calc q2 % 256 * 65536 + q3 * 16777216
        = q2 % 256 * 65536 + q3 * (256 * 65536) := by
            rw [show (16777216 : Nat) = 256 * 65536 from rfl]
      _ = (q2 % 256 + q3 * 256) * 65536 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q2 * 65536 := by rw [d2]
  have s1 : q1 % 256 * 256 + q2 * 65536 = q1 * 256 := by
    calc q1 % 256 * 256 + q2 * 65536
        = q1 % 256 * 256 + q2 * (256 * 256) := by
            rw [show (65536 : Nat) = 256 * 256 from rfl]
      _ = (q1 % 256 + q2 * 256) * 256 := by rw [Nat.add_mul, Nat.mul_assoc]
      _ = q1 * 256 := by rw [d1]
  rw [Nat.add_assoc, s6, Nat.add_assoc, s5, Nat.add_assoc, s4, Nat.add_assoc, s3,
      Nat.add_assoc, s2, Nat.add_assoc, s1, d0]

/-- Exact model of `et_core::framing::parse_native_i64_len`:
    rejects buffers `< 8` bytes (`short`), sign bit `b7 ≥ 128` (`negative`),
    and values `> MAX_PROTO_LEN` (`tooLarge`). -/
def parseNativeI64Len (buf : List UInt8) : Except FrameError Nat :=
  match buf with
  | b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: _ =>
    if b7.toNat ≥ 128 then
      .error .negative
    else
      let len := decodeLeU64 b0 b1 b2 b3 b4 b5 b6 b7
      if len > MAX_PROTO_LEN then .error .tooLarge else .ok len
  | _ => .error .short

def frameNativeI64 (payload : List UInt8) : List UInt8 :=
  encodeLeU64 payload.length ++ payload

def decodeNativeI64Frame (buf : List UInt8) : Except FrameError (List UInt8 × List UInt8) :=
  match parseNativeI64Len buf with
  | .error e => .error e
  | .ok len =>
    let body := buf.drop 8
    if body.length < len then
      .error .short
    else
      .ok (body.take len, body.drop len)

theorem parseNativeI64Len_rejects_short (buf : List UInt8) (h : buf.length < 8) :
    parseNativeI64Len buf = .error .short := by
  match buf with
  | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _]
  | [_, _, _, _, _] | [_, _, _, _, _, _] | [_, _, _, _, _, _, _] => rfl
  | _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ => simp only [List.length_cons] at h; omega

theorem parseNativeI64Len_rejects_negative (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8)
    (rest : List UInt8) (hneg : b7.toNat ≥ 128) :
    parseNativeI64Len (b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest) =
      .error .negative := by
  simp [parseNativeI64Len, hneg]

theorem parseNativeI64Len_rejects_tooLarge (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8)
    (rest : List UInt8) (hnonneg : b7.toNat < 128)
    (hbig : decodeLeU64 b0 b1 b2 b3 b4 b5 b6 b7 > MAX_PROTO_LEN) :
    parseNativeI64Len (b0 :: b1 :: b2 :: b3 :: b4 :: b5 :: b6 :: b7 :: rest) =
      .error .tooLarge := by
  have h1 : ¬ b7.toNat ≥ 128 := by omega
  simp [parseNativeI64Len, h1, hbig]

theorem parseNativeI64Len_frameNativeI64 (payload rest : List UInt8)
    (hlen : payload.length ≤ MAX_PROTO_LEN) :
    parseNativeI64Len (frameNativeI64 payload ++ rest) = .ok payload.length := by
  have hlt : payload.length < 2 ^ 64 := by
    unfold MAX_PROTO_LEN at hlen; omega
  have hdec := decodeLeU64_encodeLeU64 payload.length hlt
  have hdiv0 : payload.length / 72057594037927936 = 0 := by
    apply Nat.div_eq_of_lt
    unfold MAX_PROTO_LEN at hlen; omega
  have hb7 : (UInt8.ofNat (payload.length / 72057594037927936)).toNat < 128 := by
    rw [hdiv0]; decide
  have hnotneg : ¬ (UInt8.ofNat (payload.length / 72057594037927936)).toNat ≥ 128 := by omega
  have hnotbig : ¬ payload.length > MAX_PROTO_LEN := by omega
  simp only [frameNativeI64, encodeLeU64, List.cons_append, List.nil_append, parseNativeI64Len]
  simp only [hnotneg, ↓reduceIte]
  rw [hdec]
  simp [hnotbig]

theorem frameNativeI64_drop8 (payload rest : List UInt8) :
    (frameNativeI64 payload ++ rest).drop 8 = payload ++ rest := by
  rw [frameNativeI64, List.append_assoc, ← encodeLeU64_length payload.length, List.drop_left]

private theorem decodeNativeI64Frame_of_parse (buf payload rest : List UInt8)
    (hp : parseNativeI64Len buf = .ok payload.length)
    (hdrop : buf.drop 8 = payload ++ rest) :
    decodeNativeI64Frame buf = .ok (payload, rest) := by
  unfold decodeNativeI64Frame
  rw [hp]
  dsimp only
  rw [hdrop]
  have hge : ¬ (payload ++ rest).length < payload.length := by simp
  simp only [hge, ↓reduceIte, List.take_left, List.drop_left]

theorem decodeNativeI64Frame_frameNativeI64 (payload rest : List UInt8)
    (hlen : payload.length ≤ MAX_PROTO_LEN) :
    decodeNativeI64Frame (frameNativeI64 payload ++ rest) = .ok (payload, rest) :=
  decodeNativeI64Frame_of_parse (frameNativeI64 payload ++ rest) payload rest
    (parseNativeI64Len_frameNativeI64 payload rest hlen)
    (frameNativeI64_drop8 payload rest)

theorem frameNativeI64_prefix_free (p1 p2 r1 r2 : List UInt8)
    (h1 : p1.length ≤ MAX_PROTO_LEN) (h2 : p2.length ≤ MAX_PROTO_LEN)
    (heq : frameNativeI64 p1 ++ r1 = frameNativeI64 p2 ++ r2) :
    p1 = p2 ∧ r1 = r2 := by
  have d1 := decodeNativeI64Frame_frameNativeI64 p1 r1 h1
  have d2 := decodeNativeI64Frame_frameNativeI64 p2 r2 h2
  rw [heq] at d1
  rw [d1] at d2
  injection d2 with hpair
  exact Prod.mk.inj hpair

/-! ## Packet Serialization (`[encrypted_flag:1][header:1][payload]`) -/

/-- Wire packet matching `et_core::packet::Packet`. -/
structure Packet where
  encrypted : Bool
  header : UInt8
  payload : List UInt8
  deriving DecidableEq, Repr

def Packet.wireLen (p : Packet) : Nat :=
  HEADER_LEN + p.payload.length

def Packet.serialize (p : Packet) : List UInt8 :=
  (if p.encrypted then (1 : UInt8) else 0) :: p.header :: p.payload

def Packet.fromSerialized (bytes : List UInt8) : Except PacketError Packet :=
  match bytes with
  | enc :: hdr :: rest => .ok ⟨enc != 0, hdr, rest⟩
  | _ => .error .short

theorem Packet.serialize_length (p : Packet) :
    p.serialize.length = p.wireLen := by
  simp [Packet.serialize, Packet.wireLen, HEADER_LEN]
  omega

/-- Left-inverse theorem for `Packet::serialize` / `Packet::from_serialized`. -/
theorem Packet.fromSerialized_serialize (p : Packet) :
    Packet.fromSerialized p.serialize = .ok p := by
  cases p with
  | mk enc hdr payload =>
    cases enc <;> rfl

theorem Packet.fromSerialized_rejects_short (bytes : List UInt8) (h : bytes.length < HEADER_LEN) :
    Packet.fromSerialized bytes = .error .short := by
  match bytes with
  | [] | [_] => rfl
  | _ :: _ :: _ => simp only [List.length_cons, HEADER_LEN] at h; omega

/-- Right-inverse holds on canonical flag bytes (`0` or `1`). Note: Rust's
    `bytes[0] != 0` maps any byte `≥ 2` to `encrypted = true`. -/
theorem Packet.serialize_fromSerialized_canonical (b0 b1 : UInt8) (rest : List UInt8)
    (hcanon : b0 = 0 ∨ b0 = 1) :
    (Packet.fromSerialized (b0 :: b1 :: rest)).map Packet.serialize =
      .ok (b0 :: b1 :: rest) := by
  rcases hcanon with rfl | rfl <;> rfl

/-! ## Combined Encrypted Stream Frame (`BackedReader::pop_live` framing + header checks) -/

/-- Exact framing & header validation performed by `BackedReader::pop_live` before decryption:
    1. Parse 4-byte BE length (`≤ MAX_PROTO_LEN`).
    2. Reject `len < HEADER_LEN` with `FrameError.tooSmall` (upstream #890 / 4545da5).
    3. Require `4 + len` bytes present in stream.
    4. Deserialize 2-byte packet header.
    5. Require `encrypted = true` (reject plaintext packet with `StreamFrameError.unencrypted`). -/
def decodeEncryptedFrame (buf : List UInt8) :
    Except StreamFrameError (Packet × List UInt8) :=
  match parseBeU32Len buf with
  | .error e => .error (.frame e)
  | .ok len =>
    if len < HEADER_LEN then
      .error (.frame .tooSmall)
    else
      let body := buf.drop 4
      if body.length < len then
        .error (.frame .short)
      else
        match Packet.fromSerialized (body.take len) with
        | .error e => .error (.packet e)
        | .ok pkt =>
          if pkt.encrypted then
            .ok (pkt, body.drop len)
          else
            .error .unencrypted

private theorem decodeEncryptedFrame_of_parse (buf : List UInt8) (p : Packet) (rest : List UInt8)
    (hp : parseBeU32Len buf = .ok p.serialize.length)
    (hdrop : buf.drop 4 = p.serialize ++ rest)
    (henc : p.encrypted = true) :
    decodeEncryptedFrame buf = .ok (p, rest) := by
  unfold decodeEncryptedFrame
  rw [hp]
  dsimp only
  have hge2 : ¬ p.serialize.length < HEADER_LEN := by
    rw [Packet.serialize_length]; unfold Packet.wireLen HEADER_LEN; omega
  rw [hdrop]
  have hge : ¬ (p.serialize ++ rest).length < p.serialize.length := by simp
  simp only [hge2, hge, ↓reduceIte, List.take_left, List.drop_left,
    Packet.fromSerialized_serialize, henc]

private theorem decodeEncryptedFrame_of_parse_unencrypted (buf : List UInt8) (p : Packet)
    (rest : List UInt8)
    (hp : parseBeU32Len buf = .ok p.serialize.length)
    (hdrop : buf.drop 4 = p.serialize ++ rest)
    (hplain : p.encrypted = false) :
    decodeEncryptedFrame buf = .error .unencrypted := by
  unfold decodeEncryptedFrame
  rw [hp]
  dsimp only
  have hge2 : ¬ p.serialize.length < HEADER_LEN := by
    rw [Packet.serialize_length]; unfold Packet.wireLen HEADER_LEN; omega
  rw [hdrop]
  have hge : ¬ (p.serialize ++ rest).length < p.serialize.length := by simp
  simp only [hge2, hge, ↓reduceIte, List.take_left, Packet.fromSerialized_serialize, hplain,
    Bool.false_eq_true]

theorem decodeEncryptedFrame_roundtrip (p : Packet) (rest : List UInt8)
    (henc : p.encrypted = true)
    (hlen : p.wireLen ≤ MAX_PROTO_LEN) :
    decodeEncryptedFrame (frameBeU32 p.serialize ++ rest) = .ok (p, rest) := by
  have hserlen : p.serialize.length ≤ MAX_PROTO_LEN := by
    rw [Packet.serialize_length]; exact hlen
  exact decodeEncryptedFrame_of_parse (frameBeU32 p.serialize ++ rest) p rest
    (parseBeU32Len_frameBeU32 p.serialize rest hserlen)
    (frameBeU32_drop4 p.serialize rest) henc

theorem decodeEncryptedFrame_rejects_unencrypted (p : Packet) (rest : List UInt8)
    (hplain : p.encrypted = false)
    (hlen : p.wireLen ≤ MAX_PROTO_LEN) :
    decodeEncryptedFrame (frameBeU32 p.serialize ++ rest) = .error .unencrypted := by
  have hserlen : p.serialize.length ≤ MAX_PROTO_LEN := by
    rw [Packet.serialize_length]; exact hlen
  exact decodeEncryptedFrame_of_parse_unencrypted (frameBeU32 p.serialize ++ rest) p rest
    (parseBeU32Len_frameBeU32 p.serialize rest hserlen)
    (frameBeU32_drop4 p.serialize rest) hplain

private theorem decodeEncryptedFrame_of_tooSmall (buf : List UInt8) (len : Nat)
    (hp : parseBeU32Len buf = .ok len) (hsmall : len < HEADER_LEN) :
    decodeEncryptedFrame buf = .error (.frame .tooSmall) := by
  unfold decodeEncryptedFrame
  rw [hp]
  dsimp only
  simp only [hsmall, ↓reduceIte]

theorem decodeEncryptedFrame_rejects_tooSmall (b0 b1 b2 b3 : UInt8) (rest : List UInt8)
    (hsmall : decodeBeU32 b0 b1 b2 b3 < HEADER_LEN) :
    decodeEncryptedFrame (b0 :: b1 :: b2 :: b3 :: rest) = .error (.frame .tooSmall) := by
  have hnotbig : ¬ decodeBeU32 b0 b1 b2 b3 > MAX_PROTO_LEN := by
    unfold HEADER_LEN MAX_PROTO_LEN at *; omega
  have hp : parseBeU32Len (b0 :: b1 :: b2 :: b3 :: rest) = .ok (decodeBeU32 b0 b1 b2 b3) := by
    simp only [parseBeU32Len, hnotbig, ↓reduceIte]
  exact decodeEncryptedFrame_of_tooSmall _ _ hp hsmall

/-! ## Header Type Zero-Confusion (`EtPacketType` vs `TerminalPacketType`) -/

/-- Protocol-layer packet types from `crates/et-core/proto/ET.proto`. -/
inductive EtPacketType where
  | heartbeat        -- 254
  | initialPayload   -- 253
  | initialResponse  -- 252
  deriving DecidableEq, Repr

/-- Terminal/multiplexing packet types from `crates/et-core/proto/ETerminal.proto`. -/
inductive TerminalPacketType where
  | keepAlive                      -- 0
  | terminalBuffer                 -- 1
  | terminalInfo                   -- 2
  | portForwardDestinationRequest  -- 5
  | portForwardDestinationResponse -- 6
  | portForwardData                -- 7
  | terminalUserInfo               -- 8
  | terminalInit                   -- 9
  | jumphostInit                   -- 10
  | terminalClose                  -- 11
  | terminalExitStatus             -- 12
  | terminalSocketConnect          -- 13
  deriving DecidableEq, Repr

def etPacketTypeToByte : EtPacketType → UInt8
  | .heartbeat       => 254
  | .initialPayload  => 253
  | .initialResponse => 252

def terminalPacketTypeToByte : TerminalPacketType → UInt8
  | .keepAlive                      => 0
  | .terminalBuffer                 => 1
  | .terminalInfo                   => 2
  | .portForwardDestinationRequest  => 5
  | .portForwardDestinationResponse => 6
  | .portForwardData                => 7
  | .terminalUserInfo               => 8
  | .terminalInit                   => 9
  | .jumphostInit                   => 10
  | .terminalClose                  => 11
  | .terminalExitStatus             => 12
  | .terminalSocketConnect          => 13

/-- Unified parsed ET v6 packet header classification. -/
inductive PacketHeader where
  | et (t : EtPacketType)
  | terminal (t : TerminalPacketType)
  deriving DecidableEq, Repr

def decodeHeader (b : UInt8) : Option PacketHeader :=
  match b.toNat with
  | 254 => some (.et .heartbeat)
  | 253 => some (.et .initialPayload)
  | 252 => some (.et .initialResponse)
  | 0   => some (.terminal .keepAlive)
  | 1   => some (.terminal .terminalBuffer)
  | 2   => some (.terminal .terminalInfo)
  | 5   => some (.terminal .portForwardDestinationRequest)
  | 6   => some (.terminal .portForwardDestinationResponse)
  | 7   => some (.terminal .portForwardData)
  | 8   => some (.terminal .terminalUserInfo)
  | 9   => some (.terminal .terminalInit)
  | 10  => some (.terminal .jumphostInit)
  | 11  => some (.terminal .terminalClose)
  | 12  => some (.terminal .terminalExitStatus)
  | 13  => some (.terminal .terminalSocketConnect)
  | _   => none

theorem etPacketTypeToByte_injective : Function.Injective etPacketTypeToByte := by
  intro a b h
  cases a <;> cases b <;> first | rfl | (simp [etPacketTypeToByte] at h)

theorem terminalPacketTypeToByte_injective : Function.Injective terminalPacketTypeToByte := by
  intro a b h
  cases a <;> cases b <;> first | rfl | (simp [terminalPacketTypeToByte] at h)

/-- Zero-confusion theorem: `EtPacketType` (252..254) and `TerminalPacketType` (0..13)
    occupy strictly disjoint byte ranges and can never collide. -/
theorem header_types_disjoint (e : EtPacketType) (t : TerminalPacketType) :
    etPacketTypeToByte e ≠ terminalPacketTypeToByte t := by
  have he : (etPacketTypeToByte e).toNat ≥ 252 := by cases e <;> decide
  have ht : (terminalPacketTypeToByte t).toNat ≤ 13 := by cases t <;> decide
  intro h
  have := congrArg UInt8.toNat h
  omega

theorem decodeHeader_etPacketType (e : EtPacketType) :
    decodeHeader (etPacketTypeToByte e) = some (.et e) := by
  cases e <;> rfl

theorem decodeHeader_terminalPacketType (t : TerminalPacketType) :
    decodeHeader (terminalPacketTypeToByte t) = some (.terminal t) := by
  cases t <;> rfl

/-! ## Keep-Alive Delivery Acknowledgement Codec (`crates/et-core/src/keepalive.rs`) -/

def encodeBeU64 (n : Nat) : List UInt8 :=
  [ UInt8.ofNat (n / 72057594037927936)
  , UInt8.ofNat (n / 281474976710656)
  , UInt8.ofNat (n / 1099511627776)
  , UInt8.ofNat (n / 4294967296)
  , UInt8.ofNat (n / 16777216)
  , UInt8.ofNat (n / 65536)
  , UInt8.ofNat (n / 256)
  , UInt8.ofNat n ]

def decodeBeU64 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) : Nat :=
  b0.toNat * 72057594037927936
  + b1.toNat * 281474976710656
  + b2.toNat * 1099511627776
  + b3.toNat * 4294967296
  + b4.toNat * 16777216
  + b5.toNat * 65536
  + b6.toNat * 256
  + b7.toNat

def encodeAck (seq : Nat) : List UInt8 := encodeBeU64 seq

def decodeAck (payload : List UInt8) : Option Nat :=
  match payload with
  | [b0, b1, b2, b3, b4, b5, b6, b7] =>
    if b0.toNat ≥ 128 then none else some (decodeBeU64 b0 b1 b2 b3 b4 b5 b6 b7)
  | _ => none

theorem decodeAck_encodeAck (seq : Nat) (h : seq < 2 ^ 63) :
    decodeAck (encodeAck seq) = some seq := by
  unfold decodeAck encodeAck encodeBeU64 decodeBeU64
  have hlt128 : seq / 72057594037927936 < 128 := by
    have hpow : (2 : Nat) ^ 63 = 72057594037927936 * 128 := by decide
    rw [hpow] at h
    exact Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact h)
  have hb0 : ¬ (UInt8.ofNat (seq / 72057594037927936)).toNat ≥ 128 := by
    simp only [toNat_ofNat_256]
    rw [Nat.mod_eq_of_lt (by omega)]
    omega
  simp only [hb0, ↓reduceIte, Option.some.injEq]
  have hlt64 : seq < 2 ^ 64 := Nat.lt_trans h (by decide)
  have hle := decodeLeU64_encodeLeU64 seq hlt64
  unfold decodeLeU64 at hle
  omega

/-- Legacy C++ empty keep-alive payload is never mistaken for an ack. -/
theorem decodeAck_empty_none : decodeAck [] = none := rfl

theorem decodeAck_wrong_len_none (payload : List UInt8) (h : payload.length ≠ ACK_PAYLOAD_LEN) :
    decodeAck payload = none := by
  match payload with
  | [_, _, _, _, _, _, _, _] => simp [ACK_PAYLOAD_LEN] at h
  | [] | [_] | [_, _] | [_, _, _] | [_, _, _, _]
  | [_, _, _, _, _] | [_, _, _, _, _, _] | [_, _, _, _, _, _, _]
  | _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ :: _ => rfl

/-! ## Canonical `TerminalBuffer` Zero-Copy Wire Codec (`crates/et-core/src/packet.rs`) -/

/-- Protobuf base-128 varint encoder matching `et_core::packet::encode_varint`. -/
def encodeVarint (n : Nat) : List UInt8 :=
  if n < 128 then
    [UInt8.ofNat n]
  else
    UInt8.ofNat ((n % 128) + 128) :: encodeVarint (n / 128)
termination_by n

/-- Protobuf base-128 varint decoder matching `et_core::packet::decode_terminal_buffer`
    (up to 5 bytes / 35-bit shift guard). -/
def decodeVarintAux : Nat → List UInt8 → Option (Nat × List UInt8)
  | 0, _ => none
  | _ + 1, [] => none
  | fuel + 1, b :: rest =>
    if b.toNat < 128 then
      some (b.toNat, rest)
    else
      match decodeVarintAux fuel rest with
      | none => none
      | some (hi, tail) => some ((b.toNat % 128) + 128 * hi, tail)

def decodeVarint (bytes : List UInt8) : Option (Nat × List UInt8) :=
  decodeVarintAux 5 bytes

theorem decodeVarintAux_encodeVarint (fuel n : Nat) (rest : List UInt8)
    (hfuel : 0 < fuel) (hbound : n < 128 ^ fuel) :
    decodeVarintAux fuel (encodeVarint n ++ rest) = some (n, rest) := by
  induction fuel generalizing n with
  | zero => omega
  | succ f ih =>
    rw [encodeVarint]
    by_cases hsmall : n < 128
    · simp only [hsmall, ↓reduceIte, List.cons_append, List.nil_append]
      unfold decodeVarintAux
      have hlt : (UInt8.ofNat n).toNat < 128 := by
        simp only [toNat_ofNat_256]; omega
      simp only [hlt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
      exact ⟨by simp only [toNat_ofNat_256]; omega, trivial⟩
    · simp only [hsmall, ↓reduceIte, List.cons_append]
      unfold decodeVarintAux
      have hge : ¬ (UInt8.ofNat (n % 128 + 128)).toNat < 128 := by
        simp only [toNat_ofNat_256]; omega
      have hfpos : 0 < f := by
        cases f with
        | zero => simp at hbound; omega
        | succ _ => exact Nat.succ_pos _
      have hdiv : n / 128 < 128 ^ f := by
        have hpow : 128 ^ (f + 1) = 128 * 128 ^ f := by
          rw [Nat.pow_succ]; omega
        omega
      simp only [hge, ↓reduceIte, ih (n / 128) hfpos hdiv, Option.some.injEq, Prod.mk.injEq]
      exact ⟨by simp only [toNat_ofNat_256]; omega, trivial⟩

/-- Canonical `TerminalBuffer` encoder (`packet.rs:150-163`). -/
def encodeTerminalBuffer (body : List UInt8) (isStderr : Bool) : List UInt8 :=
  0x0a :: encodeVarint body.length ++ body ++ (if isStderr then [0x10, 0x01] else [])

/-- Canonical `TerminalBuffer` decoder (`packet.rs:116-146`). -/
def decodeTerminalBuffer (payload : List UInt8) : Option (List UInt8 × Bool) :=
  match payload with
  | 0x0a :: rest =>
    match decodeVarint rest with
    | none => none
    | some (len, afterLen) =>
      if afterLen.length < len then
        none
      else
        let body := afterLen.take len
        match afterLen.drop len with
        | [] => some (body, false)
        | [0x10, 0x00] => some (body, false)
        | [0x10, 0x01] => some (body, true)
        | _ => none
  | _ => none

/-- Exact round-trip for `encode_terminal_buffer` / `decode_terminal_buffer`
    for all payloads within `MAX_PROTO_LEN` (`< 128^5 = 2^35`). -/
theorem decodeTerminalBuffer_encodeTerminalBuffer (body : List UInt8) (isStderr : Bool)
    (hlen : body.length ≤ MAX_PROTO_LEN) :
    decodeTerminalBuffer (encodeTerminalBuffer body isStderr) = some (body, isStderr) := by
  have hlt : body.length < 128 ^ 5 := by
    have hmax : MAX_PROTO_LEN < 128 ^ 5 := by decide
    exact Nat.lt_of_le_of_lt hlen hmax
  unfold encodeTerminalBuffer decodeTerminalBuffer decodeVarint
  simp only [List.cons_append, List.append_assoc]
  rw [decodeVarintAux_encodeVarint 5 body.length
    (body ++ if isStderr then [0x10, 0x01] else []) (by omega) hlt]
  have hnotshort : ¬ (body ++ if isStderr then [0x10, 0x01] else []).length < body.length := by
    simp
  simp only [hnotshort, ↓reduceIte, List.take_left, List.drop_left]
  cases isStderr <;> rfl

end EtProofs.Framing
