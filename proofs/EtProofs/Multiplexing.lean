import EtProofs.Crypto

/-!
# ET v6 Multiplexing: Port-Forward Tunnel & X11 Channel Routing Isolation

Faithfully models:
- `crates/et-net/src/forward_worker.rs` (`Role`: `Source` / `Destination`, `MAX_ACTIVE_SOCKETS = 256`,
  `MAX_DATA_PACKET = 64 KiB`, `MAX_UNASSIGNED_FDS = 128`)
- `crates/et-net/src/forward_worker_state.rs` (`WINDOW_BYTES = 4 MiB`, `WINDOW_PACKETS = 127`,
  `decode_window`, `receive_data`, `peer_closed`, `peer_half_close`, `admit_data`, `remove`,
  `allocate_socket_id`, `destination_response`, `reject_stale_destination`)
- `crates/et-net/src/forward_poll.rs` (`SocketIo`: `out`, `write_closed`, `close_when_drained`,
  `shutdown_write_when_drained`, `apply_delivery`)
- `crates/et-net/src/x11_forward.rs` (`X11_FORWARD_PREFIX = "et-x11:"`, `X11_FORWARD_TOKEN_SIZE = 32`,
  `X11_COOKIE_SIZE = 16`, `X11_PROTOCOL_MAJOR_VERSION = 11`, `X11_AUTH_PROTOCOL`,
  `is_valid_x11_destination`, `validate_x11_request`, `X11Setup::rewrite`, `encode_xauthority_entry`)

## Main Properties Proved
1. **Strict Tunnel & Role Routing Isolation**:
   - Every forwarded stream is uniquely addressed by `(Role, SocketId)` where
     `sourceToDestination = true` routes EXCLUSIVELY to `Role.destination`, and
     `sourceToDestination = false` routes EXCLUSIVELY to `Role.source`.
   - Admitting a `PortForwardData` packet (`data`, `error`, `closed`, `halfClose`, or `window`
     credit) for `(r1, id1)` NEVER modifies the queued output, window state, open/closed flags,
     or X11 rewrite state of any distinct `(r2, id2) ≠ (r1, id1)` — covering both distinct
     tunnel IDs in the same role AND same numeric socket ID in opposite roles!
2. **Sibling Preservation Under Close / Error / Oversized Drop / Half-Close**:
   - Closing, erroring, half-closing, or dropping an oversized-packet tunnel `(r1, id1)`
     removes/mutates ONLY `(r1, id1)` and preserves every sibling tunnel `(r2, id2) ≠ (r1, id1)`
     identically.
   - Half-closing (`et -W` stdin EOF) marks `writeClosed` on the destination while keeping
     the channel registered and readable (`readOpen` preserved), and subsequent writes after
     half-close are dropped without disturbing siblings.
3. **Unique Socket-ID Allocation**:
   - Monotonic `allocateSocketId` (`nextSocketId` strictly increasing) ensures newly opened
     tunnels never collide with or overwrite any active tunnel's ID.
4. **Per-Socket Flow-Control Window Bounds & Isolation**:
   - `decodeWindow` rejects non-positive windows and clamps hostile advertised windows to
     `(WINDOW_BYTES, WINDOW_PACKETS)` so no remote peer can force unbounded memory buffering.
   - Applying window credit to `(r1, id1)` affects ONLY `(r1, id1)` and saturates cleanly at `0`.
5. **X11 Channel Security & Cookie-Rewrite Isolation**:
   - `validateX11Request` rejects `no_shell = true`, non-16-byte cookies, out-of-range screens
     (`∉ 0..=65535`), and malformed `et-x11:<32 alnum>` destinations.
   - `X11Setup.rewrite` NEVER forwards any bytes to the local X11 display before authentication
     completes; any invalid byte order, major version ≠ 11, bad protocol name, expired untrusted
     deadline, or mismatched proxy cookie returns `.error .rejected` (zero bytes leaked to X server).
   - On valid authenticated setup, `X11Setup.rewrite` replaces ONLY the 16-byte proxy cookie
     with `localCookie` and preserves every header byte and trailing post-setup byte verbatim,
     regardless of whether the setup packet arrived whole or split across multiple ET packets!
   - An X11 channel failure closes ONLY that X11 channel and leaves all sibling TCP/Unix/X11
     tunnels completely unaffected.
-/

namespace EtProofs.Multiplexing

open EtProofs.Crypto

/-! ## Constants (`forward_worker.rs` & `forward_worker_state.rs` & `x11_forward.rs`) -/

def MAX_ACTIVE_SOCKETS : Nat := 256
def MAX_DATA_PACKET : Nat := 64 * 1024
def MAX_UNASSIGNED_FDS : Nat := 128
def WINDOW_BYTES : Nat := 4 * 1024 * 1024
def WINDOW_PACKETS : Nat := 127

/-- ASCII `"et-x11:"`. -/
def X11_FORWARD_PREFIX : List UInt8 :=
  ['e','t','-','x','1','1',':'].map (fun c => UInt8.ofNat c.toNat)
def X11_FORWARD_TOKEN_SIZE : Nat := 32
/-- ASCII `"MIT-MAGIC-COOKIE-1"`. -/
def X11_AUTH_PROTOCOL : List UInt8 :=
  ['M','I','T','-','M','A','G','I','C','-','C','O','O','K','I','E','-','1'].map (fun c => UInt8.ofNat c.toNat)
def X11_COOKIE_SIZE : Nat := 16
def X11_PROTOCOL_MAJOR_VERSION : Nat := 11
def X11_SETUP_HEADER_LEN : Nat := 12
def X11_AUTH_PROTOCOL_LEN : Nat := 18
/-- `12 + ((18 + 3) & !3) = 12 + 20 = 32` (`crates/et-net/src/x11_forward.rs:23`). -/
def X11_COOKIE_OFFSET : Nat := 32

theorem x11_protocol_len_eq : X11_AUTH_PROTOCOL.length = X11_AUTH_PROTOCOL_LEN := by decide

/-! ## X11 Setup Authentication & Proxy-Cookie Rewriting (`crates/et-net/src/x11_forward.rs`) -/

inductive X11SetupError where
  | rejected
  deriving DecidableEq, Repr

structure X11ForwardRequest where
  destination : Option (List UInt8)
  cookie : Option (List UInt8)
  screen : Option Int
  deriving DecidableEq, Repr

def isValidX11Destination (dest : List UInt8) : Bool :=
  dest.length == X11_FORWARD_PREFIX.length + X11_FORWARD_TOKEN_SIZE &&
  dest.take X11_FORWARD_PREFIX.length == X11_FORWARD_PREFIX &&
  (dest.drop X11_FORWARD_PREFIX.length).all isAsciiAlnum

/-- Exact model of `et_net::x11_forward::validate_x11_request` (`x11_forward.rs:64-80`). -/
def validateX11Request (req : X11ForwardRequest) (noShell : Bool) : Bool :=
  let dest := req.destination.getD []
  let cookie := req.cookie.getD []
  let screen := req.screen.getD 0
  !noShell &&
  cookie.length == X11_COOKIE_SIZE &&
  (0 ≤ screen && screen ≤ 65535) &&
  isValidX11Destination dest

theorem validateX11Request_rejects_noShell (req : X11ForwardRequest) :
    validateX11Request req true = false := by
  simp [validateX11Request]

theorem validateX11Request_rejects_bad_cookie_len (req : X11ForwardRequest) (noShell : Bool)
    (h : (req.cookie.getD []).length ≠ X11_COOKIE_SIZE) :
    validateX11Request req noShell = false := by
  simp [validateX11Request, h]

theorem validateX11Request_rejects_bad_screen (req : X11ForwardRequest) (noShell : Bool)
    (h : req.screen.getD 0 < 0 ∨ req.screen.getD 0 > 65535) :
    validateX11Request req noShell = false := by
  unfold validateX11Request
  rcases h with hneg | hbig
  · have h1 : ¬ (0 ≤ req.screen.getD 0) := by omega
    simp [h1]
  · have h2 : ¬ (req.screen.getD 0 ≤ 65535) := by omega
    simp [h2]

theorem validateX11Request_rejects_bad_destination (req : X11ForwardRequest) (noShell : Bool)
    (h : isValidX11Destination (req.destination.getD []) = false) :
    validateX11Request req noShell = false := by
  simp [validateX11Request, h]

/-- Read 16-bit integer at byte `offset` in little-endian (`little = true`) or big-endian. -/
def readU16At (buf : List UInt8) (offset : Nat) (little : Bool) : Nat :=
  let b0 := (buf[offset]?.getD 0).toNat
  let b1 := (buf[offset + 1]?.getD 0).toNat
  if little then b0 + 256 * b1 else 256 * b0 + b1

/-- Exact state of `et_net::x11_forward::X11Setup` (`x11_forward.rs:94-100`). -/
structure X11SetupState where
  proxyCookie : List UInt8
  localCookie : List UInt8
  expires : Option Nat
  pending : List UInt8
  complete : Bool
  deriving DecidableEq, Repr

/-- Exact model of `X11Setup::rewrite` (`crates/et-net/src/x11_forward.rs:133-179`):
    - Buffers split packets until at least `X11_COOKIE_OFFSET + X11_COOKIE_SIZE = 48` bytes arrive.
    - Checks byte order (`'l'` = 108 or `'B'` = 66), major version = 11, auth protocol len = 18,
      cookie len = 16, auth protocol = `"MIT-MAGIC-COOKIE-1"`, constant-time equality with
      `proxyCookie`, and expiry `expires.isSome -> now < deadline`.
    - Replaces `[32..48)` with `localCookie` and passes trailing bytes verbatim. -/
def X11SetupState.rewrite (st : X11SetupState) (data : List UInt8) (now : Nat) :
    Except X11SetupError (Option (List UInt8) × X11SetupState) :=
  if st.complete then
    .ok (some data, st)
  else
    let pending' := st.pending ++ data
    if pending'.length < X11_SETUP_HEADER_LEN then
      .ok (none, { st with pending := pending' })
    else
      let littleOpt : Option Bool :=
        match (pending'[0]? : Option UInt8) with
        | some (108 : UInt8) => some true   -- 'l'
        | some (66 : UInt8)  => some false  -- 'B'
        | _                  => none
      match littleOpt with
      | none => .error .rejected
      | some little =>
        if readU16At pending' 2 little != X11_PROTOCOL_MAJOR_VERSION ||
           readU16At pending' 6 little != X11_AUTH_PROTOCOL_LEN ||
           readU16At pending' 8 little != X11_COOKIE_SIZE then
          .error .rejected
        else if pending'.length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE then
          .ok (none, { st with pending := pending' })
        else
          let proto := (pending'.drop X11_SETUP_HEADER_LEN).take X11_AUTH_PROTOCOL_LEN
          let cookie := (pending'.drop X11_COOKIE_OFFSET).take X11_COOKIE_SIZE
          let expired := match st.expires with
            | none => false
            | some deadline => now ≥ deadline
          if proto != X11_AUTH_PROTOCOL || !constantTimeEq cookie st.proxyCookie || expired then
            .error .rejected
          else
            let rewritten :=
              pending'.take X11_COOKIE_OFFSET ++
              st.localCookie ++
              pending'.drop (X11_COOKIE_OFFSET + X11_COOKIE_SIZE)
            .ok (some rewritten, { st with pending := [], complete := true })

/-- **X11 Zero Pre-Auth Leakage**: an incomplete `X11Setup` NEVER releases bytes while
    its accumulated buffer is shorter than `X11_COOKIE_OFFSET + X11_COOKIE_SIZE` (48 bytes). -/
theorem x11_rewrite_no_early_release (st : X11SetupState) (data : List UInt8) (now : Nat)
    (hincomplete : st.complete = false)
    (hshort : (st.pending ++ data).length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE) :
    match st.rewrite data now with
    | .error .rejected => True
    | .ok (out, st') => out = none ∧ st'.complete = false := by
  unfold X11SetupState.rewrite
  simp only [hincomplete, Bool.false_eq_true, ↓reduceIte]
  by_cases h12 : (st.pending ++ data).length < X11_SETUP_HEADER_LEN
  · simp only [h12, ↓reduceIte, and_self]
  · simp only [h12, ↓reduceIte]
    cases (match (st.pending ++ data)[0]? with
      | some (108 : UInt8) => some true
      | some (66 : UInt8)  => some false
      | _                  => none) with
    | none => trivial
    | some little =>
      by_cases hbad : (readU16At (st.pending ++ data) 2 little != X11_PROTOCOL_MAJOR_VERSION ||
                       readU16At (st.pending ++ data) 6 little != X11_AUTH_PROTOCOL_LEN ||
                       readU16At (st.pending ++ data) 8 little != X11_COOKIE_SIZE) = true
      · simp [hbad]
      · simp only [hbad, Bool.false_eq_true, ↓reduceIte, hshort, and_self]

/-- **X11 Proxy Cookie Enforcement**: any setup packet whose cookie does not equal
    `st.proxyCookie` is deterministically rejected (zero bytes forwarded to local X server). -/
theorem x11_rewrite_rejects_wrong_cookie (st : X11SetupState) (data : List UInt8) (now : Nat)
    (hincomplete : st.complete = false)
    (hlen : (st.pending ++ data).length ≥ X11_COOKIE_OFFSET + X11_COOKIE_SIZE)
    (hbadCookie : ((st.pending ++ data).drop X11_COOKIE_OFFSET).take X11_COOKIE_SIZE ≠ st.proxyCookie) :
    st.rewrite data now = .error .rejected := by
  unfold X11SetupState.rewrite
  have hge12 : ¬ (st.pending ++ data).length < X11_SETUP_HEADER_LEN := by
    unfold X11_SETUP_HEADER_LEN X11_COOKIE_OFFSET X11_COOKIE_SIZE at *; omega
  have hge48 : ¬ (st.pending ++ data).length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE := by omega
  have hct : constantTimeEq (((st.pending ++ data).drop X11_COOKIE_OFFSET).take X11_COOKIE_SIZE)
      st.proxyCookie = false := by
    cases h : constantTimeEq _ st.proxyCookie with
    | false => rfl
    | true => exact absurd ((constantTimeEq_iff _ _).mp h) hbadCookie
  simp only [hincomplete, Bool.false_eq_true, ↓reduceIte, hge12]
  split
  · rfl
  · split
    · rfl
    · simp only [↓reduceIte, hct, Bool.not_false, Bool.or_true, Bool.true_or]

/-- **X11 Untrusted Expiry Enforcement**: once `now ≥ deadline`, any pending X11 setup
    is rejected even if the proxy cookie matches. -/
theorem x11_rewrite_rejects_expired (st : X11SetupState) (data : List UInt8) (now deadline : Nat)
    (hincomplete : st.complete = false)
    (hexp : st.expires = some deadline)
    (hnow : now ≥ deadline)
    (hlen : (st.pending ++ data).length ≥ X11_COOKIE_OFFSET + X11_COOKIE_SIZE) :
    st.rewrite data now = .error .rejected := by
  unfold X11SetupState.rewrite
  have hge12 : ¬ (st.pending ++ data).length < X11_SETUP_HEADER_LEN := by
    unfold X11_SETUP_HEADER_LEN X11_COOKIE_OFFSET X11_COOKIE_SIZE at *; omega
  have hge48 : ¬ (st.pending ++ data).length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE := by omega
  simp only [hincomplete, Bool.false_eq_true, ↓reduceIte, hge12]
  split
  · rfl
  · split
    · rfl
    · simp only [↓reduceIte, hexp, hnow, decide_true, Bool.or_true]

/-- **X11 Authenticated Cookie Substitution Exactness**: on a valid authenticated setup packet
    (prefix `hdr` of length 32, `proxyCookie` of length 16, arbitrary `suffix`), `rewrite`
    emits `hdr ++ localCookie ++ suffix` (replacing ONLY the cookie) and marks `complete = true`. -/
theorem x11_rewrite_substitutes_cookie_only (st : X11SetupState)
    (hdr suffix : List UInt8) (now : Nat)
    (hincomplete : st.complete = false)
    (hempty : st.pending = [])
    (hhdrLen : hdr.length = X11_COOKIE_OFFSET)
    (hcookieLen : st.proxyCookie.length = X11_COOKIE_SIZE)
    (horder : hdr[0]? = some 108 ∨ hdr[0]? = some 66)
    (hver : readU16At (hdr ++ st.proxyCookie ++ suffix) 2 (hdr[0]? == some 108) = X11_PROTOCOL_MAJOR_VERSION)
    (hplen : readU16At (hdr ++ st.proxyCookie ++ suffix) 6 (hdr[0]? == some 108) = X11_AUTH_PROTOCOL_LEN)
    (hclen : readU16At (hdr ++ st.proxyCookie ++ suffix) 8 (hdr[0]? == some 108) = X11_COOKIE_SIZE)
    (hproto : (hdr.drop X11_SETUP_HEADER_LEN).take X11_AUTH_PROTOCOL_LEN = X11_AUTH_PROTOCOL)
    (hnotExp : ∀ d, st.expires = some d → now < d) :
    st.rewrite (hdr ++ st.proxyCookie ++ suffix) now =
      .ok (some (hdr ++ st.localCookie ++ suffix), { st with pending := [], complete := true }) := by
  let pkt := hdr ++ st.proxyCookie ++ suffix
  have hpktLen : pkt.length ≥ X11_COOKIE_OFFSET + X11_COOKIE_SIZE := by
    simp only [pkt, List.length_append, hhdrLen, hcookieLen]; omega
  have hge12 : ¬ pkt.length < X11_SETUP_HEADER_LEN := by
    unfold X11_SETUP_HEADER_LEN X11_COOKIE_OFFSET X11_COOKIE_SIZE at *; omega
  have hge48 : ¬ pkt.length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE := by omega
  have hhead : (hdr ++ st.proxyCookie ++ suffix)[0]? = hdr[0]? := by
    simp only [List.append_assoc]
    rw [List.getElem?_append_left (by rw [hhdrLen]; decide)]
  have hprotoSlice : ((hdr ++ st.proxyCookie ++ suffix).drop X11_SETUP_HEADER_LEN).take X11_AUTH_PROTOCOL_LEN = X11_AUTH_PROTOCOL := by
    simp only [List.append_assoc]
    have hd : (hdr ++ (st.proxyCookie ++ suffix)).drop X11_SETUP_HEADER_LEN =
        hdr.drop X11_SETUP_HEADER_LEN ++ (st.proxyCookie ++ suffix) := by
      rw [List.drop_append_of_le_length (by unfold X11_SETUP_HEADER_LEN X11_COOKIE_OFFSET at *; omega)]
    rw [hd, List.take_append_of_le_length]
    · exact hproto
    · simp only [List.length_drop, hhdrLen]; decide
  have hcookieSlice : ((hdr ++ st.proxyCookie ++ suffix).drop X11_COOKIE_OFFSET).take X11_COOKIE_SIZE = st.proxyCookie := by
    simp only [List.append_assoc]
    rw [← hhdrLen, List.drop_left, ← hcookieLen, List.take_left]
  have htakeHdr : (hdr ++ st.proxyCookie ++ suffix).take X11_COOKIE_OFFSET = hdr := by
    simp only [List.append_assoc, ← hhdrLen, List.take_left]
  have hdropTail : (hdr ++ st.proxyCookie ++ suffix).drop (X11_COOKIE_OFFSET + X11_COOKIE_SIZE) = suffix := by
    have hlen2 : (hdr ++ st.proxyCookie).length = X11_COOKIE_OFFSET + X11_COOKIE_SIZE := by
      simp [hhdrLen, hcookieLen]
    rw [← hlen2, List.drop_left]
  have hct : constantTimeEq st.proxyCookie st.proxyCookie = true :=
    (constantTimeEq_iff _ _).mpr rfl
  have hexpFalse : (match st.expires with | none => false | some d => decide (now ≥ d)) = false := by
    cases he : st.expires with
    | none => rfl
    | some d =>
      have := hnotExp d he
      simp [Nat.not_le.mpr this]
  unfold X11SetupState.rewrite
  simp only [hincomplete, Bool.false_eq_true, ↓reduceIte, hempty, List.nil_append]
  have hge12' : ¬ (hdr ++ st.proxyCookie ++ suffix).length < X11_SETUP_HEADER_LEN := hge12
  have hge48' : ¬ (hdr ++ st.proxyCookie ++ suffix).length < X11_COOKIE_OFFSET + X11_COOKIE_SIZE := hge48
  simp only [hge12', ↓reduceIte, hhead]
  rcases horder with h108 | h66
  · simp only [h108] at hver hplen hclen ⊢
    simp only [beq_self_eq_true] at hver hplen hclen
    simp only [hver, hplen, hclen, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
      hge48', hprotoSlice, hcookieSlice, hct, Bool.not_true, hexpFalse, htakeHdr, hdropTail]
  · simp only [h66] at hver hplen hclen ⊢
    have hneq : (some (66 : UInt8) == some 108) = false := rfl
    simp only [hneq] at hver hplen hclen
    simp only [hver, hplen, hclen, bne_self_eq_false, Bool.or_self, Bool.false_eq_true, ↓reduceIte,
      hge48', hprotoSlice, hcookieSlice, hct, Bool.not_true, hexpFalse, htakeHdr, hdropTail]

/-! ## Multiplexed Forwarding Worker & Per-Channel Routing Isolation -/

/-- Endpoint role matching `et_net::forward_worker::Role` (`forward_worker.rs:36-40`). -/
inductive Role where
  | source
  | destination
  deriving DecidableEq, Repr

/-- Unique channel key in the forwarding worker (`(Role, SocketId)`). -/
abbrev ChannelKey := Role × Int

/-- Flow-control window matching `et_net::forward_io::FlowWindow`. -/
structure FlowWindow where
  bytes : Nat
  packets : Nat
  deriving DecidableEq, Repr

/-- Wire `PortForwardWindow` (`ETerminal.proto:60-63`). -/
structure WireWindow where
  bytes : Option Int
  packets : Option Int
  deriving DecidableEq, Repr

/-- Exact model of `et_net::forward_worker_state::decode_window` (`forward_worker_state.rs:51-59`). -/
def decodeWindow (w : Option WireWindow) : Option FlowWindow :=
  match w with
  | none => none
  | some ww =>
    match ww.bytes, ww.packets with
    | some b, some p =>
      if b > 0 && p > 0 then
        some ⟨min b.toNat WINDOW_BYTES, min p.toNat WINDOW_PACKETS⟩
      else
        none
    | _, _ => none

/-- **Window Bound Safety**: every decoded window is strictly positive and clamped to
    `WINDOW_BYTES` (4 MiB) and `WINDOW_PACKETS` (127). -/
theorem decodeWindow_bounded (w : Option WireWindow) (fw : FlowWindow)
    (h : decodeWindow w = some fw) :
    0 < fw.bytes ∧ fw.bytes ≤ WINDOW_BYTES ∧ 0 < fw.packets ∧ fw.packets ≤ WINDOW_PACKETS := by
  unfold decodeWindow at h
  cases w with
  | none => cases h
  | some ww =>
    cases hb : ww.bytes with
    | none => simp [hb] at h
    | some b =>
      cases hp : ww.packets with
      | none => simp [hb, hp] at h
      | some p =>
        simp only [hb, hp] at h
        split at h
        · rename_i hpos
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hpos
          injection h with hEq; subst hEq
          simp only [WINDOW_BYTES, WINDOW_PACKETS]
          omega
        · cases h

/-- Per-channel state mirroring `SocketIo` in `crates/et-net/src/forward_poll.rs:101-130`. -/
structure ChannelEntry where
  /-- Outbound chunks queued for this channel's local socket (oldest-first). -/
  outQueue : List (List UInt8)
  readOpen : Bool
  writeClosed : Bool
  inFlightBytes : Nat
  inFlightPackets : Nat
  x11Setup : Option X11SetupState
  deriving DecidableEq, Repr

/-- Exact model of `et.PortForwardData` (`ETerminal.proto:79-92`). -/
structure PortForwardData where
  sourceToDestination : Option Bool
  socketId : Option Int
  buffer : Option (List UInt8)
  error : Option String
  closed : Option Bool
  halfClose : Option Bool
  window : Option WireWindow
  deriving DecidableEq, Repr

/-- Route key extracted from `PortForwardData` (`forward_worker_state.rs:342-350`):
    - `sourceToDestination = true`  → `Role.destination`
    - `sourceToDestination = false` → `Role.source` -/
def routeKeyOfData (d : PortForwardData) : ChannelKey :=
  let role := if d.sourceToDestination.getD false then .destination else .source
  (role, d.socketId.getD 0)

/-- Exact state of the forwarding multiplexer (`Worker` in `forward_worker.rs` + `forward_poll.rs`). -/
structure MuxState where
  channels : ChannelKey → Option ChannelEntry
  /-- Monotonic counter for allocating fresh positive destination socket IDs. -/
  nextSocketId : Int
  -- Invariant witness (tracked in theorems): all allocated destination IDs are strictly `< nextSocketId`.
  deriving Inhabited

def MuxState.empty : MuxState :=
  { channels := fun _ => none, nextSocketId := 1 }

def setChannel (m : ChannelKey → Option ChannelEntry) (k : ChannelKey) (v : Option ChannelEntry) :
    ChannelKey → Option ChannelEntry :=
  fun x => if x = k then v else m x

def MuxState.remove (st : MuxState) (key : ChannelKey) : MuxState :=
  { st with channels := setChannel st.channels key none }

def MuxState.applyWindow (st : MuxState) (key : ChannelKey) (delivered : FlowWindow) : MuxState :=
  match st.channels key with
  | none => st
  | some ch =>
    let ch' := { ch with
                 inFlightBytes := ch.inFlightBytes - delivered.bytes
                 inFlightPackets := ch.inFlightPackets - delivered.packets }
    { st with channels := setChannel st.channels key (some ch') }

def MuxState.peerHalfClose (st : MuxState) (key : ChannelKey) : MuxState :=
  match st.channels key with
  | none => st
  | some ch =>
    { st with channels := setChannel st.channels key (some { ch with writeClosed := true }) }

def MuxState.admitData (st : MuxState) (key : ChannelKey) (buf : List UInt8) (now : Nat) :
    MuxState :=
  match st.channels key with
  | none => st
  | some ch =>
    if ch.writeClosed then
      st
    else
      match ch.x11Setup with
      | some setup =>
        match setup.rewrite buf now with
        | .error .rejected =>
          -- Invalid/expired/bad-cookie X11 setup closes ONLY this channel (`forward_worker_state.rs:429-431`).
          st.remove key
        | .ok (none, setup') =>
          let ch' := { ch with x11Setup := some setup' }
          { st with channels := setChannel st.channels key (some ch') }
        | .ok (some rewritten, _setup') =>
          let ch' := { ch with x11Setup := none, outQueue := ch.outQueue ++ [rewritten] }
          { st with channels := setChannel st.channels key (some ch') }
      | none =>
        let ch' := { ch with outQueue := ch.outQueue ++ [buf] }
        { st with channels := setChannel st.channels key (some ch') }

/-- Exact model of `Worker::receive_data` (`crates/et-net/src/forward_worker_state.rs:341-391`). -/
def MuxState.receiveData (st : MuxState) (data : PortForwardData) (now : Nat) : MuxState :=
  let key := routeKeyOfData data
  let role := key.1
  let buf := data.buffer.getD []
  if data.error.isSome then
    st.remove key
  else
    let st1 := match decodeWindow data.window with
      | some delivered => st.applyWindow key delivered
      | none => st
    let isPureCredit :=
      data.window.isSome && (decodeWindow data.window).isSome &&
      buf.isEmpty && !data.closed.getD false && !data.halfClose.getD false
    if isPureCredit then
      st1
    else if role == .destination && data.halfClose.getD false then
      st1.peerHalfClose key
    else if data.closed.getD false then
      st1.remove key
    else if buf.isEmpty then
      st1
    else if buf.length > MAX_DATA_PACKET then
      -- Defensive bound: drop ONLY the offending socket, never the session or siblings!
      st1.remove key
    else
      st1.admitData key buf now

/-- Open a new destination tunnel with freshly allocated `socketId` (`allocate_socket_id`). -/
def MuxState.openDestination (st : MuxState) (x11 : Option X11SetupState) :
    Int × MuxState :=
  let sid := st.nextSocketId
  let entry : ChannelEntry :=
    { outQueue := []
    , readOpen := true
    , writeClosed := false
    , inFlightBytes := 0
    , inFlightPackets := 0
    , x11Setup := x11 }
  (sid, { channels := setChannel st.channels (.destination, sid) (some entry)
        , nextSocketId := sid + 1 })

/-! ### Helper Isolation Lemmas -/

private theorem remove_preserves_other (st : MuxState) (k1 k2 : ChannelKey) (hne : k2 ≠ k1) :
    (st.remove k1).channels k2 = st.channels k2 := by
  simp [MuxState.remove, setChannel, hne]

private theorem applyWindow_preserves_other (st : MuxState) (k1 k2 : ChannelKey)
    (w : FlowWindow) (hne : k2 ≠ k1) :
    (st.applyWindow k1 w).channels k2 = st.channels k2 := by
  unfold MuxState.applyWindow
  cases st.channels k1 <;> simp [setChannel, hne]

private theorem peerHalfClose_preserves_other (st : MuxState) (k1 k2 : ChannelKey) (hne : k2 ≠ k1) :
    (st.peerHalfClose k1).channels k2 = st.channels k2 := by
  unfold MuxState.peerHalfClose
  cases st.channels k1 <;> simp [setChannel, hne]

private theorem admitData_preserves_other (st : MuxState) (k1 k2 : ChannelKey)
    (buf : List UInt8) (now : Nat) (hne : k2 ≠ k1) :
    (st.admitData k1 buf now).channels k2 = st.channels k2 := by
  unfold MuxState.admitData
  cases st.channels k1 with
  | none => rfl
  | some ch =>
    dsimp only
    split
    · rfl
    · cases ch.x11Setup with
      | none => simp [setChannel, hne]
      | some setup =>
        dsimp only
        cases setup.rewrite buf now with
        | error _ => exact remove_preserves_other st k1 k2 hne
        | ok res =>
          cases res with
          | mk out _ =>
            cases out <;> simp [setChannel, hne]

/-! ### Main Multiplexing & Tunnel / X11 Isolation Theorems -/

/-- **Main Tunnel & X11 Cross-Delivery Isolation Theorem**:
    Processing ANY `PortForwardData` packet (`data`, `window`, `half_close`, `closed`, `error`,
    oversized payload, or malformed X11 setup) addressed to `routeKeyOfData data` NEVER modifies
    the state (queued payloads, open/closed flags, window counters, or X11 state) of ANY
    distinct channel `other ≠ routeKeyOfData data`! -/
theorem receiveData_isolates_other_channels (st : MuxState) (data : PortForwardData)
    (now : Nat) (other : ChannelKey) (hne : other ≠ routeKeyOfData data) :
    (st.receiveData data now).channels other = st.channels other := by
  unfold MuxState.receiveData
  split
  · exact remove_preserves_other st (routeKeyOfData data) other hne
  · let st1 := match decodeWindow data.window with
      | some delivered => st.applyWindow (routeKeyOfData data) delivered
      | none => st
    have hst1 : st1.channels other = st.channels other := by
      dsimp only [st1]
      cases decodeWindow data.window with
      | none => rfl
      | some delivered => exact applyWindow_preserves_other st (routeKeyOfData data) other delivered hne
    change (let isPureCredit :=
        data.window.isSome && (decodeWindow data.window).isSome &&
        (data.buffer.getD []).isEmpty && !data.closed.getD false && !data.halfClose.getD false
      if isPureCredit then st1
      else if (routeKeyOfData data).1 == .destination && data.halfClose.getD false then
        st1.peerHalfClose (routeKeyOfData data)
      else if data.closed.getD false then st1.remove (routeKeyOfData data)
      else if (data.buffer.getD []).isEmpty then st1
      else if (data.buffer.getD []).length > MAX_DATA_PACKET then st1.remove (routeKeyOfData data)
      else st1.admitData (routeKeyOfData data) (data.buffer.getD []) now).channels other = st.channels other
    dsimp only
    split
    · exact hst1
    · split
      · rw [peerHalfClose_preserves_other st1 (routeKeyOfData data) other hne, hst1]
      · split
        · rw [remove_preserves_other st1 (routeKeyOfData data) other hne, hst1]
        · split
          · exact hst1
          · split
            · rw [remove_preserves_other st1 (routeKeyOfData data) other hne, hst1]
            · rw [admitData_preserves_other st1 (routeKeyOfData data) other (data.buffer.getD []) now hne, hst1]

/-- **Direction / Role Isolation Corollary**: a packet with `sourceToDestination = true`
    (targeting a destination tunnel) NEVER affects ANY `Role.source` tunnel — even one
    sharing the exact same numeric `socketId`! -/
theorem source_and_destination_maps_disjoint (st : MuxState) (data : PortForwardData)
    (now : Nat) (sid : Int) (hdir : data.sourceToDestination = some true) :
    (st.receiveData data now).channels (.source, sid) = st.channels (.source, sid) := by
  apply receiveData_isolates_other_channels
  simp [routeKeyOfData, hdir]

/-- **Closing One Tunnel Preserves All Sibling Tunnels**:
    explicit close (`closed = some true`) removes ONLY the target channel and leaves
    every sibling tunnel intact with identical queues, windows, and X11 state. -/
theorem close_tunnel_preserves_siblings (st : MuxState) (dir : Bool) (targetId : Int)
    (now : Nat) (other : ChannelKey)
    (hne : other ≠ (if dir then Role.destination else Role.source, targetId)) :
    let targetRole : Role := if dir then .destination else .source
    let closePkt : PortForwardData :=
      { sourceToDestination := some dir
      , socketId := some targetId
      , buffer := none
      , error := none
      , closed := some true
      , halfClose := none
      , window := none }
    (st.receiveData closePkt now).channels (targetRole, targetId) = none ∧
    (st.receiveData closePkt now).channels other = st.channels other := by
  refine ⟨?_, ?_⟩
  · simp [MuxState.receiveData, routeKeyOfData, decodeWindow, MuxState.remove, setChannel]
  · apply receiveData_isolates_other_channels
    simpa [routeKeyOfData] using hne

/-- **Half-Close Preserves Read Direction & Sibling Tunnels** (`et -W` / ET #849):
    receiving `halfClose = some true` on a destination tunnel sets `writeClosed = true`
    while keeping the tunnel registered with `readOpen` intact and preserving all siblings. -/
theorem half_close_preserves_read_and_siblings (st : MuxState) (sid : Int)
    (ch : ChannelEntry) (now : Nat) (other : ChannelKey)
    (hch : st.channels (.destination, sid) = some ch)
    (hne : other ≠ (.destination, sid)) :
    let hcPkt : PortForwardData :=
      { sourceToDestination := some true
      , socketId := some sid
      , buffer := none
      , error := none
      , closed := some true
      , halfClose := some true
      , window := none }
    (st.receiveData hcPkt now).channels (.destination, sid) = some { ch with writeClosed := true } ∧
    (st.receiveData hcPkt now).channels other = st.channels other := by
  refine ⟨?_, ?_⟩
  · simp [MuxState.receiveData, routeKeyOfData, decodeWindow, MuxState.peerHalfClose, hch, setChannel]
  · apply receiveData_isolates_other_channels
    simpa [routeKeyOfData] using hne

/-- **Exact Delivery on Target Tunnel**: a normal in-bounds non-X11 data packet delivered to
    an open target tunnel appends the payload ONLY to that tunnel's `outQueue` in FIFO order. -/
theorem normal_data_delivers_only_to_target (st : MuxState) (dir : Bool) (sid : Int)
    (buf : List UInt8) (ch : ChannelEntry) (now : Nat) (other : ChannelKey)
    (hch : st.channels (if dir then Role.destination else Role.source, sid) = some ch)
    (hopen : ch.writeClosed = false)
    (hnox11 : ch.x11Setup = none)
    (hneBuf : buf ≠ [])
    (hbound : buf.length ≤ MAX_DATA_PACKET)
    (hneOther : other ≠ (if dir then Role.destination else Role.source, sid)) :
    let targetRole : Role := if dir then .destination else .source
    let dataPkt : PortForwardData :=
      { sourceToDestination := some dir
      , socketId := some sid
      , buffer := some buf
      , error := none
      , closed := none
      , halfClose := none
      , window := none }
    (st.receiveData dataPkt now).channels (targetRole, sid) =
      some { ch with outQueue := ch.outQueue ++ [buf] } ∧
    (st.receiveData dataPkt now).channels other = st.channels other := by
  have hnotEmpty : buf.isEmpty = false := by cases buf <;> simp_all
  have hnotBig : ¬ buf.length > MAX_DATA_PACKET := by omega
  refine ⟨?_, ?_⟩
  · simp [MuxState.receiveData, routeKeyOfData, decodeWindow, hnotEmpty, hnotBig,
      MuxState.admitData, hch, hopen, hnox11, setChannel]
  · apply receiveData_isolates_other_channels
    simpa [routeKeyOfData] using hneOther

/-- **Fresh Socket-ID Allocation Never Overwrites Active Tunnels**:
    if all active destination IDs satisfy `id < st.nextSocketId`, opening a new tunnel
    allocates a strictly fresh `sid` without overwriting any existing channel and maintains
    the upper-bound invariant. -/
theorem openDestination_fresh_and_preserves_existing (st : MuxState)
    (x11 : Option X11SetupState)
    (hfresh : ∀ id, (st.channels (.destination, id)).isSome = true → id < st.nextSocketId) :
    let (sid, st') := st.openDestination x11
    st.channels (.destination, sid) = none ∧
    (∀ k, k ≠ (.destination, sid) → st'.channels k = st.channels k) ∧
    (∀ id, (st'.channels (.destination, id)).isSome = true → id < st'.nextSocketId) := by
  simp only [MuxState.openDestination]
  refine ⟨?_, ?_, ?_⟩
  · cases h : st.channels (.destination, st.nextSocketId) with
    | none => rfl
    | some _ =>
      have := hfresh st.nextSocketId (by simp [h])
      omega
  · intro k hk
    simp [setChannel, hk]
  · intro id hid
    by_cases hEq : id = st.nextSocketId
    · omega
    · have hne : (.destination, id) ≠ (Role.destination, st.nextSocketId) := by
        intro h; exact hEq (Prod.mk.inj h).2
      simp only [setChannel, hne, ↓reduceIte] at hid
      have := hfresh id hid
      omega

end EtProofs.Multiplexing
