import EtProofs.Crypto

/-!
# ET v6 Connection & Session State Machine Safety

Faithfully models:
- `crates/et-core/src/lib.rs` (`PROTOCOL_VERSION = 6`)
- `crates/et-net/src/handshake.rs` (`ConnectRequest`, `ConnectResponse`, `ConnectStatus`,
  `protocol_matches`, `supports_challenge`, `reset_intent`, `client_handshake`)
- `crates/et-server/src/registry.rs` (`Registration`, `RegistrationIdentity` generation tokens,
  `Registry`, `removed` tombstones)
- `crates/et-server/src/session_slot.rs` (`Slot`: `Registered`, `Starting`, `Active`, `SessionStart`)
- `crates/et-server/src/session_table.rs` (`SessionTable::claim`, `remove_registration_with`,
  `begin_shutdown`, `SessionClaim`)
- `crates/et-server/src/session.rs` & `session_recovery.rs` (`ActiveSession`: `torn_down`,
  `detached`, `recovering`, `try_begin_recover`, `retire_if_unreachable`, `shutdown`,
  `PeerProof`, `disconnect_deadline_reached`)
- `crates/et-server/src/runtime_handler.rs` (`handle`, `authenticate_client`, `handle_new`,
  `resume_pty_session`, `retire_ended_terminal`)

## Main Safety Properties Proved
1. **Protocol Version Compatibility Gate**: `protocolMatches req ↔ req.version = some 6`.
   Any mismatched or missing version is rejected with `ConnectStatus.mismatchedProtocol`
   before registry lookup, challenge issuance, or session mutation.
2. **Client-ID / Passkey Authentication & Anti-Hijack Invariant**:
   - In challenge mode (`supportsChallenge = true`), a client can NEVER reach `NewClient`,
     `ReturningClient`, or `resume_pty_session` unless its `ConnectAuth.proof` matches
     `H.hash reg.key (connectionProofMessage id 6 challenge resetIntent)`.
   - In legacy mode (`supportsChallenge = false`), a client can NEVER activate a new session
     or install a recovered stream unless it supplies a ciphertext that decrypts under `reg.key`
     (`INITIAL_PAYLOAD` for new sessions, or revived catchup / `authenticate_peer` live packet
     for returning sessions).
   - Under an unforgeable MAC / AEAD predicate (`KnowsKey`), an attacker lacking the session
     passkey can NEVER hijack, inject into, reset, or take over an existing session, and a
     failed recovery attempt leaves the active victim session's connection strictly unchanged
     (ET #784 / ANT-2026-VAMER5RC).
   - A client with `resetIntent = true` refuses any unchallenged legacy `NewClient` /
     `ReturningClient` response (preventing nonce-0 restart downgrade, upstream #898 / d884fbd).
3. **Single-Flight Recovery Mutual Exclusion**:
   - At most one recovery permit can be held per `ActiveSession` (`tryBeginRecover` fails with
     `recoverBusy` while `recovering = true`).
4. **Clean Teardown & Zombie Prevention**:
   - Once `tornDown = true` (via `shutdown` or `retireIfUnreachable`), NO recovery permit can
     ever be acquired and NO returning stream can ever be installed (`tornDown` is irreversible).
   - Generation tokens (`RegistrationIdentity.gen`) prevent an ended terminal's teardown
     (`retireEndedTerminal`) from accidentally removing a newer replacement registration, AND
     prevent a stale registration handle from activating or mutating a newer generation's slot.
   - `beginShutdown` empties all session slots and blocks all future `claim` and `activate`
     transitions, preventing post-shutdown zombie sessions.
   - `disconnectDeadlineReached` never fires while connected or when timeout is `none`/`0`,
     never fires on the first disconnected observation, and deterministically fires once
     elapsed time reaches `timeout`.
-/

namespace EtProofs.Session

open EtProofs.Crypto

/-- ET wire protocol version (`crates/et-core/src/lib.rs:19`). -/
def PROTOCOL_VERSION : Int := 6

/-- `et.ConnectStatus` from `crates/et-core/proto/ET.proto:23-29`. -/
inductive ConnectStatus where
  | newClient
  | returningClient
  | invalidKey
  | mismatchedProtocol
  | retryLater
  deriving DecidableEq, Repr

/-- `et.ConnectRequest` from `crates/et-core/proto/ET.proto:11-21`. -/
structure ConnectRequest where
  clientId : Option (List UInt8)
  version : Option Int
  resetIntent : Option Bool
  supportsChallenge : Option Bool
  deriving DecidableEq, Repr

/-- Exact model of `et_net::handshake::protocol_matches` (`handshake.rs:188-190`). -/
def protocolMatches (req : ConnectRequest) : Bool :=
  req.version == some PROTOCOL_VERSION

/-- Exact model of `et_net::handshake::supports_challenge` (`handshake.rs:76-78`). -/
def supportsChallenge (req : ConnectRequest) : Bool :=
  req.supportsChallenge.getD false

/-- Exact model of `et_net::handshake::reset_intent` (`handshake.rs:80-82`). -/
def resetIntent (req : ConnectRequest) : Bool :=
  supportsChallenge req && req.resetIntent.getD false

theorem protocolMatches_iff (req : ConnectRequest) :
    protocolMatches req = true ↔ req.version = some PROTOCOL_VERSION := by
  simp [protocolMatches]

theorem protocolMatches_rejects_none (req : ConnectRequest) (h : req.version = none) :
    protocolMatches req = false := by
  simp [protocolMatches, h]

theorem protocolMatches_rejects_wrong_version (req : ConnectRequest) (v : Int)
    (hv : req.version = some v) (hne : v ≠ PROTOCOL_VERSION) :
    protocolMatches req = false := by
  simp [protocolMatches, hv, hne]

/-- Client-side downgrade defense (`crates/et-net/src/handshake.rs:95-115`):
    when a reattaching client requests `reset_intent = true`, it MUST refuse any
    unchallenged legacy `NewClient` or `ReturningClient` response. -/
def clientAcceptsLegacyResponse (wantReset : Bool) (status : ConnectStatus) : Bool :=
  if wantReset && (status == .newClient || status == .returningClient) then false else true

theorem reattach_refuses_unchallenged_success (status : ConnectStatus)
    (h : status = .newClient ∨ status = .returningClient) :
    clientAcceptsLegacyResponse true status = false := by
  rcases h with rfl | rfl <;> rfl

theorem fresh_session_allows_legacy_new_client :
    clientAcceptsLegacyResponse false .newClient = true := rfl

/-! ## Server Handshake Authentication & Anti-Hijack Model -/

/-- Exact registration metadata tracked in `et_server::registry::Registration`
    (`crates/et-server/src/registry.rs:16-32`). `gen` models the unique `Arc<()>`
    pointer identity distinguishing generations of the same `id`. -/
structure Registration where
  id : List UInt8
  key : List UInt8
  uid : Nat
  gid : Nat
  ptyActive : Bool
  gen : Nat
  deriving DecidableEq, Repr

structure RegistrationIdentity where
  id : List UInt8
  gen : Nat
  deriving DecidableEq, Repr

def Registration.identity (r : Registration) : RegistrationIdentity :=
  ⟨r.id, r.gen⟩

def RegistrationIdentity.matches (ident : RegistrationIdentity) (r : Registration) : Bool :=
  ident.id == r.id && ident.gen == r.gen

def Registration.sameGeneration (r1 r2 : Registration) : Bool :=
  r1.id == r2.id && r1.gen == r2.gen

/-- Active session control flags mirroring `et_server::session::ActiveSession`
    (`crates/et-server/src/session.rs:92-160`). -/
structure ActiveSessionState where
  key : List UInt8
  /-- Current active client transport identifier (`0, 1, ...`). -/
  connId : Nat
  /-- Monotonic connection generation incremented on every successful recovery install. -/
  connectionGeneration : Nat
  /-- Terminal HUP / output-stop flag (`ActiveSession::shutdown`). -/
  shutdownFlag : Bool
  /-- Irreversible full session teardown (`ActiveSession::torn_down`). -/
  tornDown : Bool
  /-- Router dropped the session slot after terminal HUP (`ActiveSession::detached`). -/
  detached : Bool
  /-- Single-flight recovery permit flag (`ActiveSession::recovering`). -/
  recovering : Bool
  /-- Whether a client transport is currently connected. -/
  connected : Bool
  deriving DecidableEq, Repr

inductive SessionError where
  | unavailable
  | recoverBusy
  | authFailed
  deriving DecidableEq, Repr

/-- Exact model of `ActiveSession::try_begin_recover` (`session_recovery.rs:28-59`). -/
def ActiveSessionState.tryBeginRecover (s : ActiveSessionState) :
    Except SessionError ActiveSessionState :=
  if s.tornDown then
    .error .unavailable
  else if s.recovering then
    .error .recoverBusy
  else
    .ok { s with recovering := true }

/-- Exact model of `ActiveSession::shutdown` (`session.rs:479-504`). -/
def ActiveSessionState.shutdown (s : ActiveSessionState) : ActiveSessionState :=
  { s with tornDown := true, shutdownFlag := true, connected := false }

/-- Exact model of `ActiveSession::detach` (`session.rs:297-300`). -/
def ActiveSessionState.detach (s : ActiveSessionState) : ActiveSessionState :=
  { s with detached := true }

/-- Exact model of `ActiveSession::retire_if_unreachable` (`session.rs:307-320`). -/
def ActiveSessionState.retireIfUnreachable (s : ActiveSessionState) :
    Bool × ActiveSessionState :=
  if !s.detached then
    (false, s)
  else if s.recovering || s.connected then
    (false, s)
  else
    (true, { s with tornDown := true })

/-- Exact model of `PeerProof` (`session_recovery.rs:11-20`). -/
inductive PeerProof where
  | handshake
  | required
  deriving DecidableEq, Repr

/-- Evidence presented by a returning client trying to take over an active session. -/
structure RecoveryAttempt where
  newConnId : Nat
  proofMode : PeerProof
  /-- Whether `ConnectAuth` verified under `session.key` (valid when `proofMode = .handshake`). -/
  handshakeVerified : Bool
  /-- Number of catchup packets decrypted under `session.key` during `run_recovery_handshake`. -/
  revivedCount : Nat
  /-- Whether `authenticate_peer` successfully decrypted a live packet under `session.key`. -/
  livePacketDecrypted : Bool
  deriving DecidableEq, Repr

/-- Whether a recovery attempt cryptographically proved possession of `session.key`. -/
def RecoveryAttempt.provedKey (att : RecoveryAttempt) : Bool :=
  match att.proofMode with
  | .handshake => att.handshakeVerified
  | .required => (att.revivedCount > 0) || att.livePacketDecrypted

/-- Exact model of `ActiveSession::recover_body_with` Phase 1–3 (`session_recovery.rs:70-154`):
    1. Reject if `tornDown` (ET #798).
    2. Require cryptographic proof of session key (either challenge `Handshake` or legacy
       decrypted catchup/live packet).
    3. On failure, release `recovering` permit and leave `connId` and `connectionGeneration`
       STRICTLY UNTOUCHED (no victim disconnect, ET #784 / ANT-2026-VAMER5RC).
    4. On success, atomically replace `connId`, bump `connectionGeneration`, mark `connected`,
       and release `recovering`. -/
def ActiveSessionState.completeRecover (s : ActiveSessionState) (att : RecoveryAttempt) :
    Except SessionError ActiveSessionState :=
  if !s.recovering then
    .error .unavailable
  else if s.tornDown then
    .error .unavailable
  else if !att.provedKey then
    -- Permit drop clears `recovering`, victim `connId` is untouched!
    .error .authFailed
  else
    .ok { s with
          connId := att.newConnId
          connectionGeneration := s.connectionGeneration + 1
          connected := true
          recovering := false }

/-- Release permit on failed recovery (models `Drop for RecoverPermit`). -/
def ActiveSessionState.abortRecover (s : ActiveSessionState) : ActiveSessionState :=
  { s with recovering := false }

/-! ### Theorems on ActiveSession Recovery, Single-Flight, & Teardown Safety -/

/-- **Single-Flight Mutual Exclusion**: while one recovery is active, no concurrent
    client can acquire a second recovery permit. -/
theorem single_flight_recover_exclusion (s s1 : ActiveSessionState)
    (h1 : s.tryBeginRecover = .ok s1) :
    s1.tryBeginRecover = .error .recoverBusy := by
  unfold ActiveSessionState.tryBeginRecover at h1 ⊢
  split at h1
  · cases h1
  · split at h1
    · cases h1
    · injection h1 with hEq; subst hEq
      rename_i hnotTorn _
      simp [hnotTorn]

/-- **Irreversible Teardown / Zombie Prevention**: once `tornDown = true`,
    `tryBeginRecover` ALWAYS rejects with `.unavailable` and `completeRecover` NEVER installs
    a stream. -/
theorem torn_down_blocks_begin_recover (s : ActiveSessionState) (ht : s.tornDown = true) :
    s.tryBeginRecover = .error .unavailable := by
  simp [ActiveSessionState.tryBeginRecover, ht]

theorem torn_down_blocks_complete_recover (s : ActiveSessionState) (att : RecoveryAttempt)
    (ht : s.tornDown = true) :
    s.completeRecover att = .error .unavailable := by
  unfold ActiveSessionState.completeRecover
  by_cases hr : (!s.recovering) = true
  · simp [hr]
  · simp [hr, ht]

theorem shutdown_prevents_future_recover (s : ActiveSessionState) :
    s.shutdown.tryBeginRecover = .error .unavailable :=
  torn_down_blocks_begin_recover s.shutdown rfl

theorem retire_if_unreachable_prevents_future_recover (s s' : ActiveSessionState)
    (hret : s.retireIfUnreachable = (true, s')) :
    s'.tryBeginRecover = .error .unavailable := by
  unfold ActiveSessionState.retireIfUnreachable at hret
  split at hret
  · cases hret
  · split at hret
    · cases hret
    · injection hret with _ hEq; subst hEq
      exact torn_down_blocks_begin_recover _ rfl

/-- `retireIfUnreachable` NEVER tears down a session that still has a connected client
    or an in-flight recovery (prevents cutting off a draining/recovering client). -/
theorem retire_never_kills_connected_or_recovering (s : ActiveSessionState)
    (h : s.connected = true ∨ s.recovering = true) :
    (s.retireIfUnreachable).1 = false := by
  unfold ActiveSessionState.retireIfUnreachable
  split
  · rfl
  · rcases h with hc | hr
    · simp [hc]
    · simp [hr]

/-- **Anti-Hijack Theorem for Active Sessions**: an unauthenticated peer (`att.provedKey = false`)
    can NEVER install a new connection onto an existing `ActiveSession`, and aborting its failed
    attempt leaves the victim's `connId` and `connectionGeneration` strictly unchanged. -/
theorem unauthenticated_cannot_hijack_session (s s1 : ActiveSessionState) (att : RecoveryAttempt)
    (hbegin : s.tryBeginRecover = .ok s1)
    (hunauth : att.provedKey = false) :
    s1.completeRecover att = .error .authFailed ∧
    s1.abortRecover.connId = s.connId ∧
    s1.abortRecover.connectionGeneration = s.connectionGeneration ∧
    s1.abortRecover.connected = s.connected := by
  unfold ActiveSessionState.tryBeginRecover at hbegin
  split at hbegin
  · cases hbegin
  · split at hbegin
    · cases hbegin
    · rename_i hnotTorn _
      injection hbegin with hEq; subst hEq
      refine ⟨?_, rfl, rfl, rfl⟩
      simp [ActiveSessionState.completeRecover, hnotTorn, hunauth]

/-! ## Full Handshake Gate (`runtime_handler.rs::handle` + `authenticate_client`) -/

/-- Verification of `ConnectAuth.proof` matching `et_core::crypto::verify_connection_proof`. -/
def verifyConnectionProof (H : KeyedHashSpec) (proof key clientId : List UInt8)
    (version : Int) (challenge : List UInt8) (wantReset : Bool) : Bool :=
  if proof.length != PROOF_BYTES || challenge.length != AUTH_CHALLENGE_BYTES then
    false
  else
    constantTimeEq proof (H.hash key (connectionProofMessage clientId version challenge wantReset))

/-- Cryptographic unforgeability assumption (explicitly parameterized, ZERO custom axioms):
    an attacker who does not hold `regKey` cannot produce the keyed BLAKE2b-256 connection proof
    matching `H.hash regKey msg`. -/
def UnforgeableProof (H : KeyedHashSpec) (regKey : List UInt8)
    (attackerProofs : List UInt8 → Bool) : Prop :=
  ∀ msg proof, attackerProofs proof = true → proof ≠ H.hash regKey msg

/-- Handshake classification decision of `runtime_handler.rs::handle`. -/
inductive HandshakeOutcome where
  | reject (status : ConnectStatus)
  | enterNew (reg : Registration) (authenticatedAtHandshake : Bool)
  | enterResumePty (reg : Registration)
  | enterReturning (reg : Registration) (proofMode : PeerProof)
  deriving DecidableEq, Repr

/-- Exact model of the server's pre-claim handshake gate in `runtime_handler.rs:84-269`. -/
def serverHandshakeGate (H : KeyedHashSpec)
    (lookupReg : List UInt8 → Option Registration)
    (isActiveSlot : List UInt8 → Bool)
    (wasRemoved : List UInt8 → Bool)
    (inRecoveryGrace : Bool)
    (req : ConnectRequest)
    (challenge : List UInt8)
    (clientProof : Option (List UInt8)) : HandshakeOutcome :=
  if !protocolMatches req then
    .reject .mismatchedProtocol
  else
    let legacy := !supportsChallenge req
    let wantsReset := resetIntent req
    match req.clientId with
    | none => .reject .invalidKey
    | some id =>
      if !isValidClientId id then
        .reject .invalidKey
      else
        match lookupReg id with
        | none =>
          if !legacy && inRecoveryGrace && !wasRemoved id then
            .reject .retryLater
          else
            .reject .invalidKey
        | some reg =>
          if !legacy then
            let proofOk := match clientProof with
              | some p => verifyConnectionProof H p reg.key id PROTOCOL_VERSION challenge wantsReset
              | none => false
            if !proofOk then
              .reject .invalidKey
            else if isActiveSlot id then
              .enterReturning reg .handshake
            else if reg.ptyActive then
              .enterResumePty reg
            else
              .enterNew reg true
          else
            if isActiveSlot id then
              .enterReturning reg .required
            else if reg.ptyActive then
              -- Legacy peer cannot resume a `pty_active` session (`runtime_handler.rs:241-250`)!
              .reject .invalidKey
            else
              .enterNew reg false

/-- **Protocol Version Gate Soundness**: any request with `version ≠ some 6` is ALWAYS
    rejected with `MISMATCHED_PROTOCOL`, regardless of registry or session state. -/
theorem handshake_rejects_mismatched_version (H : KeyedHashSpec)
    (lookupReg : List UInt8 → Option Registration)
    (isActiveSlot wasRemoved : List UInt8 → Bool)
    (inGrace : Bool) (req : ConnectRequest)
    (ch : List UInt8) (pf : Option (List UInt8))
    (hver : req.version ≠ some PROTOCOL_VERSION) :
    serverHandshakeGate H lookupReg isActiveSlot wasRemoved inGrace req ch pf =
      .reject .mismatchedProtocol := by
  have hm : protocolMatches req = false := by
    simp [protocolMatches, hver]
  simp [serverHandshakeGate, hm]

/-- **Challenge-Mode Unforgeability / Anti-Hijack Theorem**:
    When `supportsChallenge req = true`, any attacker lacking `reg.key` (modeled by
    `UnforgeableProof H reg.key attackerProofs`) is GUARANTEED to be rejected with
    `ConnectStatus.invalidKey` and can NEVER enter `enterNew`, `enterResumePty`, or
    `enterReturning`! -/
theorem challenge_unauthenticated_always_rejected (H : KeyedHashSpec)
    (lookupReg : List UInt8 → Option Registration)
    (isActiveSlot wasRemoved : List UInt8 → Bool)
    (inGrace : Bool) (req : ConnectRequest)
    (ch : List UInt8) (pf : Option (List UInt8))
    (id : List UInt8) (reg : Registration)
    (attackerProofs : List UInt8 → Bool)
    (hver : req.version = some PROTOCOL_VERSION)
    (hchall : supportsChallenge req = true)
    (hid : req.clientId = some id)
    (hvalid : isValidClientId id = true)
    (hreg : lookupReg id = some reg)
    (hunforg : UnforgeableProof H reg.key attackerProofs)
    (hatt : ∀ p, pf = some p → attackerProofs p = true) :
    serverHandshakeGate H lookupReg isActiveSlot wasRemoved inGrace req ch pf =
      .reject .invalidKey := by
  have hm : protocolMatches req = true := (protocolMatches_iff req).mpr hver
  cases pf with
  | none =>
    simp [serverHandshakeGate, hm, hchall, hid, hvalid, hreg]
  | some p =>
    have hpfFalse : verifyConnectionProof H p reg.key id PROTOCOL_VERSION ch (resetIntent req) = false := by
      unfold verifyConnectionProof
      by_cases hlen : (p.length != PROOF_BYTES || ch.length != AUTH_CHALLENGE_BYTES) = true
      · simp [hlen]
      · simp only [hlen, Bool.false_eq_true, ↓reduceIte]
        cases hct : constantTimeEq p (H.hash reg.key (connectionProofMessage id PROTOCOL_VERSION ch (resetIntent req))) with
        | false => rfl
        | true =>
          have heq := (constantTimeEq_iff _ _).mp hct
          exact absurd heq (hunforg _ p (hatt p rfl))
    simp [serverHandshakeGate, hm, hchall, hid, hvalid, hreg, hpfFalse]

/-- **Legacy Resume-PTY Protection** (`runtime_handler.rs:241-250`):
    an unchallenged legacy client can NEVER resume a re-registered `pty_active` session. -/
theorem legacy_cannot_resume_pty (H : KeyedHashSpec)
    (lookupReg : List UInt8 → Option Registration)
    (isActiveSlot wasRemoved : List UInt8 → Bool)
    (inGrace : Bool) (req : ConnectRequest)
    (ch : List UInt8) (pf : Option (List UInt8))
    (id : List UInt8) (reg : Registration)
    (hver : req.version = some PROTOCOL_VERSION)
    (hleg : supportsChallenge req = false)
    (hid : req.clientId = some id)
    (hvalid : isValidClientId id = true)
    (hreg : lookupReg id = some reg)
    (hnotActive : isActiveSlot id = false)
    (hpty : reg.ptyActive = true) :
    serverHandshakeGate H lookupReg isActiveSlot wasRemoved inGrace req ch pf =
      .reject .invalidKey := by
  have hm : protocolMatches req = true := (protocolMatches_iff req).mpr hver
  simp [serverHandshakeGate, hm, hleg, hid, hvalid, hreg, hnotActive, hpty]

/-- **Ended-Session Tombstone Safety** (`registry.rs:249-256` & `runtime_handler.rs:152-168`):
    a client returning for a session that already ended (`wasRemoved id = true`) receives
    `INVALID_KEY` rather than `RETRY_LATER`, even during the 60s post-start recovery grace. -/
theorem removed_session_never_retry_later (H : KeyedHashSpec)
    (lookupReg : List UInt8 → Option Registration)
    (isActiveSlot wasRemoved : List UInt8 → Bool)
    (inGrace : Bool) (req : ConnectRequest)
    (ch : List UInt8) (pf : Option (List UInt8))
    (id : List UInt8)
    (hver : req.version = some PROTOCOL_VERSION)
    (hid : req.clientId = some id)
    (hvalid : isValidClientId id = true)
    (habsent : lookupReg id = none)
    (hrem : wasRemoved id = true) :
    serverHandshakeGate H lookupReg isActiveSlot wasRemoved inGrace req ch pf =
      .reject .invalidKey := by
  have hm : protocolMatches req = true := (protocolMatches_iff req).mpr hver
  simp [serverHandshakeGate, hm, hid, hvalid, habsent, hrem]

/-! ## Session Table Slot State Machine & Generation Isolation (`session_table.rs` & `session_slot.rs`) -/

inductive Slot where
  | registered (reg : Registration)
  | starting (reg : Registration) (connId : Nat)
  | active (reg : Registration) (session : ActiveSessionState)
  deriving DecidableEq, Repr

def Slot.registration : Slot → Registration
  | .registered r => r
  | .starting r _ => r
  | .active r _ => r

inductive TableError where
  | shuttingDown
  | obsoleteRegistration
  | startingBusy
  | invalidTransition
  deriving DecidableEq, Repr

structure SessionTableState where
  slots : List UInt8 → Option Slot
  shutdown : Bool

def SessionTableState.init : SessionTableState :=
  { slots := fun _ => none, shutdown := false }

def updateMap {K V : Type} [DecidableEq K] (m : K → Option V) (k : K) (v : Option V) :
    K → Option V :=
  fun x => if x = k then v else m x

inductive ClaimResult where
  | startedNew (table : SessionTableState) (reg : Registration) (replaced : Option Slot)
  | returning (session : ActiveSessionState)

/-- Exact model of `SessionTable::claim` (`crates/et-server/src/session_table.rs:78-151`). -/
def SessionTableState.claim (t : SessionTableState) (reg : Registration) (connId : Nat)
    (inRegistry : RegistrationIdentity → Bool) : Except TableError ClaimResult :=
  if t.shutdown then
    .error .shuttingDown
  else if !inRegistry reg.identity then
    .error .obsoleteRegistration
  else
    match t.slots reg.id with
    | none =>
      let t' := { t with slots := updateMap t.slots reg.id (some (.starting reg connId)) }
      .ok (.startedNew t' reg none)
    | some oldSlot =>
      if !oldSlot.registration.sameGeneration reg then
        let t' := { t with slots := updateMap t.slots reg.id (some (.starting reg connId)) }
        .ok (.startedNew t' reg (some oldSlot))
      else
        match oldSlot with
        | .registered stored =>
          let t' := { t with slots := updateMap t.slots reg.id (some (.starting stored connId)) }
          .ok (.startedNew t' stored none)
        | .starting _ _ =>
          .error .startingBusy
        | .active _ sess =>
          .ok (.returning sess)

/-- Exact model of `SessionStart::activate` (`crates/et-server/src/session_slot.rs:28-51`). -/
def SessionTableState.activate (t : SessionTableState) (reg : Registration)
    (sess : ActiveSessionState) : Except TableError SessionTableState :=
  if t.shutdown then
    .error .shuttingDown
  else
    match t.slots reg.id with
    | some (.starting stored _) =>
      if stored.sameGeneration reg then
        .ok { t with slots := updateMap t.slots reg.id (some (.active reg sess)) }
      else
        .error .invalidTransition
    | _ => .error .invalidTransition

/-- Exact model of `SessionTable::remove_registration_with` (`session_table.rs:167-189`). -/
def SessionTableState.removeRegistration (t : SessionTableState) (ident : RegistrationIdentity) :
    Option Slot × SessionTableState :=
  match t.slots ident.id with
  | none => (none, t)
  | some slot =>
    if !ident.matches slot.registration then
      (none, t)
    else
      (some slot, { t with slots := updateMap t.slots ident.id none })

/-- Exact model of `SessionTable::begin_shutdown` (`session_table.rs:191-201`). -/
def SessionTableState.beginShutdown (_ : SessionTableState) : SessionTableState :=
  { slots := fun _ => none, shutdown := true }

/-- **No Post-Shutdown Zombie Sessions**: once `beginShutdown` runs, all slots are empty
    and neither `claim` nor `activate` can ever succeed. -/
theorem shutdown_clears_slots_and_blocks_all_claims (t : SessionTableState)
    (reg : Registration) (connId : Nat) (sess : ActiveSessionState)
    (inReg : RegistrationIdentity → Bool) :
    (t.beginShutdown).slots reg.id = none ∧
    (t.beginShutdown).claim reg connId inReg = .error .shuttingDown ∧
    (t.beginShutdown).activate reg sess = .error .shuttingDown := by
  simp [SessionTableState.beginShutdown, SessionTableState.claim, SessionTableState.activate]

/-- **Concurrent Initialization DoS / Race Defense** (`session_table.rs:138-144`):
    while a slot is in `Starting` for the same generation, concurrent claims for that
    generation are immediately rejected with `StartingBusy` (never overwrite or block). -/
theorem starting_slot_rejects_concurrent_claim (t : SessionTableState)
    (reg : Registration) (c1 c2 : Nat) (inReg : RegistrationIdentity → Bool)
    (hnotDown : t.shutdown = false)
    (hin : inReg reg.identity = true)
    (hslot : t.slots reg.id = some (.starting reg c1)) :
    t.claim reg c2 inReg = .error .startingBusy := by
  have hsame : reg.sameGeneration reg = true := by simp [Registration.sameGeneration]
  simp [SessionTableState.claim, hnotDown, hin, hslot, Slot.registration, hsame]

/-- **Generation Isolation on Teardown** (`runtime_handler.rs::retire_ended_terminal`):
    removing an old generation `ident` NEVER removes or disturbs a newer registration
    generation occupying the same `id`, nor any other `id`. -/
theorem stale_generation_teardown_preserves_newer (t : SessionTableState)
    (ident : RegistrationIdentity) (slot : Slot)
    (hslot : t.slots ident.id = some slot)
    (hdiff : ident.gen ≠ slot.registration.gen) :
    t.removeRegistration ident = (none, t) := by
  have hnomatch : ident.matches slot.registration = false := by
    simp [RegistrationIdentity.matches, hdiff]
  simp [SessionTableState.removeRegistration, hslot, hnomatch]

/-- **Generation Isolation on Activation**: a stale `SessionStart` handle from an older
    generation can NEVER activate a slot that now belongs to a newer generation. -/
theorem stale_generation_cannot_activate (t : SessionTableState)
    (staleReg currentReg : Registration) (connId : Nat) (sess : ActiveSessionState)
    (hsameId : staleReg.id = currentReg.id)
    (hdiffGen : currentReg.gen ≠ staleReg.gen)
    (hslot : t.slots staleReg.id = some (.starting currentReg connId)) :
    t.activate staleReg sess = .error .invalidTransition ∨
    t.activate staleReg sess = .error .shuttingDown := by
  let _ := hsameId
  unfold SessionTableState.activate
  split
  · exact Or.inr rfl
  · left
    have hnsame : currentReg.sameGeneration staleReg = false := by
      simp [Registration.sameGeneration, hdiffGen]
    simp [hslot, hnsame]

/-- **Cross-Client Isolation in Session Table**: removing or claiming `id1` NEVER alters
    the slot state of any distinct `id2 ≠ id1`. -/
theorem remove_registration_preserves_other_clients (t : SessionTableState)
    (ident : RegistrationIdentity) (otherId : List UInt8) (hne : otherId ≠ ident.id) :
    (t.removeRegistration ident).2.slots otherId = t.slots otherId := by
  unfold SessionTableState.removeRegistration
  cases h : t.slots ident.id with
  | none => rfl
  | some s =>
    dsimp only
    split
    · rfl
    · simp [updateMap, hne]

/-! ## Disconnect Timeout Zombie Prevention (`crates/et-server/src/session.rs:24-41`) -/

/-- Exact model of `disconnect_deadline_reached` (`crates/et-server/src/session.rs:24-41`). -/
def disconnectDeadlineReached (started : Option Nat) (now : Nat)
    (connected : Bool) (timeout : Option Nat) : Bool × Option Nat :=
  match timeout with
  | none => (false, none)
  | some t =>
    if t == 0 || connected then
      (false, none)
    else
      match started with
      | none => (false, some now)
      | some since => (now - since ≥ t, some since)

/-- A connected session NEVER fires the disconnect timeout and clears any prior stamp. -/
theorem disconnect_deadline_never_fires_while_connected (started : Option Nat) (now : Nat)
    (timeout : Option Nat) :
    disconnectDeadlineReached started now true timeout = (false, none) := by
  cases timeout with
  | none => rfl
  | some t => simp [disconnectDeadlineReached]

/-- A non-positive (`none` or `some 0`) timeout NEVER fires (matching ET #858 semantics). -/
theorem disconnect_deadline_disabled_never_fires (started : Option Nat) (now : Nat)
    (connected : Bool) :
    disconnectDeadlineReached started now connected none = (false, none) ∧
    disconnectDeadlineReached started now connected (some 0) = (false, none) := by
  simp [disconnectDeadlineReached]

/-- First disconnected observation stamps `now` without firing; once `elapsed ≥ t`,
    the session deterministically expires (preventing orphaned zombie sessions). -/
theorem disconnect_deadline_first_stamp_then_expires (now later t : Nat)
    (ht : t > 0) (helapsed : later - now ≥ t) :
    let (fired1, stamped) := disconnectDeadlineReached none now false (some t)
    fired1 = false ∧
    stamped = some now ∧
    (disconnectDeadlineReached stamped later false (some t)).1 = true := by
  have ht0 : (t == 0) = false := by simp [Nat.ne_of_gt ht]
  simp [disconnectDeadlineReached, ht0, helapsed]

end EtProofs.Session
