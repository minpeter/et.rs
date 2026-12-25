import EtProofs.Framing
import EtProofs.Crypto
import EtProofs.Recovery
import EtProofs.Session
import EtProofs.Multiplexing

/-!
# ET v6 Formal Verification Axiom Audit

Prints the exact Lean axioms depended upon by every exported main theorem across all
verification modules (`Framing`, `Crypto`, `Recovery`, `Session`, `Multiplexing`).

Expected output for EVERY theorem: ONLY a subset of the three standard Lean axioms
(`propext`, `Classical.choice`, `Quot.sound`) — ZERO unproved placeholders, ZERO custom
postulates, and ZERO compiler-trusted reduction (`Lean.ofReduceBool` / `Lean.trustCompiler`).
-/

-- 1. Wire Framing, Packet Serialization, & Header Disjointness
#print axioms EtProofs.Framing.decodeBeU32Frame_frameBeU32
#print axioms EtProofs.Framing.frameBeU32_prefix_free
#print axioms EtProofs.Framing.decodeBeU32Stream_encodeBeU32Stream
#print axioms EtProofs.Framing.decodeNativeI64Frame_frameNativeI64
#print axioms EtProofs.Framing.frameNativeI64_prefix_free
#print axioms EtProofs.Framing.parseNativeI64Len_rejects_negative
#print axioms EtProofs.Framing.parseNativeI64Len_rejects_tooLarge
#print axioms EtProofs.Framing.Packet.fromSerialized_serialize
#print axioms EtProofs.Framing.decodeEncryptedFrame_roundtrip
#print axioms EtProofs.Framing.decodeEncryptedFrame_rejects_unencrypted
#print axioms EtProofs.Framing.decodeEncryptedFrame_rejects_tooSmall
#print axioms EtProofs.Framing.header_types_disjoint
#print axioms EtProofs.Framing.etPacketTypeToByte_injective
#print axioms EtProofs.Framing.terminalPacketTypeToByte_injective
#print axioms EtProofs.Framing.decodeAck_encodeAck
#print axioms EtProofs.Framing.decodeTerminalBuffer_encodeTerminalBuffer

-- 2. CryptoHandler Nonce Schedule, Rekeying, & Passkey / Proof Binding
#print axioms EtProofs.Crypto.leVal_bumpList
#print axioms EtProofs.Crypto.nonce_unique_same_dir
#print axioms EtProofs.Crypto.nonce_bidirectional_disjoint
#print axioms EtProofs.Crypto.nonce_bidirectional_wrap_collision
#print axioms EtProofs.Crypto.nonce_direction_byte_preserved
#print axioms EtProofs.Crypto.CryptoHandlerState.decrypt_after_encrypt_sync
#print axioms EtProofs.Crypto.CryptoHandlerState.decrypt_failure_preserves_state
#print axioms EtProofs.Crypto.CryptoHandlerState.rekey_matches_fresh_peer
#print axioms EtProofs.Crypto.CryptoHandlerState.rekey_distinct_salts_distinct_keys
#print axioms EtProofs.Crypto.constantTimeEq_iff
#print axioms EtProofs.Crypto.passkeyToKey_injective
#print axioms EtProofs.Crypto.parseIdPasskey_roundtrip
#print axioms EtProofs.Crypto.connectionProofMessage_injective
#print axioms EtProofs.Crypto.resetDecisionMessage_injective_valid_id
#print axioms EtProofs.Crypto.proof_domains_disjoint

-- 3. BackedReader / BackedWriter & Reconnect State Machine
#print axioms EtProofs.Recovery.recovery_proto_cap_covers_worst_case
#print axioms EtProofs.Recovery.WriterInv.writePacket
#print axioms EtProofs.Recovery.BackedWriterState.recover_ahead
#print axioms EtProofs.Recovery.BackedWriterState.recover_too_far_behind
#print axioms EtProofs.Recovery.BackedWriterState.recover_exact_slice
#print axioms EtProofs.Recovery.BackedWriterState.acknowledge_preserves_recovery_coverage
#print axioms EtProofs.Recovery.decodeCatchupList_expected_drop
#print axioms EtProofs.Recovery.ChannelInv.step
#print axioms EtProofs.Recovery.trace_exact_once_ordered_delivery
#print axioms EtProofs.Recovery.reconnect_complete_when_gap_fits
#print axioms EtProofs.Recovery.reconnect_safe_failure_on_overflow
#print axioms EtProofs.Recovery.step_sequences_monotone

-- 4. Connection & Session State Machine Safety
#print axioms EtProofs.Session.protocolMatches_iff
#print axioms EtProofs.Session.reattach_refuses_unchallenged_success
#print axioms EtProofs.Session.single_flight_recover_exclusion
#print axioms EtProofs.Session.torn_down_blocks_begin_recover
#print axioms EtProofs.Session.torn_down_blocks_complete_recover
#print axioms EtProofs.Session.shutdown_prevents_future_recover
#print axioms EtProofs.Session.retire_if_unreachable_prevents_future_recover
#print axioms EtProofs.Session.retire_never_kills_connected_or_recovering
#print axioms EtProofs.Session.unauthenticated_cannot_hijack_session
#print axioms EtProofs.Session.handshake_rejects_mismatched_version
#print axioms EtProofs.Session.challenge_unauthenticated_always_rejected
#print axioms EtProofs.Session.legacy_cannot_resume_pty
#print axioms EtProofs.Session.removed_session_never_retry_later
#print axioms EtProofs.Session.shutdown_clears_slots_and_blocks_all_claims
#print axioms EtProofs.Session.starting_slot_rejects_concurrent_claim
#print axioms EtProofs.Session.stale_generation_teardown_preserves_newer
#print axioms EtProofs.Session.stale_generation_cannot_activate
#print axioms EtProofs.Session.remove_registration_preserves_other_clients
#print axioms EtProofs.Session.disconnect_deadline_never_fires_while_connected
#print axioms EtProofs.Session.disconnect_deadline_first_stamp_then_expires

-- 5. Multiplexing: Tunnel & X11 Channel Isolation
#print axioms EtProofs.Multiplexing.validateX11Request_rejects_noShell
#print axioms EtProofs.Multiplexing.validateX11Request_rejects_bad_cookie_len
#print axioms EtProofs.Multiplexing.validateX11Request_rejects_bad_screen
#print axioms EtProofs.Multiplexing.x11_rewrite_no_early_release
#print axioms EtProofs.Multiplexing.x11_rewrite_rejects_wrong_cookie
#print axioms EtProofs.Multiplexing.x11_rewrite_rejects_expired
#print axioms EtProofs.Multiplexing.x11_rewrite_substitutes_cookie_only
#print axioms EtProofs.Multiplexing.decodeWindow_bounded
#print axioms EtProofs.Multiplexing.receiveData_isolates_other_channels
#print axioms EtProofs.Multiplexing.source_and_destination_maps_disjoint
#print axioms EtProofs.Multiplexing.close_tunnel_preserves_siblings
#print axioms EtProofs.Multiplexing.half_close_preserves_read_and_siblings
#print axioms EtProofs.Multiplexing.normal_data_delivers_only_to_target
#print axioms EtProofs.Multiplexing.openDestination_fresh_and_preserves_existing
