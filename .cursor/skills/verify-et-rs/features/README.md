# et.rs feature map

One file per user-facing feature. Each names the qa-live rows that prove it.
A proof of a feature covers every sub-feature listed in its file, not just
the most convenient entry point.

| Feature | File | qa-live rows | Unit/integration coverage |
| --- | --- | --- | --- |
| Sessions: connect, `--attach`, reconnect, held forwards | [sessions.md](sessions.md) | S1, S2, S2b, N2a, N2b | `crates/et-bin/tests/named_session_end.rs`, `reconnect_end_to_end.rs`, `reconnect_outage_end_to_end.rs`, `crates/et-server/tests/forward_replay.rs` |
| Port forwarding: `-L`, `-D`, `-r`, Unix sockets | [port-forwarding.md](port-forwarding.md) | S3, S4, S8, S8b, S9, N1, N1d | `crates/et-bin/tests/tunnels_end_to_end.rs`, `crates/et-net/tests/forward*.rs` |
| ssh-agent forwarding | [agent-forwarding.md](agent-forwarding.md) | S5 | `crates/et-bin/src/agent_forward_tests.rs`, `crates/et-bin/tests/agent_forward_end_to_end.rs` |
| Server hardening: malformed input | [server-hardening.md](server-hardening.md) | S6, S7 | `crates/et-server/tests/runtime_adversarial.rs`, `crates/et-bin/tests/terminal_adversarial.rs` |
| Wire compatibility with upstream and older et.rs | [wire-compat.md](wire-compat.md) | N1b, N1c, N1e, plus `check-cpp-wire-vectors.sh` | `crates/et-core/tests/proto_golden.rs`, `golden.rs` |
