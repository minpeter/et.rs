# et.rs feature map

One file per user-facing feature. Each names the qa-live rows that prove it.
A proof of a feature covers every sub-feature listed in its file, not just
the most convenient entry point.

| Feature | File | qa-live rows | Unit/integration coverage |
| --- | --- | --- | --- |
| Sessions: connect, `--attach`, reconnect, held forwards | [sessions.md](sessions.md) | S1, S2, S2b, N2a, N2b | `crates/et-server/tests/`, `crates/et/tests/` |
| Port forwarding: `-L`, `-D`, `-r`, Unix sockets | [port-forwarding.md](port-forwarding.md) | S3, S4, S8, S9, N1, N1d | `tunnels_end_to_end`, `crates/et-net/tests/` |
| ssh-agent forwarding | [agent-forwarding.md](agent-forwarding.md) | S5 | agent forwarding tests in `crates/et-server` |
| Server hardening: malformed input | [server-hardening.md](server-hardening.md) | S6, S7 | handshake and InitialPayload validation tests |
| Wire compatibility with upstream and older et.rs | [wire-compat.md](wire-compat.md) | N1b, N1c, plus `check-cpp-wire-vectors.sh` | `crates/et-core/tests/proto_golden.rs`, `golden.rs` |
