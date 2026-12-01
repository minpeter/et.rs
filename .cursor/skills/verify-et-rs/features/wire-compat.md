# Wire compatibility

et.rs must interoperate with upstream EternalTerminal (C++) and with older
et.rs releases on the same wire.

## Sub-features

- `fixtures/wire.json` byte vectors, checked from Rust by `cargo test` (`proto_golden.rs`, `golden.rs`).
- The same vectors produced by upstream's own C++ protobuf at the ledger tip, and parsed both ways with the pre-feature (et-v7.1.1) protos: `scripts/check-cpp-wire-vectors.sh`.
- Client upgraded first: old etserver + new client/etterminal (N1b).
- Server upgraded first: old client + new etserver/etterminal (N1e).
- Mixed server side: new etserver + old etterminal via `--terminal-path` (N1c).

## How to get to it (user POV)

Upgrade the client before the server (N1b) or the server before the client (N1e), and the session and its forwards still work. N1c covers a server where etserver and etterminal come from different versions.

## Driving it with qa-live

`scripts/check-cpp-wire-vectors.sh` (needs `protoc`, `g++`, `libprotobuf-dev`).
`scripts/qa-live.sh run N1b N1c N1e` downloads the newest GitHub release whose
version differs from the checkout (`gh release download`), or uses `QA_OLD_ET=/path/to/et`.

## Gotchas

- The C++ check fetches protos from GitHub at the ledger's last row and at a8318ca; offline it fails, it does not pass.
- The old binary must be a Linux gnu build for this machine's arch; without `gh` auth and without `QA_OLD_ET` the three rows SKIP, which does not satisfy the gate for wire changes.
- A new wire field needs a new vector in `fixtures/wire.json` and a line in `scripts/wire-vectors/vectors.cc`.
