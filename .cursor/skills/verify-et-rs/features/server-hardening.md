# Server hardening

The root etserver faces the network: malformed handshakes or payloads must be
rejected without crashing it or blocking other users.

## Sub-features

- Handshake framing: negative and huge length prefixes, random bytes, 50 concurrent huge-prefix connections.
- InitialPayload validation: a reverse tunnel with neither a source nor an environment variable is rejected with the upstream error text "A forward needs a source or an environment variable".
- After either, the next real session works.

## How to get to it (user POV)

Not a user flow; it is what keeps every user's sessions up when someone sends garbage to port 2022.

## Driving it with qa-live

`scripts/qa-live.sh run S6 S7`. S6 runs `fuzz_handshake.py PORT`. S7 builds
`scripts/qa-live/malformed_reverse.rs` against the workspace crates into
`target/qa-live-tools/`, bootstraps a real `etterminal` over ssh, completes
the client handshake with `et_net::handshake::client_handshake`, sends the
malformed InitialPayload, and checks the error. Both then run a normal session.

## Gotchas

- S7 builds from the repo directory so `rust-toolchain.toml` picks the compiler; the box may have no default rustup toolchain.
- S7 compiles against the current crates; an API change in `et_net::handshake` or `Connection` breaks the tool build (reported as S7 FAIL with `logs/s7-build.log`). Update the tool, do not drop the row.
