# et.blood — Archived Blood 0.0.22 Port of EternalTerminal

> **Status: Archived / Not Adopted.**  
> We built a full-parity ET protocol v6 port in [Blood](https://github.com/anomalyco/blood) (`0.0.22`) to evaluate whether migrating `et.rs` from Rust to Blood would improve runtime performance, CPU efficiency, or maintainability. Based on controlled 3-way (`Rust vs Blood vs C++`) and 2-way (`Rust vs Blood`) interleaved benchmarks documented in [`BENCHMARK.md`](./BENCHMARK.md), **Rust (`et.rs`) remains the production implementation** and this port is archived on a closed PR for reference.

## Workspace Layout

7 workspace crates, 95 tracked files (~52.9k LOC of `.blood` + 3 thin C11 shims):

- `crates/et_sys` — Thin FFI & C11 POSIX/`libsodium.so.23` shim (XSalsa20-Poly1305 & keyed BLAKE2b, `SCM_RIGHTS` fd passing, PTY spawn/resize/reap, socket options, `#947` `POLLNVAL` probe). Zero unverified `std.crypto` / `pkg/tls` usage.
- `crates/et_core` — Pure-Blood ET protocol v6 core: proto2 wire codec for all 52 `fixtures/wire.json` vectors, `CryptoHandler` (24B LE+direction nonce, rekey, auth/reset proofs), framing, `Packet` & `TerminalBuffer`, keep-alive acks, `BackedReader`, `BackedWriter` (`#946`), `OutputInterrupt` (`#930`), `OutputWindow`, and `OutputQueue`.
- `crates/et_cli` — Full CLI flag parser, host/tunnel specs, server/terminal/HTM config and environment wiring.
- `crates/et_htm` — Headless Terminal Multiplexer (`htm` / `htmd`) layout, screen, framing, and transport.
- `crates/et_net` — Connection framing, handshake, local IPC, SOCKS5, X11 (`#935`), and SSH agent forwarding with `session-bind@openssh.com` restriction/recording (`#828`/`#879`/`#881`).
- `crates/et_server` — Multi-client server runtime, router, session registry (including fast-exiting terminal `STARTUP_STATUS` preservation), and X11 authority handling.
- `crates/et_bin` — 5-in-1 multi-call binary (`et`, `etserver`, `etterminal`, `htm`, `htmd`), OpenSSH ControlMaster `PROTOCOL.mux` v4 (`-M`/`-S`/`-O`), `#819` local control socket (`--ctl`/`--ctl-socket`), `ssh -G` / `~/.ssh/config` resolution, login MOTD/Lastlog, and Windows-server bootstrap interop.

## Building & Testing (Linux x86_64)

Requires `blood 0.0.22` and `libsodium` development headers (`libsodium.so.23`):

```sh
cd blood
blood check --all-errors
blood lint
blood test
blood build --release
```
