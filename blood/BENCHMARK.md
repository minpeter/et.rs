# EternalTerminal 3-Way Evaluation: Rust (`et.rs`) vs Blood (`et.blood`) vs C++ (`ET 7.1.1`)

## Verdict: Keep Rust (`et.rs`), Archive Blood Port

We ported EternalTerminal (protocol v6, 5-in-1 multi-call binary) to **Blood 0.0.22** (`blood/`, 7 crates, 95 tracked files, ~52.9k LOC, `libsodium.so.23` FFI, 103/103 unit tests passing) and ran controlled interleaved paired benchmarks against both **`et.rs 0.2.0`** (Rust) and **upstream C++ EternalTerminal `7.1.1` (`1475ffa`)**.

**Result:** For EternalTerminal's latency- and throughput-sensitive multiplexed I/O workload, Blood is **not a win over Rust**:

- **Throughput:** Rust beats Blood by **2.1–2.3×** on encrypted port-forward tunnels (`480 / 505 MiB/s` vs `210 / 242 MiB/s`) and **3.3×** on 64 MiB bulk pipe streaming (`295.6` vs `90.7 MiB/s`). On tunnel DL/UL, Blood trails even upstream C++ (`267 / 301 MiB/s`).
- **CPU efficiency:** Rust uses **43–69% less total CPU** than Blood (`0.379s` vs `0.688s` per 100 MiB tunnel DL; `0.288s` vs `0.921s` on 64 MiB bulk pipe) and **0.00% idle CPU** (vs Blood `1.33%`, C++ `3.00%`).
- **Latency & reconnect:** Rust reconnects **2.2× faster** on TCP RST (`27.7 ms` vs `59.5 ms`), boots PTY sessions **6.0× faster** (`580 ms` vs `3,594 ms`), and reuses warm SSH ControlMaster sockets **4.2× faster** (`46 ms` vs `152 ms`).
- **Correctness & platform coverage:** Blood still exhibits a **0/6 trailing-byte truncation race** on 32 MiB Bulk PTY (`25–30 MiB` received before EOF) and is **Linux-only** (POSIX + `libsodium.so.23` FFI), whereas `et.rs` supports **Linux, macOS, and Windows** natively (ConPTY/Win32/named pipes) and ships with Lean 4 formal protocol proofs.
- **Where Blood wins:** Static binary size (`2.17 MiB` vs Rust `5.46 MiB` vs C++ `16.41 MiB`) and peak/idle RAM (`20.4 / 13.7 MiB` vs Rust `30.4 / 18.4 MiB` vs C++ `170.1 / 36.7 MiB`). Since Rust is already 82% lighter than C++ (`30.4 MiB` vs `170.1 MiB`), the remaining 10 MiB RAM / 3.3 MiB binary delta does not justify a 2× throughput/CPU regression and loss of cross-platform support.

---

## 1. 3-Way Simultaneous Benchmark (6-Permutation Balanced Interleave)

- **Host:** AMD Threadripper PRO 3945WX (24 vCPU), Linux `7.0.0`, x86_64
- **Targets:**
  - **Rust (`et.rs 0.2.0`):** `34bf119`, stripped single 5-in-1 binary (`5.46 MiB`, 3 `.so`)
  - **Blood (`et.blood 0.2.0` R2):** `0cbd706`, stripped single 5-in-1 binary (`2.17 MiB`, 3 `.so`, `libsodium.so.23` FFI)
  - **C++ (`ET 7.1.1` upstream):** `1475ffa`, stripped 6 binaries (`10.43 MiB` core / `16.41 MiB` total, 16 `.so`)
- **Schedule:** Isolated loopback `sshd` + per-target `etserver`, warmup discarded, all `3! = 6` target orderings executed once per scenario (every target runs 1st/2nd/3rd twice; every pair is 3:3 balanced).
- **Host loadavg (1-min):** Start `30.25` · Handshake `31.2–37.5` · Bulk Pipe `22.6–50.8` · Bulk PTY `18.8–27.6` · Tunnel `24.3–25.6` · End `32.04`.

| Metric (`p50 (p95)`) | Rust (`et.rs 0.2.0`) | Blood (`et.blood` R2) | C++ (`ET 7.1.1`) | Winner (paired vs C++) |
| --- | ---: | ---: | ---: | --- |
| Binary size (core / total) | 5.46 MiB (3 `.so`) | **2.17 MiB** (3 `.so`) | 10.43 / 16.41 MiB (16 `.so`) | Blood (`-87%`) |
| Cold startup `--version` (30R) | **3.44 (16.2) ms** | 3.68 (11.4) ms | 10.04 (28.2) ms | Rust (`3.0×`) |
| Handshake · Pipe Cold (6R) | 213 (308) ms | **212 (251) ms** | 381 (669) ms | Blood (`1.9×`) |
| Handshake · PTY Cold (6R) | **580 (1,009) ms** | 3,594 (5,259) ms | 595 (828) ms | Rust (`≈ C++`, `6.0×` vs Blood) |
| Bulk Pipe `-T` 64 MiB (6R) | **295.6 (450.8) MiB/s** | 90.7 (124.2) MiB/s | 3.11 (3.40) MiB/s | Rust (`95.3×` vs C++, `3.3×` vs Blood) |
| Bulk Pipe 64 MiB CPU (`et+srv`) | **0.288 (0.386) s** | 0.921 (1.043) s | 1.977 (2.454) s | Rust (`-85%` vs C++, `-69%` vs Blood) |
| Bulk PTY 32 MiB (6R) | **26.2 (42.8) MiB/s** | **FAIL (0/6 truncated at 25–30M)** | 4.77 (4.95) MiB/s | Rust (`5.45×`) |
| Tunnel Download 128 MiB (6R) | **480.3 (527.6) MiB/s** | 210.1 (235.9) MiB/s | 266.7 (283.4) MiB/s | Rust (`1.87×` vs C++, `2.30×` vs Blood) |
| Tunnel Upload 128 MiB (6R) | **505.1 (566.9) MiB/s** | 242.0 (267.6) MiB/s | 301.2 (315.8) MiB/s | Rust (`1.66×` vs C++, `2.10×` vs Blood) |
| Tunnel DL CPU / 100 MiB | **0.379 (0.396) s** | 0.688 (0.699) s | 0.672 (0.697) s | Rust (`-45%` vs C++, `-43%` vs Blood) |
| Peak `VmHWM` (128M DL, 3-proc sum) | 30.43 MiB | **20.36 MiB** | 170.05 MiB | Blood (`-88%`) |
| Idle `VmRSS` (3-proc sum, idle CPU) | 18.43 MiB (**0.00%**) | **13.73 MiB** (1.33%) | 36.71 MiB (3.00%) | Blood RAM / Rust CPU |
| Keystroke RTT (240 samples) | **2.89 (11.39) ms** | 3.38 (13.35) ms | 3.07 (16.37) ms | Rust `#1` |
| Reconnect · TCP RST (6R) | **27.7 (29.8) ms** | 59.5 (69.4) ms | 203.9 (206.6) ms | Rust (`7.4×` vs C++, `2.2×` vs Blood) |
| Reconnect · Blackhole `-k 2` (6R) | **4,014 (4,033) ms** | 4,063 (4,113) ms | 5,604 (6,036) ms | Rust (`-28%`) |

---

## 2. 2-Way Lower-Load ABBA Addendum (`Rust` vs `Blood`)

Measured separately in an ABBA paired schedule at lower host load (`load1 19.4 → 26.4`, confirming the same ratios hold under lighter contention):

| Metric (`p50 (p95)`) | Rust (`et.rs 0.2.0`) | Blood (`et.blood` R2) | Paired Ratio (`Blood / Rust`) |
| --- | ---: | ---: | ---: |
| Handshake · Pipe Cold (6R) | **154.1 (225.3) ms** | 182.2 (263.5) ms (5/6; 1 timeout) | `1.22×` slower |
| Handshake · POSIX No-Probe Pipe (6R) | **130.9 (198.2) ms** | 173.9 (474.3) ms | `1.27×` slower |
| Handshake · Warm ControlMaster Pipe (6R) | **46.0 (61.9) ms** | 152.1 (367.4) ms | `4.16×` slower |
| Handshake · PTY Cold (6R) | **336.1 (466.4) ms** | 2,449.0 (4,660.2) ms | `7.58×` slower |
| Bulk Pipe `-T` 64 MiB (6R) | **240.6 (358.2) MiB/s** | 108.0 (122.9) MiB/s | `0.48×` (`2.10×` slower) |
| Bulk Pipe 64 MiB CPU (`et+srv`) | **0.373 (0.507) s** | 1.025 (1.131) s | `2.73×` more CPU |
| Tunnel Download 128 MiB (6R) | **559.4 (573.9) MiB/s** | 281.6 (321.5) MiB/s | `0.54×` (`1.86×` slower) |
| Tunnel Upload 128 MiB (6R) | **547.2 (598.9) MiB/s** | 274.1 (324.0) MiB/s | `0.51×` (`1.96×` slower) |
| Tunnel DL CPU / 100 MiB | **0.348 (0.383) s** | 0.598 (0.672) s | `1.63×` more CPU |
| Keystroke RTT (200 samples) | 2.88 (**9.90**) ms | **1.69** (13.45) ms | Blood lower p50 / Rust lower p95 |
| Reconnect · TCP RST (6R) | **32.3 (47.0) ms** | 75.5 (81.8) ms | `1.93×` slower |
| Client syscalls (`strace -f -c`, 32M Pipe) | **2,115** (`541 write`) | 4,049 (`1,759 write`, `1,044 read`, `226 EAGAIN`) | `1.91×` more syscalls |
