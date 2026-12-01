---
name: verify-et-rs
description: Verify et.rs (Rust Eternal Terminal) end to end before a merge or after an upstream port. Runs the merge gate (fmt, clippy -D warnings, parallel workspace tests, wire.json + upstream C++ protobuf vectors, upstream ledger, release package) and drives a release build of et/etserver/etterminal through real sshd on Linux with scripts/qa-live.sh. Use when a change touches the CLI, sessions, tunnels, agent forwarding, the router, or wire bytes, or when asked to prove et.rs works.
---

# verify-et-rs

et.rs ships one busybox binary, `et`, that also runs as `etserver` and
`etterminal` (argv[0] dispatch). Users touch three things: the `et` client CLI
(an interactive shell or `--command`, plus `-L`, `-D`, `-r`, `--forward-ssh-agent`,
`--name`/`--attach`), the root `etserver` daemon, and the `etterminal` that
ssh starts on the server. Proof means the release binary, real sshd, a real
root etserver, and the client used the way a user does. Unit tests alone are
not proof. The feature map is in [`features/`](features/README.md).

## The gate (run in this order; stop at the first failure)

| # | Step | Command | Pass |
| --- | --- | --- | --- |
| 1 | Format | `cargo fmt --all --check` | no output |
| 2 | Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| 3 | Tests (parallel, as developers run them) | `cargo test --workspace` | `0 failed` in every binary. CI runs `-- --test-threads=1`; both must pass |
| 4 | Wire vectors (Rust) | part of step 3: `crates/et-core/tests/proto_golden.rs`, `golden.rs` read `fixtures/wire.json` | ok |
| 5 | Wire vectors (upstream C++) | `scripts/check-cpp-wire-vectors.sh` | `check-cpp-wire-vectors: OK` |
| 6 | Upstream ledger | `python3 scripts/check-upstream-ledger.py --self-test && python3 scripts/check-upstream-ledger.py` (needs `gh` auth; read-only without `--file-issue`) | exit 0; no unclassified SHA |
| 7 | Release package | `cargo build -p et && bash scripts/test-release-package.sh "$PWD/target/debug/et"` | exit 0 |
| 8 | Live QA (release build) | `scripts/qa-live.sh run` | every row PASS; SKIP only with a stated reason |

Steps 1-3 and 7 are what CI (`.github/workflows/ci.yml`) enforces on every
PR. Step 6 runs in `.github/workflows/upstream-watch.yml` on its weekday
schedule, on `workflow_dispatch`, and on PRs that change the ledger, the pin,
the script, or that workflow. Steps 5 and 8 are not in CI. The
gate is not met until all eight ran on the change.
A change that touches `fixtures/wire.json`, `crates/et-core/src/proto*`, the
router, or the handshake must pass step 5 and the N1b, N1c and N1e
cross-version rows of step 8, not SKIP them.

## Launch

`scripts/qa-live.sh run` does the whole launch from nothing, each run on fresh
state:

1. `cargo build --release -p et` (skip with `QA_SKIP_BUILD=1` to reuse
   `target/release/et`), copied to a scratch dir with `etserver`/`etterminal`
   symlinks.
2. Fresh ed25519 host and user keys, and a user-mode sshd on a free
   127.0.0.1 port (`UsePAM no`, `SetEnv PATH=<scratch>/bin:...` so ssh finds
   the scratch `etterminal`).
3. A root etserver via `sudo -n` on a free 127.0.0.1 port, with
   `--cfgfile` pointed at an empty file, router socket in `/run/et-qa-live-<pid>/`.
   The router directory must be root-owned; a `/tmp` or `/workspace` path
   is refused as "router directory is not secure".
4. Ready means usable: the router socket exists, the port listens, and a
   first `et -T --command 'echo DOCTOR-OK' qa` session prints `DOCTOR-OK`.
   The log line is `instance ready: sshd :P, etserver :P (...)`.

Run only some checks with `scripts/qa-live.sh run S3 N2a`; setup always runs.
An unknown check name exits 2 before anything starts, so a typo cannot pass silently.
Run it in the background with a log for long sessions:
`nohup scripts/qa-live.sh run > /tmp/qa-live.log 2>&1 &` (about 2 minutes;
N2b alone waits 33 s).

Requirements: Linux, passwordless `sudo`, `/usr/sbin/sshd`, `ssh`,
`ssh-keygen`, `ssh-agent`, `python3`, `curl`, `ss`, `timeout`, `cargo`; `gh` (or
`QA_OLD_ET`) for cross-version rows, and for S8b (or `QA_PRE934_ET`, et 0.0.47); a
supplementary group for S8 and S8b.
For step 5: `protoc`, `g++`, `pkg-config` and `libprotobuf-dev`.

## Doctor

`scripts/qa-live.sh doctor` is read-only: platform, sudo, every live-QA
tool, warnings for the rows that will SKIP, and warnings when the C++ vector
step's tools (`protoc`, `g++`, `pkg-config`) are missing. Run it first, and whenever a run fails
in setup. Per instance, the script runs `DOCTOR-OK` before any check and
aborts with `LAUNCH FAIL` if that session does not work.

Never point the QA at a system etserver. The script only uses ports it picked
itself; check with `ss -ltnp` if in doubt. On the factory box a production
etserver listens on the tailscale address port 2022: leave it alone.

## Drive

The client is always invoked as
`et -F <scratch>/sshd/ssh_config --port <EP> --serverfifo <run>/router.sock --logdir <scratch>/logs ... qa`.
Helpers in `scripts/qa-live/` (the Python ones are executable; the script calls all of them):

| Helper | Invocation | What it does |
| --- | --- | --- |
| `pty_session.py` | `pty_session.py attach ET...` / `pty_session.py reset PORT ET...` | Interactive shell in a PTY: `--name`, SIGKILL, `--attach`, check an exported variable survived; or `sudo ss -K` the client's TCP socket and check the shell survived |
| `dest_http.py` | `dest_http.py PORT` | TCP destination; logs `accept conn#N`, answers `dest-conn-N` |
| `peer_socket.py` | `peer_socket.py PATH` | Unix listener answering with SO_PEERCRED and the peer's cmdline |
| `group_socket.py` | `sudo group_socket.py PATH GROUP` | root:GROUP 0660 Unix listener (`group-socket!`) |
| `fuzz_handshake.py` | `fuzz_handshake.py PORT` | Negative/huge length prefixes, random bytes, 50 concurrent huge-prefix connections |
| `malformed_reverse.rs` | built by S7 into `target/qa-live-tools/` | Real ssh bootstrap + handshake, then an InitialPayload whose reverse tunnel has no source and no env var |

Rows (see the feature files for the user path behind each):

| Row | Feature | Checks |
| --- | --- | --- |
| S1 | sessions | `-T --command` runs as the login user |
| S2 | sessions | `--name` + client SIGKILL + `--attach` keeps shell state |
| S2b | sessions | `ss -K` on the client TCP socket; same shell continues |
| S3 | forwarding | `-L port:host:port` |
| S4 | forwarding | `-D` SOCKS5 |
| S5 | agent | `--forward-ssh-agent`: socket 0600 owned by user, dir 0700, key listed |
| S6 | hardening | handshake fuzz; etserver still serves |
| S7 | hardening | malformed reverse tunnel gets "A forward needs a source or an environment variable"; next session works |
| S8 | forwarding | `-L` to a root:group 0660 socket via a supplementary group (on Linux the #934 login-session path) |
| S8b | forwarding | same socket with a pre-#934 etterminal (et@0.0.47): etserver's root helper opens it as the user and must keep the supplementary groups (#924); the peer is the helper, not the etterminal |
| S9 | forwarding | `-r /path.sock:PORT` socket is 0600, owner works, `nobody` refused |
| N1 | forwarding | Unix `-L` is opened by the login session's `et terminal --session-child` (uid = user) |
| N1d | forwarding | `-L` to a missing socket: curl rc 52, client and other forwards alive |
| N2a | sessions | `-r` connection accepted while the client is SIGSTOPped and its socket reset is delivered after resume |
| N2b | sessions | same, stopped 33 s: held forward expires (rc 52), no stray destination connection, a new forward works |
| N1b | compat | old etserver (previous release) + new client/etterminal |
| N1c | compat | new etserver + old etterminal (`--terminal-path`) |
| N1e | compat | old client + new etserver/etterminal (`--command` and `-L`) |

## Evidence

Everything lands in `QA_EVIDENCE` (default `/tmp/et-qa-evidence/<UTC stamp>-<pid>/`):
`summary.md` (the table you paste into the PR), `run.log`, `version.txt`
(and `old-version.txt`), `logs/` (client logs, sshd, helper listeners, curl
bodies, fuzz cases), `etserver-logs/`. The script exits non-zero when any
row FAILs. A row's detail string is the observed state (modes, peer cmdline,
curl exit codes, accept counts), not just "ok".

Proof standards: drive the real binary through ssh and the root etserver,
never internal setters. Observe side effects (socket modes, peer
credentials, destination accept counts) alongside client output. If you add
a row, assert what a user observes and keep the failure detail.

## Cleanup

The script's EXIT trap kills only PIDs it started (sudo for its root
listeners and its etservers, by their pidfiles), stops its ssh-agent and
sshd, removes `/run/et-qa-live-<pid>*` and the scratch dir (`QA_KEEP=1`
keeps the scratch dir), and copies logs into the evidence dir first. The
evidence dir survives. If a run was killed with SIGKILL, find leftovers with
`pgrep -af et-qa-live` and kill those PIDs only; never `pkill et`.

## Helpers

- `scripts/qa-live.sh doctor|run [ROW...]`
- `scripts/check-cpp-wire-vectors.sh` (`UPSTREAM_REF=<sha>` to test another upstream commit)
- `scripts/test-release-package.sh <et binary>`
- `python3 scripts/check-upstream-ledger.py [--self-test]` (never `--file-issue` from a local run: it files a GitHub issue)

Keep this skill honest when commands, flags, or rows change: the pstack
plugin's `maintain-verification-skill` skill (run it as
`/maintain-verification-skill`) re-checks this file and the feature map
against the code.
