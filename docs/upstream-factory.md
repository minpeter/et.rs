# Upstream factory

et.rs is a **Rust rewrite** of [MisterTea/EternalTerminal](https://github.com/MisterTea/EternalTerminal).
It is **not** a git fork and **not** an OpenUsage-style git-merge factory.
Never add a C++ merge remote, subtree, or vendor checkout of
MisterTea/EternalTerminal.

This is a hybrid of three real rewrite factories — not a fourth invention:

| Pattern | What we take |
| --- | --- |
| **uutils/coreutils** | Pin the original and run its suite as the oracle. Here that is [`fixtures/wire.json`](../fixtures/wire.json) plus `cargo test --workspace`. |
| **rustls BoGo** | Fixtures and interop are the contract. We never merge the other language tree. |
| **Linux-stable** | Every upstream default-branch commit after a baseline is **classified** (`skip` / `backlog` / `porting` / `ported`). Unclassified = drift. |

## Machine files

| File | Role |
| --- | --- |
| [`.github/upstream-pin.yml`](../.github/upstream-pin.yml) | Last reviewed release tag/SHA, default-branch **name**, protocol versions, last classified tip. **Pin ≠ ported.** |
| [`.github/upstream-ledger.yml`](../.github/upstream-ledger.yml) | Every ET `master` commit after baseline `et-v7.1.1` / `a8318ca4598756ca3c5f4711cce12a65faeff57d`. Rows before the baseline stay as classification history. |
| [`docs/upstream-pin.md`](upstream-pin.md) | Human record of the pin, implemented behavior, intentional differences, and remaining gaps. |

## Release

[`release.yml`](../.github/workflows/release.yml) runs on push to `main` and
opens a Version Packages PR from pending `.tegami/*.md` entries with package
frontmatter, for example `packages: { et: { type: patch } }`. The crate
`CHANGELOG.md` is generated output, not a version request. Merges by the Cursor GitHub App do not enqueue Actions; a
`minpeter`-path push to `main` is required to kick tegami.

## Shape

1. **Watch** — weekly Monday 09:30 KST (`30 0 * * 1` UTC) via
   [`.github/workflows/upstream-watch.yml`](../.github/workflows/upstream-watch.yml)
   and [`scripts/check-upstream-ledger.py`](../scripts/check-upstream-ledger.py)
   (`gh` + `python3` stdlib). The job:
   1. Compares ET’s latest release tag/SHA and default-branch **name** to the pin.
   2. Calls `gh api repos/MisterTea/EternalTerminal/compare/{baseline}...{master}`
      (paginated). Every commit SHA in that compare **must** appear in the
      ledger. Missing SHA = fail; the SHAs are listed in the step summary.
   3. Classified-but-unported (`status: backlog` and kind `security` /
      `protocol`) is visibility only — listed in the summary, does **not**
      fail CI.
   4. On unclassified drift, opens or updates a single issue titled
      `upstream: unclassified ET master commits` (reuse if open). Needs
      `issues: write`. Actions never auto-push ledger edits; a factory agent
      classifies in a PR.
2. **Classify** — for each new `master` commit, add a ledger row in a PR.
   Bumping the pin tip to the last classified SHA is bookkeeping, not a port.
3. **Port** (later PRs) — reimplement in Rust, one upstream change per PR,
   following [Port procedure](#port-procedure). Do not bump
   `PROTOCOL_VERSION` unless the port is the coordinated wire change.

## Port procedure

Each upstream port runs these steps in order. The skills are the pstack
`blast-radius` and `tdd` skills and the repo's own
[`verify-et-rs`](../.cursor/skills/verify-et-rs/SKILL.md) verification skill.
Record the result of each step in the PR body.

1. **Mark it.** Set the ledger row to `status: porting`.
2. **Blast radius, before editing** (`blast-radius`). Read the upstream
   commit and its PR, then answer what the Rust change will break somewhere
   grep does not show: bytes another implementation reads (`fixtures/wire.json`,
   C++ etserver/etterminal, older et.rs peers), the router protocol, socket
   ownership and permissions, CLI flags and config keys, Windows. Name the one
   fact the port is safe because of and prove it by running code (level 4 on
   the skill's ladder: a script or test that calls the real code and fails
   loud). If it cannot be proven, write "unproven" and say why. List risks with
   `file:line`, what was cleared, and the check to run before merge.
3. **Failing regression test first** (`tdd`). Encode the upstream behavior as
   the narrowest test that fails on `main`: a `fixtures/wire.json` vector plus
   a `proto_golden.rs` assertion for wire changes, an integration test in the
   affected crate for behavior. Run it and confirm it fails for the intended
   reason before touching production code. If a failing test is impractical,
   use the closest executable check (for example a `scripts/qa-live.sh` row)
   and say why. Never weaken an existing assertion to land a port.
4. **Port.** The smallest Rust change that makes the test pass while keeping
   the [conflict policy](#conflict-policy) rows. Rerun the test.
5. **Gate** (`verify-et-rs`). Run the skill's gate in order: `cargo fmt --all
   --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace`, `scripts/check-cpp-wire-vectors.sh`,
   `python3 scripts/check-upstream-ledger.py --self-test` and without flags,
   `bash scripts/test-release-package.sh "$PWD/target/debug/et"` (after
   `cargo build -p et`), and `scripts/qa-live.sh run` on a Linux release
   build. Paste `summary.md` from the QA evidence into the PR. A wire or
   router change must pass the C++ vector check and the N1b, N1c and N1e
   cross-version rows, not SKIP them. Add a feature-map entry or qa-live row
   when the port adds a user-facing behavior.
6. **Close it.** Set the ledger row to `ported` (or keep `porting` with the
   remaining behavior in the note), add a `.tegami/*.md` changeset for user-
   visible changes, and update [`docs/upstream-pin.md`](upstream-pin.md).

## Ledger schema

Each commit after baseline (boring YAML, parsed without PyYAML):

| Field | Values |
| --- | --- |
| `sha` | full 40-char hex |
| `date` | `YYYY-MM-DD` |
| `kind` | `security` \| `protocol` \| `product` \| `ci` \| `docs` \| `other` |
| `status` | `skip` \| `backlog` \| `porting` \| `ported` |
| `note` | short reason |
| `et_pr` | optional upstream PR number |

Use `skip` only when the note explains an existing equivalent implementation,
an inapplicable C++/build change, or an intentional product-policy difference.
"Product only" or "not wire" does not explain why a missing runtime behavior
is safe to skip. Record an applicable missing behavior as `backlog`, and work
under implementation as `porting`; mark it `ported` only after implementation
and verification. A partially ported commit must name its remaining behavior
in the note rather than imply full parity. The security/protocol watch summary
is not a complete list of runtime or CLI gaps; review product rows before release.

## Conflict policy

| Area | Winner |
| --- | --- |
| Protocol, wire bytes, auth, security | **Upstream** |
| Language / memory safety (`#![forbid(unsafe_code)]`) | **et.rs** |
| Native Windows server (ConPTY, no WSL) | **et.rs** |
| Telemetry | **et.rs** (`--telemetry` accepted, ignored) |
| Busybox role dispatch (`argv[0]` → `et` / `etserver` / `etterminal` / `htm` / `htmd`) | **et.rs** |
| Drop-in names (`et`, `etserver`) | **et.rs** |

When a port would break an et.rs-kept row, keep the et.rs behavior and adapt
the upstream idea around it (for example: same handshake bytes, ConPTY instead
of a POSIX pty on Windows).
