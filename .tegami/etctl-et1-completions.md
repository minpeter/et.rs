---
packages:
  et:
    type: minor
---

### Add `etctl` control CLI role, `et1` Remote-SSH wrappers, and shell completions

Brings `et.rs` up to parity with upstream EternalTerminal's user-facing tooling (`#820`, `#858`, `#876`, `#895`, `#925`, `#929`, `#931`, and `#718`) while keeping `PROTOCOL_VERSION = 6` and `#![forbid(unsafe_code)]`:

- **`etctl` busybox role (`etctl` symlink / `et etctl`, Unix):** Full control CLI for backgrounded `et --ctl` sessions (`open`, `kill`, `run`, `read`, `expect`, `write`, `writeln --secret`, `key`, `wait`, `resize`, `sniff`, `observe`, `attach`, `sessions`, `info`, `gc`). Includes linear-time OSC 133 prompt-mark parsing (`#895`), framing auto-detection and caching (`~/.et/control/<name>.framing`), slow-start detection and continuation-prompt recovery guard (`#931`), and OpenSSH time-string parsing (`30m`, `6h`, `2d`, `1w`, etc.) for `etctl gc --idle` (`#929`).
- **`et1` / `et1.cmd` Remote-SSH wrappers (`#858`, `#876`, `#925`):** Packaged in Unix release tarballs, Homebrew, and AUR (`et1`), and Windows release zips (`et1.cmd`), forwarding `--close-on-hangup --disconnect-timeout=10080` for VS Code and Cursor Remote-SSH.
- **Shell completions (`#718`):** Bundled `completions/et-completion.bash` and `completions/et-completion.zsh` updated for v7.1+ `et` flags, `et1`, and `etctl` (installed automatically by Homebrew and AUR).
