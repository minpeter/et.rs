# Sessions

A user runs `et host` and gets a shell that survives network loss, client
restarts (with `--name`/`--attach`), and TCP resets.

## Sub-features

- Interactive shell (PTY) and `-T --command` (no PTY, exit status, stdio).
- Named sessions: `--name NAME`, then `--attach NAME` from a new client process (no ssh bootstrap).
- Transparent reconnect after the TCP connection dies (`ss -K`, Wi-Fi drop, laptop sleep).
- Reverse-forward connections that arrive while the client is away are held and delivered on reattach, up to the 30 s hold limit.

## How to get to it (user POV)

`et host`, type in the shell. For a session you can come back to, start it with `et --name NAME host`, kill the terminal, then `et --attach NAME`.
Drop the network; the shell keeps going when it returns.

## Driving it with qa-live

`scripts/qa-live.sh run S1 S2 S2b N2a N2b`.
S2 and S2b use `scripts/qa-live/pty_session.py` (`attach` / `reset` modes) to
type into a real PTY and look for `MARK=...` echoed by the remote shell.
N2a/N2b SIGSTOP the `-N -r` client, `sudo ss -K` its socket to etserver,
curl the reverse port, then SIGCONT after 4 s (delivered) or 33 s (expired:
curl rc 52, destination accept count unchanged, a fresh forward works).

## Gotchas

- `ss -K` needs root and kernel `CONFIG_INET_DIAG_DESTROY`. Without it S2b fails with `ss_ok=False` or an empty "killed sports" list, and N2a/N2b fail with "could not reset the client's TCP connection with ss -K".
- Saved sessions live under `$HOME/.et`; the script points `HOME` at its scratch dir so it never touches the user's sessions.
- N2b takes 33 s by design (the hold limit is 30 s); do not shorten it.
