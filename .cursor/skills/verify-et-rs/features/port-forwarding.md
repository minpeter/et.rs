# Port forwarding

`-L`/`--tunnel` (local to remote), `-D` (SOCKS5), `-r`/`--reversetunnel`
(remote to local), each with TCP ports or Unix socket paths.

## Sub-features

- `-L LPORT:HOST:PORT` and `-L LPORT:/remote.sock` (Unix destination, opened by the login session's `et terminal --session-child`, so supplementary groups apply).
- `-D PORT` SOCKS5 with hostname resolution on the server.
- `-r RPORT:HOST:PORT` and `-r /remote.sock:PORT` (reverse Unix socket created 0600, owned by the user).
- Failure isolation: a forward to a missing socket fails that one connection (rc 52), not the session.

## How to get to it (user POV)

`et -N -L 8080:127.0.0.1:80 host`, then `curl localhost:8080`.
`et -N -D 1080 host`, then `curl --socks5-hostname localhost:1080 ...`.
`et -N -r /tmp/app.sock:3000 host`, then on the server `curl --unix-socket /tmp/app.sock ...`.

## Driving it with qa-live

`scripts/qa-live.sh run S3 S4 S8 S8b S9 N1`. (N1 also runs N1d.)
Destinations are `dest_http.py` (TCP, answers `dest-conn-N`),
`peer_socket.py` (Unix, answers with SO_PEERCRED and cmdline) and
`group_socket.py` (root:GROUP 0660, answers `group-socket!` with SO_PEERCRED and cmdline).
S9 checks the reverse socket mode with `stat` and that `sudo -u nobody curl` is refused.

## Gotchas

- S8 picks the user's first supplementary group; with none it SKIPs. A SKIP is not a proof of group handling.
- On Linux S8 goes through #934 (the login session opens the socket), so it does not exercise etserver's root helper. S8b does: a pre-#934 etterminal (et@0.0.47) makes etserver connect via `et-user-socket-helper`, which must keep the user's supplementary groups (#924). Against an etserver from before #924 (et@0.0.47) S8b fails.
- The reverse socket directory is 0755 on purpose: S9 must show the socket mode itself, not the directory, keeps others out.
- Ports come from the kernel (bind to port 0); never hard-code them.
