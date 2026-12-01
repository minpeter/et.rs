---
packages:
  et:
    type: patch
---

### On Linux, forwarded Unix sockets are opened from the SSH login session

Like ET C++ #934, when a forward's destination is a Unix socket on a Linux server, `etterminal` opens it from your SSH login session and hands the connected socket to `etserver`, which relays the data. The listening program now sees the login session's process as the peer (credentials, cgroup, security label), not `etserver`.

- The protocol tags match ET C++ (`TERMINAL_SOCKET_CONNECT = 13`, `TerminalUserInfo.supports_socket_connect = 9`), so any mix of ET C++ and et.rs `etserver` and `etterminal` keeps working. When the terminal does not support it, `etserver` connects as the session user as before.
- An open that does not finish within 5 seconds fails with `Connection timed out`.
