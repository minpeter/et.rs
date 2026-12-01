---
packages:
  et:
    type: patch
---

### Security fixes from ET C++ #924 for forwarded Unix sockets

- A reverse tunnel's Unix socket path is restricted to its owner (`0600`) before the socket starts listening. Before, the path was briefly connectable by other local users between `listen()` and `chmod`.
- When `etserver` runs as root and connects to or listens on a forwarded Unix socket as the session user, it now keeps that user's supplementary groups, so a socket reachable only through a group (for example `docker.sock` through the `docker` group) works. Before, only the primary group was kept. Group lists are cached for 60 seconds per user. Darwin still keeps only the primary group.
- Connecting to a forwarded Unix socket gives up after 3 seconds. Before, a listener with a full backlog that never accepted could hang the session forever.
- A reverse tunnel with neither a source nor an environment variable is rejected with `A forward needs a source or an environment variable`. `etserver` already rejected it for that session only; ET C++ aborted the whole daemon.
