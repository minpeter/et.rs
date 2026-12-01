---
packages:
  et:
    type: patch
---

### `et` and `etserver` report their software version during the handshake, and `etserver` survives peers that reset before accept

- Like ET C++ #936, `et` and `etserver` send `et.rs/<version>` in two new optional handshake fields. `etserver` logs the client's version next to the client id, and `et` logs the server's at verbose level 1. A missing value is logged as `unknown`, and peer values are cut to 128 printable characters. Nothing else is done with them: the protocol stays version 6, and ET C++ peers with or without the fields keep working.
- Like ET C++ #918, `etserver` keeps accepting when setting `TCP_NODELAY` fails because a client reset before its connection was accepted. On macOS (`EINVAL`) and FreeBSD (`ECONNRESET`), such a client used to stop that listener.
