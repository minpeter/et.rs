---
packages:
  et:
    type: minor
---

### Reconnectable X11 forwarding (`-X`, `-Y`, `-x`)

Ports upstream EternalTerminal #935 (`88e46e4`) to `et.rs` while keeping `PROTOCOL_VERSION = 6`:

- Client flags `-X` (untrusted X11 forwarding with a 20-minute admission window via `xauth generate`), `-Y` (trusted X11 forwarding via `xauth list`), and `-x` (disable, last wins), plus prepending `ForwardX11=no` to bootstrap SSH.
- Client-side `DISPLAY` parsing, opaque `et-x11:` routing, and synthetic `MIT-MAGIC-COOKIE-1` X11 setup cookie rewriting so the real display cookie stays on the client.
- Unix `etserver` loopback X11 display allocation, `FamilyWild` `XAUTHORITY` file (`0400` owned by the session user inside a `0711` daemon-owned temporary directory cleaned up on session exit), `DISPLAY`/`XAUTHORITY` export, and `InitialResponse.x11_ready = 2`.
- Relocates et.rs-only `InitialPayload.flowcontrol` from field `9` to field `1000` so upstream `InitialPayload.x11 = 9` matches ET C++ wire bytes. Servers preserve legacy tag-9 varint `flowcontrol` decoding for older et.rs clients via `InitialPayload::decode_compat`, while older et.rs servers ignore tag 1000 under `PROTOCOL_VERSION = 6`; upgrade client and server together for flow-control negotiation and X11 forwarding.
