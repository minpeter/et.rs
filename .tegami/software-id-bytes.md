---
packages:
  et:
    type: patch
---

### A peer software identifier that is not UTF-8 no longer fails the handshake

The `clientSoftware` and `serverSoftware` handshake fields (ET C++ #936) are only logged. ET C++ accepts any bytes in them and prints each byte outside printable ASCII as `?`. `et` and `etserver` rejected the whole `ConnectRequest` or `ConnectResponse` when the value was not valid UTF-8. They now read the fields as bytes and log them the way ET C++ does. The bytes on the wire are unchanged.
