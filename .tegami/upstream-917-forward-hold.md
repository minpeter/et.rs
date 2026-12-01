---
packages:
  et:
    type: patch
---

### Forwards accepted while the other side is disconnected are held, not replayed

Like ET C++ #917, a port forward accepted while `et` and `etserver` are disconnected no longer has its destination request queued for replay. The request waits until the connection is back and is sent then, in accept order. If the forward times out first (30 seconds), it is closed and never requested. Before, a long outage ended with the other side opening a destination for every forward that had already been closed.
