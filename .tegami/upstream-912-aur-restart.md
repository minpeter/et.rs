---
packages:
  et:
    type: patch
---

### The Arch `et-rs-bin` package restarts `etserver` on upgrade

Like ET C++ #912, upgrading `et-rs-bin` runs `systemctl daemon-reload` and `systemctl try-restart et.service`, so the running `etserver` is the one just installed. Before, the old daemon kept running until you restarted it yourself.
