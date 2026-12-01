---
packages:
  et:
    type: patch
---

### A macOS terminal that cannot start its PTY worker threads no longer hangs

If `etterminal` could not start one of its PTY worker threads after the shell had already written output, it waited for the killed shell while still holding the PTY master open. On macOS the shell cannot finish exiting until its unread output drains, so `etterminal` hung. It now closes the PTY master before it waits on these error paths too, as it already does after a startup failure. Linux and Windows are unchanged.
