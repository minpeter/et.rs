---
packages:
  et:
    type: patch
---

### A macOS terminal whose startup fails no longer hangs waiting for its shell

On macOS, if terminal startup failed after the shell had already written output (such as its prompt), `etterminal` could hang forever and leave the killed shell stuck exiting. macOS keeps an exiting process in tty close until its unread output drains, and `etterminal` held the PTY master open, without reading it, while it waited for the shell. It now closes the PTY master before it waits, so the shell is reaped and the startup error is reported. Linux and Windows are unchanged.
