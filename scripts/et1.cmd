@echo off
rem VS Code / Cursor Remote-SSH stand-in. Close the remote session on client
rem hangup, and drop it if the client stays disconnected for more than one week.
et --close-on-hangup --disconnect-timeout=10080 %*
