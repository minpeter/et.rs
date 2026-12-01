"""Root-run Unix listener reachable only through group GROUP (mode 0660, root:GROUP).

Answers with the connecting process's SO_PEERCRED and command line, read at
accept time, so a check can tell who opened it."""
import grp
import os
import socket
import struct
import sys

path, group = sys.argv[1], sys.argv[2]
gid = grp.getgrnam(group).gr_gid
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
os.umask(0o117)  # the socket is created 0660, no chmod-after-bind window
s.bind(path)
os.chown(path, 0, gid, follow_symlinks=False)
s.listen(16)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    try:
        pid, uid, cgid = struct.unpack("iII", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").strip().decode(errors="replace")
        except OSError:
            cmd = "gone"
        c.settimeout(5)
        c.recv(4096)
        body = f"group-socket! pid={pid} uid={uid} gid={cgid} cmdline=[{cmd}]\n".encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    except OSError as e:
        print("connection error:", e, flush=True)
    finally:
        c.close()
