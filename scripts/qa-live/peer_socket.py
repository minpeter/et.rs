"""Unix listener that answers with who connected (SO_PEERCRED and /proc)."""
import os
import socket
import struct
import sys

path = sys.argv[1]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(16)


def cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode(errors="replace").strip()
    except OSError:
        return "gone"


print("ready", flush=True)
while True:
    c, _ = s.accept()
    try:
        c.settimeout(5)
        pid, uid, gid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        info = f"peer pid={pid} uid={uid} gid={gid} cmdline=[{cmdline(pid)}]"
        print(info, flush=True)
        c.recv(4096)
        body = (info + "\n").encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    except OSError as e:
        print("connection error:", e, flush=True)
    finally:
        c.close()
