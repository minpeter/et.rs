"""Root-run Unix listener reachable only through group GROUP (mode 0660, root:GROUP)."""
import grp
import os
import socket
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
        c.settimeout(5)
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 14\r\n\r\ngroup-socket!\n")
    except OSError as e:
        print("connection error:", e, flush=True)
    finally:
        c.close()
