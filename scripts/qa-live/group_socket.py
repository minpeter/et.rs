"""Root-run Unix listener reachable only through group GROUP (mode 0660, root:GROUP)."""
import grp
import os
import socket
import sys

path, group = sys.argv[1], sys.argv[2]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
os.chown(path, 0, grp.getgrnam(group).gr_gid)
os.chmod(path, 0o660)
s.listen(16)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 14\r\n\r\ngroup-socket!\n")
    finally:
        c.close()
