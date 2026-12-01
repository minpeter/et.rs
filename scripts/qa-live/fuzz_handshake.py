"""Send malformed handshakes to etserver; it must answer or close, never crash."""
import os
import socket
import struct
import sys
import time

PORT = int(sys.argv[1])


def send(name, data, wait=2):
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        s.sendall(data)
        s.settimeout(wait)
        try:
            r = s.recv(100)
        except socket.timeout:
            r = b"<timeout>"
        s.close()
        print(name, "ok resp", r[:40])
    except Exception as e:  # noqa: BLE001 - every outcome is reported
        print(name, "exc", e)


send("neg_len", struct.pack(">i", -1) + b"A" * 16)
send("neg_len_le", struct.pack("<i", -5) + b"A" * 16)
send("huge_200MiB", struct.pack(">I", 200 * 1024 * 1024) + b"B" * 1024)
send("huge_200MiB_le", struct.pack("<I", 200 * 1024 * 1024) + b"B" * 1024)
send("huge_u64", struct.pack(">Q", 2**63) + b"C" * 64)
send("one_byte", b"\x07")
for i in range(20):
    send(f"random{i}", os.urandom(1 + i * 997), wait=0.5)
held = [socket.create_connection(("127.0.0.1", PORT)) for _ in range(50)]
for s in held:
    s.sendall(struct.pack(">I", 200 * 1024 * 1024))
time.sleep(2)
for s in held:
    s.close()
print("50 concurrent huge-prefix conns closed")
