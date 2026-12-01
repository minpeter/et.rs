"""TCP destination that logs every accepted connection and answers HTTP."""
import socket, sys, threading, time
port = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
n = 0
def serve(c, k):
    c.settimeout(5)
    try:
        data = c.recv(4096)
        print(f"{time.strftime('%H:%M:%S')} conn#{k} got {len(data)} bytes", flush=True)
        if data:
            body = f"dest-conn-{k}\n".encode()
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    except Exception as e:
        print(f"{time.strftime('%H:%M:%S')} conn#{k} {e!r}", flush=True)
    finally:
        c.close()
while True:
    c, _ = s.accept(); n += 1
    print(f"{time.strftime('%H:%M:%S')} accept conn#{n}", flush=True)
    threading.Thread(target=serve, args=(c, n), daemon=True).start()
