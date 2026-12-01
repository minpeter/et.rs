"""Drive an interactive et session in a PTY.

attach  ET_CMD...   start a named session, kill the client, --attach, check state
reset   PORT ET_CMD...  reset the client's TCP socket with `ss -K`, check state
"""
import os
import pty
import select
import signal
import subprocess
import sys
import time


def spawn(argv):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    return pid, fd


def read_for(fd, secs):
    out = b""
    end = time.time() + secs
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
    return out.decode(errors="replace")


def read_until(fd, needle, secs):
    out = ""
    end = time.time() + secs
    while time.time() < end and needle not in out:
        out += read_for(fd, 0.5)
    return out


def finish(pid, fd):
    try:
        os.write(fd, b"exit\n")
    except OSError:
        pass
    read_for(fd, 2)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def client_sports(pid, port):
    """Local ports of pid's TCP connections to 127.0.0.1:port."""
    ss = subprocess.run(["ss", "-tnp"], capture_output=True, text=True).stdout
    return [
        line.split()[3].rsplit(":", 1)[1]
        for line in ss.splitlines()
        if f"pid={pid}," in line and line.split()[4].endswith(":" + port)
    ]


mode = sys.argv[1]
if mode == "attach":
    base = sys.argv[2:]
    name = f"qalive{os.getpid()}"
    pid, fd = spawn(base[:-1] + ["--name", name, base[-1]])
    read_for(fd, 4)
    os.write(fd, b"export QAMARK=persist-attach\n")
    read_for(fd, 1)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    pid, fd = spawn([base[0], "--attach", name])
    read_for(fd, 4)
    os.write(fd, b"echo MARK=$QAMARK\n")
    out = read_until(fd, "MARK=persist-attach", 8)
    ok = "MARK=persist-attach" in out
    print("attach", "PASS" if ok else "FAIL", repr(out[-200:]))
    finish(pid, fd)
    subprocess.run([base[0], "--kill", name], capture_output=True)
    sys.exit(0 if ok else 1)
elif mode == "reset":
    port, base = sys.argv[2], sys.argv[3:]
    pid, fd = spawn(base)
    read_for(fd, 4)
    os.write(fd, b"export QAMARK=alive-reset\n")
    read_for(fd, 1)
    sports = client_sports(pid, port)
    killed = all(
        subprocess.run(
            ["sudo", "-n", "ss", "-K", "src", "127.0.0.1", "sport", "=", ":" + sport],
            capture_output=True,
        ).returncode
        == 0
        for sport in sports
    )
    # The reset only counts if those exact sockets are gone.
    gone = not set(sports) & set(client_sports(pid, port))
    time.sleep(1)
    os.write(fd, b"echo MARK=$QAMARK\n")
    out = read_until(fd, "MARK=alive-reset", 15)
    ok = bool(sports) and killed and gone and "MARK=alive-reset" in out
    print("reset", "PASS" if ok else "FAIL", "killed sports", sports, f"ss_ok={killed} gone={gone}", repr(out[-200:]))
    finish(pid, fd)
    sys.exit(0 if ok else 1)
else:
    sys.exit(f"unknown mode {mode}")
