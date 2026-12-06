#!/usr/bin/env bash
# Live Linux X11 forwarding QA for et.rs (EternalTerminal #935).
#
# Starts a real cookie-authenticated Xvfb display (+extension SECURITY), runs
# etserver/etterminal/et end-to-end with real xauth and real xdpyinfo, and
# verifies:
#   1. -X (untrusted xauth generate) forwards xdpyinfo over synthetic cookies.
#   2. -Y (trusted xauth list) forwards xdpyinfo with full SECURITY extension.
#   3. Negative auth checks: unauthenticated client, wrong MIT-MAGIC-COOKIE-1,
#      and remote proxy cookie against local Xvfb are all rejected.
#   4. Server-side XAUTHORITY permissions (0400 in 0711 dir), cleanup on exit,
#      client temp xauth cleanup, and ForwardX11=no on bootstrap SSH.
#   5. -X -x disables X11 forwarding.
#
# Usage: bash scripts/qa-x11-linux.sh /path/to/et
# Needs: Linux, Xvfb, xauth, xdpyinfo, python3, stat, od, awk.
set -euo pipefail

ET_BIN=${1:?usage: $0 /path/to/et}
ET_BIN=$(cd "$(dirname "$ET_BIN")" && pwd)/$(basename "$ET_BIN")
[ -x "$ET_BIN" ] || { echo "qa-x11-linux: not executable: $ET_BIN" >&2; exit 2; }
for tool in Xvfb xauth xdpyinfo python3 stat od awk; do
  command -v "$tool" >/dev/null 2>&1 || { echo "qa-x11-linux: $tool missing" >&2; exit 2; }
done

W=$(mktemp -d /tmp/et-x11-qa.XXXXXX)
chmod 700 "$W"
mkdir -p "$W/bin" "$W/home" "$W/server-tmp" "$W/client-tmp"
chmod 700 "$W/home" "$W/server-tmp" "$W/client-tmp"

XVFB_PID=""
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  [ -n "$XVFB_PID" ] && kill "$XVFB_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  wait "$XVFB_PID" 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT

DISP=""
for candidate in $(seq 99 130); do
  if [ ! -e "/tmp/.X${candidate}-lock" ] && [ ! -S "/tmp/.X11-unix/X${candidate}" ]; then
    DISP=$candidate
    break
  fi
done
[ -n "$DISP" ] || { echo "qa-x11-linux: no free X11 display in 99..130" >&2; exit 1; }

ET_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')

export HOME="$W/home"
unset XAUTHORITY || true
LOCAL_AUTH="$HOME/.Xauthority"
: > "$LOCAL_AUTH"
chmod 600 "$LOCAL_AUTH"
LOCAL_COOKIE=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
[ "${#LOCAL_COOKIE}" -eq 32 ] || { echo "qa-x11-linux: bad local cookie" >&2; exit 1; }
xauth -f "$LOCAL_AUTH" add ":$DISP" . "$LOCAL_COOKIE"
LOCAL_XAUTH_LIST=$(xauth -i -n -f "$LOCAL_AUTH" list ":$DISP")
grep -q "$LOCAL_COOKIE" <<< "$LOCAL_XAUTH_LIST"

Xvfb ":$DISP" -noreset -auth "$LOCAL_AUTH" -nolisten tcp +extension SECURITY -screen 0 1280x720x24 \
  > "$W/xvfb.out" 2> "$W/xvfb.err" &
XVFB_PID=$!

ready=0
for _ in $(seq 1 100); do
  if [ -S "/tmp/.X11-unix/X${DISP}" ] && DISPLAY=":$DISP" xdpyinfo >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$XVFB_PID" 2>/dev/null; then
    echo "qa-x11-linux: Xvfb exited early:" >&2
    cat "$W/xvfb.err" >&2
    exit 1
  fi
  sleep 0.1
done
[ "$ready" -eq 1 ] || { echo "qa-x11-linux: Xvfb :$DISP did not become ready" >&2; cat "$W/xvfb.err" >&2; exit 1; }

if DISPLAY=":$DISP" XAUTHORITY=/dev/null xdpyinfo >/dev/null 2>&1; then
  echo "qa-x11-linux: Xvfb accepted unauthenticated connection" >&2
  exit 1
fi
LOCAL_INFO=$(DISPLAY=":$DISP" xdpyinfo)
grep -q "1280x720 pixels" <<< "$LOCAL_INFO"
grep -q "SECURITY" <<< "$LOCAL_INFO"
echo "qa-x11-linux: Xvfb :$DISP ready (auth enforced, SECURITY enabled)"

ln -s "$ET_BIN" "$W/bin/etterminal"
USER_NAME=$(id -un)
cat > "$W/bin/ssh" <<'EOF'
#!/bin/sh
if [ "$1" = "-G" ]; then
  printf 'hostname 127.0.0.1\nuser %s\n' "$(id -un)"
  exit 0
fi
printf '%s\n' "$*" >> "$QA_SSH_LOG"
for arg do
  case "$arg" in
    -O|-N|-M) exit 0 ;;
  esac
done
for last do :; done
unset DISPLAY XAUTHORITY
output="${QA_SSH_LOG}.out.$$"
trap '/bin/rm -f "$output"' EXIT
/bin/sh -c "$last" > "$output"
status=$?
/bin/cat "$output" || exit $?
exit "$status"
EOF
chmod 755 "$W/bin/ssh"

cat > "$W/probe.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
META_FILE=$1
LOCAL_AUTH=$2
LOCAL_COOKIE=$3
LOCAL_DISP=$4
WRONG_AUTH=$5
PROXY_LOCAL_AUTH=$6

printf 'DISPLAY=%s\nXAUTHORITY=%s\n' "${DISPLAY:-}" "${XAUTHORITY:-}" > "$META_FILE"
[ -n "${DISPLAY:-}" ] || { echo "missing remote DISPLAY" >&2; exit 10; }
[ -n "${XAUTHORITY:-}" ] || { echo "missing remote XAUTHORITY" >&2; exit 11; }
case "$DISPLAY" in
  127.0.0.1:*.0) ;;
  *) echo "unexpected remote DISPLAY: $DISPLAY" >&2; exit 12 ;;
esac
[ "$XAUTHORITY" != "$LOCAL_AUTH" ] || { echo "remote XAUTHORITY reused local file" >&2; exit 13; }

FILE_MODE=$(stat -c '%a' "$XAUTHORITY")
DIR_MODE=$(stat -c '%a' "$(dirname "$XAUTHORITY")")
[ "$FILE_MODE" = "400" ] || { echo "expected XAUTHORITY mode 400, got $FILE_MODE" >&2; exit 14; }
[ "$DIR_MODE" = "711" ] || { echo "expected XAUTHORITY dir mode 711, got $DIR_MODE" >&2; exit 15; }

REMOTE_LIST=$(xauth -q -i -n -f "$XAUTHORITY" list)
REMOTE_COOKIE=$(awk '$2 == "MIT-MAGIC-COOKIE-1" { print $3; exit }' <<< "$REMOTE_LIST")
[ "${#REMOTE_COOKIE}" -eq 32 ] || { echo "missing remote MIT-MAGIC-COOKIE-1 cookie: $REMOTE_LIST" >&2; exit 16; }
[ "$REMOTE_COOKIE" != "$LOCAL_COOKIE" ] || { echo "local cookie leaked into remote XAUTHORITY" >&2; exit 17; }

if XAUTHORITY=/dev/null xdpyinfo >/dev/null 2>&1; then
  echo "forwarded display accepted unauthenticated client" >&2
  exit 18
fi

: > "$WRONG_AUTH"
chmod 600 "$WRONG_AUTH"
xauth -q -i -f "$WRONG_AUTH" add "$DISPLAY" . 00000000000000000000000000000000
if XAUTHORITY="$WRONG_AUTH" xdpyinfo >/dev/null 2>&1; then
  echo "forwarded display accepted wrong MIT-MAGIC-COOKIE-1 cookie" >&2
  exit 19
fi

: > "$PROXY_LOCAL_AUTH"
chmod 600 "$PROXY_LOCAL_AUTH"
xauth -q -i -f "$PROXY_LOCAL_AUTH" add ":$LOCAL_DISP" . "$REMOTE_COOKIE"
if DISPLAY=":$LOCAL_DISP" XAUTHORITY="$PROXY_LOCAL_AUTH" xdpyinfo >/dev/null 2>&1; then
  echo "local Xvfb accepted synthetic remote proxy cookie" >&2
  exit 20
fi

xdpyinfo
EOF
chmod 755 "$W/probe.sh"

cat > "$W/et.cfg" <<EOF
[Networking]
port=$ET_PORT
bind_ip=127.0.0.1
[Debug]
serverfifo=$W/router.sock
EOF

TMPDIR="$W/server-tmp" "$ET_BIN" server --cfgfile "$W/et.cfg" \
  > "$W/etserver.out" 2> "$W/etserver.err" &
SERVER_PID=$!

ready=0
for _ in $(seq 1 100); do
  if grep -q "^ETSERVER_READY tcp=127\.0\.0\.1:${ET_PORT} " "$W/etserver.out" 2>/dev/null; then
    ready=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "qa-x11-linux: etserver exited early:" >&2
    cat "$W/etserver.err" >&2
    exit 1
  fi
  sleep 0.1
done
[ "$ready" -eq 1 ] || { echo "qa-x11-linux: etserver did not become ready" >&2; cat "$W/etserver.err" >&2; exit 1; }
echo "qa-x11-linux: etserver ready on 127.0.0.1:$ET_PORT"

run_x11_case() {
  local flag=$1
  local label=$2
  local ssh_log="$W/ssh-${label}.log"
  local out_file="$W/out-${label}.txt"
  local err_file="$W/err-${label}.txt"
  local meta_file="$W/meta-${label}.txt"
  local wrong_auth="$W/wrong-${label}.Xauthority"
  local proxy_local_auth="$W/proxy-local-${label}.Xauthority"
  : > "$ssh_log"

  local remote_cmd="$W/probe.sh '$meta_file' '$LOCAL_AUTH' '$LOCAL_COOKIE' '$DISP' '$wrong_auth' '$proxy_local_auth'"
  if ! PATH="$W/bin:$PATH" \
    HOME="$W/home" \
    TMPDIR="$W/client-tmp" \
    ET_SHELL=/bin/sh \
    DISPLAY=":$DISP" \
    QA_SSH_LOG="$ssh_log" \
    "$ET_BIN" "$flag" -T \
      --terminal-path "$W/bin/etterminal" \
      --serverfifo "$W/router.sock" \
      --command "$remote_cmd" \
      "${USER_NAME}@127.0.0.1:${ET_PORT}" \
      < /dev/null > "$out_file" 2> "$err_file"; then
    echo "qa-x11-linux: et $flag ($label) failed!" >&2
    echo "--- stderr ---" >&2
    cat "$err_file" >&2
    echo "--- stdout ---" >&2
    cat "$out_file" >&2
    echo "--- etserver.err ---" >&2
    cat "$W/etserver.err" >&2
    exit 1
  fi

  grep -q "ForwardX11=no" "$ssh_log" || { echo "qa-x11-linux: $flag did not pass ForwardX11=no to ssh" >&2; exit 1; }
  grep -q "name of display:.*127\.0\.0\.1:" "$out_file" || { echo "qa-x11-linux: $flag xdpyinfo missing forwarded display" >&2; cat "$out_file" >&2; exit 1; }
  grep -q "1280x720 pixels" "$out_file" || { echo "qa-x11-linux: $flag xdpyinfo missing 1280x720 dimensions" >&2; cat "$out_file" >&2; exit 1; }
  if [ "$label" = "trusted" ]; then
    grep -q "SECURITY" "$out_file" || { echo "qa-x11-linux: -Y xdpyinfo missing SECURITY extension" >&2; cat "$out_file" >&2; exit 1; }
  fi

  local remote_xauth
  remote_xauth=$(sed -n 's/^XAUTHORITY=//p' "$meta_file")
  [ -n "$remote_xauth" ] || { echo "qa-x11-linux: missing recorded remote XAUTHORITY" >&2; exit 1; }
  local remote_dir
  remote_dir=$(dirname "$remote_xauth")
  local cleaned=0
  for _ in $(seq 1 50); do
    if [ ! -e "$remote_xauth" ] && [ ! -e "$remote_dir" ]; then
      cleaned=1
      break
    fi
    sleep 0.1
  done
  [ "$cleaned" -eq 1 ] || { echo "qa-x11-linux: $flag server XAUTHORITY not cleaned up: $remote_xauth" >&2; exit 1; }

  if [ -n "$(find "$W/client-tmp" -maxdepth 1 -name 'et_xauth_*' -print -quit)" ]; then
    echo "qa-x11-linux: client leaked et_xauth_* directory in $W/client-tmp" >&2
    exit 1
  fi

  local remote_disp
  remote_disp=$(sed -n 's/^DISPLAY=//p' "$meta_file")
  echo "qa-x11-linux: PASS et $flag ($label) — $remote_disp -> Xvfb :$DISP (1280x720)"
}

run_disabled_case() {
  local ssh_log="$W/ssh-disabled.log"
  local out_file="$W/out-disabled.txt"
  local err_file="$W/err-disabled.txt"
  : > "$ssh_log"

  if ! PATH="$W/bin:$PATH" \
    HOME="$W/home" \
    TMPDIR="$W/client-tmp" \
    ET_SHELL=/bin/sh \
    DISPLAY=":$DISP" \
    QA_SSH_LOG="$ssh_log" \
    "$ET_BIN" -X -x -T \
      --terminal-path "$W/bin/etterminal" \
      --serverfifo "$W/router.sock" \
      --command 'printf "DISPLAY=%s\nXAUTHORITY=%s\n" "${DISPLAY:-}" "${XAUTHORITY:-}"' \
      "${USER_NAME}@127.0.0.1:${ET_PORT}" \
      < /dev/null > "$out_file" 2> "$err_file"; then
    echo "qa-x11-linux: et -X -x failed!" >&2
    cat "$err_file" >&2
    exit 1
  fi

  grep -q "ForwardX11=no" "$ssh_log" || { echo "qa-x11-linux: -x did not pass ForwardX11=no to ssh" >&2; exit 1; }
  grep -q "^DISPLAY=$" "$out_file" || { echo "qa-x11-linux: -X -x unexpectedly set DISPLAY" >&2; cat "$out_file" >&2; exit 1; }
  grep -q "^XAUTHORITY=$" "$out_file" || { echo "qa-x11-linux: -X -x unexpectedly set XAUTHORITY" >&2; cat "$out_file" >&2; exit 1; }
  echo "qa-x11-linux: PASS et -X -x (disabled)"
}

run_x11_case -X untrusted
run_x11_case -Y trusted
run_disabled_case

echo "qa-x11-linux: ALL PASS"
