#!/usr/bin/env bash
# Live Linux QA for et.rs: a release build driven end to end through real sshd,
# a root etserver and the et client, the way a user runs them.
#
#   scripts/qa-live.sh doctor     # read-only: can this host run the QA?
#   scripts/qa-live.sh [run]      # build, launch, run every check, clean up
#   scripts/qa-live.sh run S3 N2a # only the named checks (setup always runs)
#
# Environment:
#   QA_EVIDENCE   evidence directory (default /tmp/et-qa-evidence/<UTC stamp>-<pid>)
#   QA_SKIP_BUILD reuse target/release/et instead of `cargo build --release -p et`
#   QA_OLD_ET     path to an older et binary for the cross-version checks;
#                 default: download the newest GitHub release whose version
#                 differs from this checkout (needs `gh`)
#   QA_PRE934_ET  et 0.0.47 (before #934) for S8b; default: download et@0.0.47
#   QA_KEEP=1     keep the scratch directory (instances are still stopped)
#
# Needs: Linux, passwordless sudo (root etserver, ss -K, other-user checks),
# /usr/sbin/sshd, ssh, ssh-keygen, ssh-agent, python3, curl, ss, timeout.
# Every instance it starts lives on fresh 127.0.0.1 ports and in its own
# directories; it never touches a system etserver, ~/.ssh or ~/.et.
set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
HELPERS=$REPO/scripts/qa-live
MODE=${1:-run}
[ $# -gt 0 ] && shift
ONLY=" $* "
# Every name `run` accepts. N1d runs with N1 (and N1 with N1d).
CHECKS="S1 S2 S2b S3 S4 S5 S6 S7 S8 S8b S9 N1 N1d N2a N2b N1b N1c N1e"

need() { command -v "$1" >/dev/null 2>&1; }

doctor() {
  local ok=0
  [ "$(uname -s)" = Linux ] || { echo "doctor: Linux only"; ok=1; }
  sudo -n true 2>/dev/null || { echo "doctor: passwordless sudo is required"; ok=1; }
  [ -x /usr/sbin/sshd ] || { echo "doctor: /usr/sbin/sshd missing"; ok=1; }
  for tool in ssh ssh-keygen ssh-agent ssh-add python3 curl ss timeout cargo; do
    need "$tool" || { echo "doctor: $tool missing"; ok=1; }
  done
  need gh || [ -n "${QA_OLD_ET:-}" ] || echo "doctor: warning: no gh and no QA_OLD_ET, cross-version checks will be SKIP"
  for tool in protoc g++ pkg-config; do
    need "$tool" || echo "doctor: warning: $tool missing, scripts/check-cpp-wire-vectors.sh (gate step 5) cannot run"
  done
  if [ -z "$(id -Gn | tr ' ' '\n' | grep -vx "$(id -gn)" | head -1)" ]; then
    echo "doctor: warning: $(id -un) has no supplementary group, S8 will be SKIP"
  fi
  [ $ok -eq 0 ] && echo "doctor: OK ($(id -un), $(uname -m), repo $(git -C "$REPO" rev-parse --short HEAD))"
  return $ok
}

if [ "$MODE" = doctor ]; then doctor; exit $?; fi
[ "$MODE" = run ] || { sed -n '2,21p' "$0"; exit 2; }
for name in $ONLY; do
  [[ " $CHECKS " == *" $name "* ]] || { echo "qa-live: unknown check '$name' (known: $CHECKS)" >&2; exit 2; }
done
doctor || exit 1

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
EVID=${QA_EVIDENCE:-/tmp/et-qa-evidence/$STAMP-$$}
W=$(mktemp -d /tmp/et-qa-live.XXXXXX)
RUN=/run/et-qa-live-$$
RUN_OLD=/run/et-qa-live-old-$$
mkdir -p "$EVID" "$W"/{bin,logs,home,sshd,tools}
chmod 711 "$W"
PIDS=()
ROOT_PIDS=()
RESULTS=()

log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$EVID/run.log"; }
record() { # record ID STATUS DETAIL (detail flattened to one line)
  local detail=${3//$'\n'/ }
  RESULTS+=("$1|$2|$detail")
  log "$1 $2 - $detail"
}
selected() { [ "$ONLY" = "  " ] || [[ "$ONLY" == *" $1 "* ]]; }
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_for() { # wait_for SECONDS COMMAND...
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do [ $SECONDS -ge $end ] && return 1; sleep 0.2; done
}
listening() { ss -ltnH "sport = :$1" | grep -q .; }
bg() { "$@" & PIDS+=($!); }

cleanup() {
  log "cleanup"
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null; done
  for pid in "${ROOT_PIDS[@]}"; do sudo -n kill "$pid" 2>/dev/null; done
  for dir in "$RUN" "$RUN_OLD"; do
    if sudo -n test -f "$dir/etserver.pid"; then
      sudo -n kill "$(sudo -n cat "$dir/etserver.pid")" 2>/dev/null
    fi
  done
  [ -f "$W/sshd/sshd.pid" ] && kill "$(cat "$W/sshd/sshd.pid")" 2>/dev/null
  [ -n "${SSH_AGENT_PID:-}" ] && kill "$SSH_AGENT_PID" 2>/dev/null
  sleep 1
  # Session children of our etservers run as us; they belong to this run only.
  pkill -u "$(id -u)" -f "$W/bin/et" 2>/dev/null
  pkill -u "$(id -u)" -f "$W/old/et" 2>/dev/null
  pkill -u "$(id -u)" -f "$W/pre934/et" 2>/dev/null
  cp -r "$W/logs" "$EVID/logs" 2>/dev/null
  sudo -n cp -r "$RUN/logs" "$EVID/etserver-logs" 2>/dev/null
  sudo -n chown -R "$(id -u):$(id -g)" "$EVID" 2>/dev/null
  sudo -n rm -rf "$RUN" "$RUN_OLD"
  [ "${QA_KEEP:-0}" = 1 ] || rm -rf "$W"
  log "evidence kept in $EVID"
}
trap cleanup EXIT

# ---------------------------------------------------------------- launch
log "repo $(git -C "$REPO" rev-parse HEAD) work $W evidence $EVID"
if [ -z "${QA_SKIP_BUILD:-}" ]; then
  log "cargo build --release -p et"
  (cd "$REPO" && cargo build -q --release -p et) || { record BUILD FAIL "release build failed"; exit 1; }
fi
cp "$REPO/target/release/et" "$W/bin/et"
ln -s et "$W/bin/etserver"; ln -s et "$W/bin/etterminal"
"$W/bin/et" --version 2>&1 | head -1 > "$EVID/version.txt"

ssh-keygen -q -t ed25519 -N '' -f "$W/sshd/hostkey"
ssh-keygen -q -t ed25519 -N '' -f "$W/sshd/testkey"
cp "$W/sshd/testkey.pub" "$W/sshd/authorized_keys"
SSHP=$(free_port); EP=$(free_port); EP_OLD=$(free_port)
cat > "$W/sshd/sshd_config" <<CFG
Port $SSHP
ListenAddress 127.0.0.1
HostKey $W/sshd/hostkey
PidFile $W/sshd/sshd.pid
AuthorizedKeysFile $W/sshd/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AllowAgentForwarding yes
AllowTcpForwarding yes
SetEnv PATH=$W/bin:/usr/local/bin:/usr/bin:/bin
CFG
cat > "$W/sshd/ssh_config" <<CFG
Host qa
  HostName 127.0.0.1
  Port $SSHP
  User $(id -un)
  IdentityFile $W/sshd/testkey
  IdentitiesOnly yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
CFG
/usr/sbin/sshd -f "$W/sshd/sshd_config" -E "$W/logs/sshd.log"
wait_for 10 ssh -F "$W/sshd/ssh_config" qa true || { record LAUNCH FAIL "sshd on $SSHP not usable"; exit 1; }

start_etserver() { # start_etserver BIN PORT RUNDIR
  local bin=$1 port=$2 dir=$3
  sudo -n mkdir -p -m 755 "$dir"
  sudo -n mkdir -p -m 1777 "$dir/logs"
  : > "$W/et.cfg"
  sudo -n sh -c "exec '$bin' --cfgfile '$W/et.cfg' --port $port --bindip 127.0.0.1 \
    --serverfifo '$dir/router.sock' --pidfile '$dir/etserver.pid' --logdir '$dir/logs' \
    > '$W/logs/etserver-$port.out' 2>&1" &
  PIDS+=($!)
  wait_for 15 sudo -n test -S "$dir/router.sock" && wait_for 15 listening "$port"
}
start_etserver "$W/bin/etserver" "$EP" "$RUN" || { record LAUNCH FAIL "etserver on $EP not ready"; exit 1; }

# Client state (~/.et sessions) stays in the scratch dir; keep the real tool homes.
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}
export GH_CONFIG_DIR=${GH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/gh}
export HOME=$W/home
ET=("$W/bin/et" -F "$W/sshd/ssh_config" --port "$EP" --serverfifo "$RUN/router.sock" --logdir "$W/logs")

# ---------------------------------------------------------------- doctor (instance)
"${ET[@]}" -T --command 'echo DOCTOR-OK' qa > "$W/logs/doctor.out" 2>&1
grep -q DOCTOR-OK "$W/logs/doctor.out" || { record LAUNCH FAIL "first session failed: $(tail -3 "$W/logs/doctor.out")"; exit 1; }
log "instance ready: sshd :$SSHP, etserver :$EP ($RUN), $(cat "$EVID/version.txt")"

DP=$(free_port)
python3 "$HELPERS/dest_http.py" "$DP" > "$W/logs/dest.log" 2>&1 &
PIDS+=($!); wait_for 5 listening "$DP"

forward() { # forward LOGNAME ET_ARGS... : start a forward-only client, remember its pid
  local name=$1; shift
  "${ET[@]}" -N "$@" qa > "$W/logs/$name.log" 2>&1 &
  PIDS+=($!); LAST_CLIENT=$!
}

# ---------------------------------------------------------------- checks
if selected S1; then
  out=$("${ET[@]}" -T --command 'id -un; echo S1-OK' qa 2>&1)
  [[ "$out" == *S1-OK* && "$out" == *"$(id -un)"* ]] && record S1 PASS "connect + command as $(id -un)" || record S1 FAIL "$out"
fi

if selected S2; then
  out=$(python3 "$HELPERS/pty_session.py" attach "${ET[@]}" qa 2>&1)
  [[ "$out" == "attach PASS"* ]] && record S2 PASS "--attach keeps shell state" || record S2 FAIL "$out"
fi

if selected S2b; then
  out=$(python3 "$HELPERS/pty_session.py" reset "$EP" "${ET[@]}" qa 2>&1)
  [[ "$out" == "reset PASS"* ]] && record S2b PASS "ss -K reset, session recovers" || record S2b FAIL "$out"
fi

if selected S3; then
  LP=$(free_port); forward s3 -L "$LP:127.0.0.1:$DP"
  if wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/") && [[ "$body" == dest-conn-* ]]; then
    record S3 PASS "-L $LP -> $DP: $body"
  else record S3 FAIL "no response through -L (${body:-none})"; fi
  kill "$LAST_CLIENT" 2>/dev/null
fi

if selected S4; then
  SP=$(free_port); forward s4 -D "$SP"
  if wait_for 20 listening "$SP" && body=$(curl -s -m 10 --socks5-hostname "127.0.0.1:$SP" "http://127.0.0.1:$DP/") && [[ "$body" == dest-conn-* ]]; then
    record S4 PASS "-D SOCKS $SP: $body"
  else record S4 FAIL "no response through -D (${body:-none})"; fi
  kill "$LAST_CLIENT" 2>/dev/null
fi

if selected S5; then
  eval "$(ssh-agent -s)" >/dev/null
  ssh-add -q "$W/sshd/testkey" 2>/dev/null
  fp=$(ssh-add -l | awk '{print $2}')
  out=$("${ET[@]}" --forward-ssh-agent -T --command 'stat -c "%a %u" "$SSH_AUTH_SOCK"; stat -c "%a" "$(dirname "$SSH_AUTH_SOCK")"; ssh-add -l' qa 2>&1)
  if [[ "$out" == *"600 $(id -u)"* && "$out" == *$'\n700'* && "$out" == *"$fp"* ]]; then
    record S5 PASS "agent socket 600, dir 700, key listed"
  else record S5 FAIL "$(echo "$out" | tr '\n' ' ')"; fi
fi

if selected S6; then
  python3 "$HELPERS/fuzz_handshake.py" "$EP" > "$W/logs/s6-fuzz.log" 2>&1
  out=$("${ET[@]}" -T --command 'echo S6-OK' qa 2>&1)
  if [[ "$out" == *S6-OK* ]] && listening "$EP"; then
    record S6 PASS "fuzzed handshakes ($(wc -l < "$W/logs/s6-fuzz.log") cases), etserver still serves"
  else record S6 FAIL "etserver not serving after fuzz: $out"; fi
fi

if selected S7; then
  # Built from the repo dir so rust-toolchain.toml picks the toolchain.
  mkdir -p "$W/tools/malformed/src"
  cp "$HELPERS/malformed_reverse.rs" "$W/tools/malformed/src/main.rs"
  cat > "$W/tools/malformed/Cargo.toml" <<TOML
[package]
name = "malformed-reverse"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
et-core = { path = "$REPO/crates/et-core" }
et-net = { path = "$REPO/crates/et-net" }
prost = "0.13"
TOML
  if (cd "$REPO" && CARGO_TARGET_DIR="$REPO/target/qa-live-tools" cargo build -q --release --manifest-path "$W/tools/malformed/Cargo.toml") > "$W/logs/s7-build.log" 2>&1; then
    out=$(PATH="$W/bin:$PATH" "$REPO/target/qa-live-tools/release/malformed-reverse" "$W/sshd/ssh_config" qa "$RUN/router.sock" "$EP" 2>&1)
    echo "$out" > "$W/logs/s7.log"
    after=$("${ET[@]}" -T --command 'echo S7-OK' qa 2>&1)
    if [[ "$out" == *"A forward needs a source or an environment variable"* && "$after" == *S7-OK* ]]; then
      record S7 PASS "malformed reverse tunnel rejected; next session OK"
    else record S7 FAIL "$(echo "$out" | tail -2 | tr '\n' ' ') / after: $after"; fi
  else record S7 FAIL "tool build failed (see logs/s7-build.log)"; fi
fi

if selected S8; then
  grp=$(id -Gn | tr ' ' '\n' | grep -vx "$(id -gn)" | head -1)
  if [ -z "$grp" ]; then record S8 SKIP "no supplementary group for $(id -un)"; else
    sudo -n python3 "$HELPERS/group_socket.py" "$W/group.sock" "$grp" > "$W/logs/s8-listener.log" 2>&1 &
    ROOT_PIDS+=($!)
    wait_for 5 test -S "$W/group.sock"
    LP=$(free_port); forward s8 -L "$LP:$W/group.sock"
    if wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/") && [[ "$body" == group-socket!* ]]; then
      record S8 PASS "root:$grp 0660 socket reached via supplementary group"
    else record S8 FAIL "no response from group socket (${body:-none})"; fi
    kill "$LAST_CLIENT" 2>/dev/null
  fi
fi

if selected S9; then
  mkdir -m 755 -p "$W/pub"; sock=$W/pub/reverse.sock
  forward s9 -r "$sock:$DP"
  if wait_for 20 test -S "$sock"; then
    mode=$(stat -c '%a %U' "$sock")
    body=$(curl -s -m 10 --unix-socket "$sock" http://x/)
    other=$(sudo -n -u nobody curl -s -m 5 --unix-socket "$sock" http://x/ 2>&1; echo "rc=$?")
    if [ "$mode" = "600 $(id -un)" ] && [[ "$body" == dest-conn-* ]] && [[ "$other" != *dest-conn* ]]; then
      record S9 PASS "reverse unix socket $mode, owner works, nobody refused ($other)"
    else record S9 FAIL "mode=$mode body=$body nobody=$other"; fi
  else record S9 FAIL "reverse socket never appeared"; fi
  kill "$LAST_CLIENT" 2>/dev/null
fi

if selected N1 || selected N1d; then
  python3 "$HELPERS/peer_socket.py" "$W/peer.sock" > "$W/logs/n1-listener.log" 2>&1 &
  PIDS+=($!); wait_for 5 test -S "$W/peer.sock"
  LP=$(free_port); forward n1 -L "$LP:$W/peer.sock"
  if wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/"); then
    if [[ "$body" == *"uid=$(id -u)"* && "$body" == *"terminal"* ]]; then
      record N1 PASS "Unix -L opened by the login session: $body"
    else record N1 FAIL "unexpected peer: $body"; fi
  else record N1 FAIL "no response through -L to Unix socket"; fi
  LP2=$(free_port); "${ET[@]}" -N -L "$LP2:$W/missing.sock" qa > "$W/logs/n1d.log" 2>&1 &
  PIDS+=($!); client=$!
  if wait_for 20 listening "$LP2"; then
    curl -s -m 10 "http://127.0.0.1:$LP2/" >/dev/null; rc=$?
    alive=$(curl -s -m 10 "http://127.0.0.1:$LP/" | grep -c peer)
    if [ "$rc" = 52 ] && kill -0 "$client" 2>/dev/null && [ "$alive" = 1 ]; then
      record N1d PASS "missing socket: curl rc=52, sessions alive"
    else record N1d FAIL "rc=$rc client_alive=$(kill -0 "$client" 2>/dev/null && echo y || echo n) other=$alive"; fi
  else record N1d FAIL "-L to missing socket never listened"; fi
  kill "$client" "$LAST_CLIENT" 2>/dev/null
fi

held_forward() { # held_forward ID STOP_SECONDS EXPECT(deliver|expire)
  local id=$1 stop=$2 expect=$3 rp dp2 before after rc sport fresh
  dp2=$(free_port); rp=$(free_port)
  python3 "$HELPERS/dest_http.py" "$dp2" > "$W/logs/$id-dest.log" 2>&1 &
  PIDS+=($!); wait_for 5 listening "$dp2"
  forward "$id" -r "$rp:127.0.0.1:$dp2"
  local client=$LAST_CLIENT
  wait_for 20 listening "$rp" || { record "$id" FAIL "reverse port $rp never listened"; return; }
  kill -STOP "$client"
  local resets=0
  for sport in $(ss -tnpH | awk -v p="pid=$client," -v e=":$EP" 'index($0,p) && $5 ~ e"$" {n=split($4,a,":"); print a[n]}'); do
    sudo -n ss -K src 127.0.0.1 sport = ":$sport" >/dev/null && resets=$((resets + 1))
  done
  if [ "$resets" -eq 0 ]; then
    kill -CONT "$client"; kill "$client" 2>/dev/null
    record "$id" FAIL "could not reset the client's TCP connection with ss -K"
    return
  fi
  before=$(grep -c accept "$W/logs/$id-dest.log")
  curl -s -m $((stop + 40)) -o "$W/logs/$id-curl.out" -w '%{http_code}' "http://127.0.0.1:$rp/" > "$W/logs/$id-curl.code" 2>/dev/null &
  local curl_pid=$!
  sleep "$stop"
  kill -CONT "$client"
  wait "$curl_pid"; rc=$?
  sleep 5
  after=$(grep -c accept "$W/logs/$id-dest.log")
  if [ "$expect" = deliver ]; then
    if [ "$rc" = 0 ] && grep -q dest-conn "$W/logs/$id-curl.out"; then
      record "$id" PASS "forward accepted during a ${stop}s outage delivered after reattach"
    else record "$id" FAIL "curl rc=$rc body=$(cat "$W/logs/$id-curl.out" 2>/dev/null)"; fi
  else
    fresh=$(curl -s -m 10 "http://127.0.0.1:$rp/")
    if [ "$rc" = 52 ] && [ "$after" = "$before" ] && [[ "$fresh" == dest-conn-* ]]; then
      record "$id" PASS "held forward expired at 30s (curl rc=52), no stray destination connection, new forward OK"
    else record "$id" FAIL "curl rc=$rc accepts before=$before after=$after fresh=$fresh"; fi
  fi
  kill "$client" 2>/dev/null
}
selected N2a && held_forward N2a 4 deliver
selected N2b && held_forward N2b 33 expire

# ---------------------------------------------------------------- root helper groups
if selected S8b; then
  # EternalTerminal #924 through the root helper. An etterminal from before
  # #934 (et@0.0.47) has no TERMINAL_SOCKET_CONNECT, so etserver opens the
  # Unix -L destination itself, as the session user via et-user-socket-helper.
  # The root:GROUP 0660 socket is reachable only if the helper kept the
  # user's supplementary groups when it dropped privileges.
  grp=$(id -Gn | tr ' ' '\n' | grep -vx "$(id -gn)" | head -1)
  PRE=${QA_PRE934_ET:-}
  if [ -z "$PRE" ] && [ -n "$grp" ] && need gh; then
    triple="$(uname -m)-unknown-linux-gnu"
    if gh release download et@0.0.47 -R minpeter/et.rs -p "et-0.0.47-$triple.tar.gz" -D "$W/pre934-dl" >/dev/null 2>&1; then
      tar -xzf "$W"/pre934-dl/*.tar.gz -C "$W/pre934-dl"
      PRE=$(find "$W/pre934-dl" -type f -name et -perm -u+x | head -1)
    fi
  fi
  if [ -z "$grp" ]; then record S8b SKIP "no supplementary group for $(id -un)"
  elif [ -z "$PRE" ]; then record S8b SKIP "no pre-#934 et binary (set QA_PRE934_ET to et 0.0.47)"
  else
    mkdir -p "$W/pre934"; cp "$PRE" "$W/pre934/et"; ln -sf et "$W/pre934/etterminal"
    if ! sudo -n test -S "$W/group.sock"; then
      sudo -n python3 "$HELPERS/group_socket.py" "$W/group.sock" "$grp" > "$W/logs/s8b-listener.log" 2>&1 &
      ROOT_PIDS+=($!)
      wait_for 5 test -S "$W/group.sock"
    fi
    LP=$(free_port)
    "${ET[@]}" --terminal-path "$W/pre934/etterminal" -N -L "$LP:$W/group.sock" qa > "$W/logs/s8b.log" 2>&1 &
    PIDS+=($!); client=$!
    body=; wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/")
    preterm=$(pgrep -u "$(id -u)" -f "^$W/pre934/" | tr '\n' ' ')
    peer=$(sed -n 's/.* pid=\([0-9]*\) .*/\1/p' <<< "$body")
    # The peer must be the helper: the session user, not the etterminal.
    if [[ "$body" == group-socket!* && "$body" == *" uid=$(id -u) "* && "$body" != *" terminal "* ]] \
      && [ -n "$preterm" ] && [ -n "$peer" ] && [[ " $preterm " != *" $peer "* ]]; then
      record S8b PASS "$("$W/pre934/et" --version 2>&1 | head -1) etterminal (no #934): root helper reached root:$grp 0660 socket via supplementary group: $body"
    else record S8b FAIL "body=${body:-none} pre934_etterminal=[${preterm}]"; fi
    kill "$client" 2>/dev/null
  fi
fi

# ---------------------------------------------------------------- cross-version
if selected N1b || selected N1c || selected N1e; then
  OLD=${QA_OLD_ET:-}
  if [ -z "$OLD" ] && need gh; then
    cur=$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO/Cargo.toml" | head -1)
    tag=$(gh release list -R minpeter/et.rs -L 20 --json tagName -q '.[].tagName' | grep '^et@' | grep -vx "et@$cur" | head -1)
    triple="$(uname -m)-unknown-linux-gnu"
    if [ -n "$tag" ] && gh release download "$tag" -R minpeter/et.rs -p "et-${tag#et@}-$triple.tar.gz" -D "$W/old-dl" >/dev/null 2>&1; then
      tar -xzf "$W"/old-dl/*.tar.gz -C "$W/old-dl"
      OLD=$(find "$W/old-dl" -type f -name et -perm -u+x | head -1)
      log "old peer: $tag"
    fi
  fi
  if [ -z "$OLD" ]; then
    selected N1b && record N1b SKIP "no older et binary (set QA_OLD_ET)"
    selected N1c && record N1c SKIP "no older et binary (set QA_OLD_ET)"
    selected N1e && record N1e SKIP "no older et binary (set QA_OLD_ET)"
  else
    mkdir -p "$W/old"; cp "$OLD" "$W/old/et"; ln -sf et "$W/old/etserver"; ln -sf et "$W/old/etterminal"
    "$W/old/et" --version 2>&1 | head -1 > "$EVID/old-version.txt"
    DP3=$(free_port)
    python3 "$HELPERS/dest_http.py" "$DP3" > "$W/logs/x-dest.log" 2>&1 &
    PIDS+=($!); wait_for 5 listening "$DP3"
    if selected N1b; then
      if start_etserver "$W/old/etserver" "$EP_OLD" "$RUN_OLD"; then
        LP=$(free_port)
        "$W/bin/et" -F "$W/sshd/ssh_config" --port "$EP_OLD" --serverfifo "$RUN_OLD/router.sock" --logdir "$W/logs" -N -L "$LP:127.0.0.1:$DP3" qa > "$W/logs/n1b.log" 2>&1 &
        PIDS+=($!); client=$!
        if wait_for 20 listening "$LP" && [[ "$(curl -s -m 10 "http://127.0.0.1:$LP/")" == dest-conn-* ]]; then
          record N1b PASS "old etserver ($(cat "$EVID/old-version.txt")) + new client/etterminal"
        else record N1b FAIL "no forward through old etserver"; fi
        kill "$client" 2>/dev/null
      else record N1b FAIL "old etserver did not start"; fi
    fi
    if selected N1e; then
      # Server upgraded first: old client against the new etserver/etterminal.
      LP=$(free_port)
      "$W/old/et" -F "$W/sshd/ssh_config" --port "$EP" --serverfifo "$RUN/router.sock" --logdir "$W/logs" -N -L "$LP:127.0.0.1:$DP3" qa > "$W/logs/n1e.log" 2>&1 &
      PIDS+=($!); client=$!
      body=; wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/")
      out=$(timeout 30 "$W/old/et" -F "$W/sshd/ssh_config" --port "$EP" --serverfifo "$RUN/router.sock" --logdir "$W/logs" -T --command 'echo N1E-OK' qa 2>&1 < /dev/null; echo "rc=$?")
      if [[ "$body" == dest-conn-* && "$out" == *N1E-OK* && "$out" == *"rc=0" ]]; then
        record N1e PASS "old client ($(cat "$EVID/old-version.txt")) + new etserver/etterminal: command and -L ($body)"
      else record N1e FAIL "old client against new etserver: body=${body:-none} out=${out:-none}"; fi
      kill "$client" 2>/dev/null
    fi
    if selected N1c; then
      LP=$(free_port)
      "${ET[@]}" --terminal-path "$W/old/etterminal" -N -L "$LP:$W/peer.sock" qa > "$W/logs/n1c.log" 2>&1 &
      PIDS+=($!); client=$!
      [ -S "$W/peer.sock" ] || { python3 "$HELPERS/peer_socket.py" "$W/peer.sock" > "$W/logs/n1c-listener.log" 2>&1 & PIDS+=($!); wait_for 5 test -S "$W/peer.sock"; }
      if wait_for 20 listening "$LP" && body=$(curl -s -m 10 "http://127.0.0.1:$LP/") && [[ "$body" == *"uid=$(id -u)"* ]]; then
        # Prove the session's terminal really is the old binary.
        oldterm=$(pgrep -u "$(id -u)" -af "^$W/old/" | head -1)
        if [ -n "$oldterm" ]; then record N1c PASS "new etserver + old etterminal [$oldterm]: $body"
        else record N1c FAIL "forward worked but no old etterminal process was running"; fi
      else record N1c FAIL "no Unix forward with old etterminal (${body:-none})"; fi
      kill "$client" 2>/dev/null
    fi
  fi
fi

# ---------------------------------------------------------------- summary
{
  echo "# et.rs live QA $STAMP"
  echo
  echo "repo: $(git -C "$REPO" rev-parse HEAD)  version: $(cat "$EVID/version.txt")"
  echo
  echo "| Check | Result | Detail |"
  echo "|---|---|---|"
  for r in "${RESULTS[@]}"; do IFS='|' read -r id st detail <<< "$r"; echo "| $id | $st | ${detail//|/\\|} |"; done
} > "$EVID/summary.md"
cat "$EVID/summary.md"
fails=$(printf '%s\n' "${RESULTS[@]}" | grep -c '|FAIL|')
[ "$fails" -eq 0 ]
