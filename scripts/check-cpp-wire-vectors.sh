#!/usr/bin/env bash
# Cross-check fixtures/wire.json against upstream's C++ protobuf.
#
# Fetches proto/ET.proto and proto/ETerminal.proto from MisterTea/EternalTerminal
# at the ledger's classified tip (the newest `- sha:` row in
# .github/upstream-ledger.yml) and at et-v7.1.1 (a8318ca, before #934/#936),
# compiles scripts/wire-vectors/vectors.cc against both with protoc + g++
# + libprotobuf, then requires every vector it prints to equal wire.json.
# Needs: curl, protoc, g++, libprotobuf-dev (pkg-config protobuf), python3.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
OLD_REF=a8318ca4598756ca3c5f4711cce12a65faeff57d   # et-v7.1.1
NEW_REF=${UPSTREAM_REF:-$(sed -n 's/^  - sha: \([0-9a-f]\{40\}\)$/\1/p' "$REPO/.github/upstream-ledger.yml" | tail -1)}
PROTOC=${PROTOC:-protoc}
for tool in curl "$PROTOC" g++ pkg-config python3; do
  command -v "$tool" >/dev/null || { echo "check-cpp-wire-vectors: $tool missing" >&2; exit 2; }
done
pkg-config --exists protobuf || { echo "check-cpp-wire-vectors: libprotobuf-dev missing" >&2; exit 2; }

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
# fetch REF DIR SUFFIX: the old copy is renamed (package etold, ETold.proto,
# ETerminalold.proto) so both generations link into one binary.
fetch() {
  mkdir -p "$W/$2"
  for f in ET ETerminal; do
    curl -fsSL --retry 3 --retry-delay 2 "https://raw.githubusercontent.com/MisterTea/EternalTerminal/$1/proto/$f.proto" \
      | sed -e "s/^package et;/package et$3;/" -e "s/^import \"ET.proto\";/import \"ET$3.proto\";/" \
      > "$W/$2/$f$3.proto"
  done
  (cd "$W/$2" && "$PROTOC" --cpp_out=. "ET$3.proto" "ETerminal$3.proto")
}
fetch "$NEW_REF" new ""
fetch "$OLD_REF" old old
grep -q 'supports_socket_connect = 9' "$W/new/ETerminal.proto" || { echo "upstream $NEW_REF lacks #934 fields" >&2; exit 1; }
grep -q 'serverSoftware = 7' "$W/new/ET.proto" || { echo "upstream $NEW_REF lacks #936 fields" >&2; exit 1; }
grep -q 'X11ForwardRequest x11 = 9' "$W/new/ETerminal.proto" || { echo "upstream $NEW_REF lacks #935 fields" >&2; exit 1; }

cp "$REPO/scripts/wire-vectors/vectors.cc" "$W/"
# shellcheck disable=SC2046
g++ -std=c++17 -O0 -I"$W" -o "$W/vectors" "$W/vectors.cc" \
  "$W"/new/ET.pb.cc "$W"/new/ETerminal.pb.cc "$W"/old/ETold.pb.cc "$W"/old/ETerminalold.pb.cc \
  $(pkg-config --cflags --libs protobuf)

ETRS=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["proto_terminaluserinfo_etrs_socket_connect"])' "$REPO/fixtures/wire.json")
ETRS_X11=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["proto_initialpayload_etrs_flowcontrol_x11"])' "$REPO/fixtures/wire.json")
"$W/vectors" "$ETRS" "$ETRS_X11" > "$W/out.txt"
python3 - "$REPO/fixtures/wire.json" "$W/out.txt" <<'PY'
import json, sys
wire = json.load(open(sys.argv[1]))
expected = {
    "proto_connectrequest_clientsoftware",
    "proto_connectresponse_challenge_serversoftware",
    "proto_connectresponse_newclient_serversoftware",
    "proto_terminaluserinfo_socket_connect",
    "proto_terminaluserinfo_supports_socket_connect",
    "router_terminal_socket_connect",
    "proto_initialpayload_x11",
    "proto_initialresponse_x11_ready",
}
bad = 0
seen = set()
for line in open(sys.argv[2]):
    key, value = line.split()
    seen.add(key)
    ok = wire.get(key) == value
    bad += not ok
    print(f"{'ok  ' if ok else 'DIFF'} {key}" + ("" if ok else f"\n  c++  {value}\n  json {wire.get(key)}"))
for key in sorted(expected - seen):
    bad += 1
    print(f"MISSING {key} (vectors.cc did not emit it)")
sys.exit(1 if bad else 0)
PY
echo "check-cpp-wire-vectors: OK (upstream ${NEW_REF:0:7} vs et-v7.1.1, old/new C++ parse each other and et.rs bytes)"
