#!/usr/bin/env bash
# S0 PROTOTYPE of Tailscale Services. Scratch code: never merge.
#
# Runs real binaries on loopback: this branch's headscale, upstream's tag, and real
# tailscaled machines in userspace mode.
#
#   part 1  check 1 again, with `tailscale serve --service=svc:web` as the host, set
#           up before the machine is allowed to host the Service
#   part 2  check 4: upstream opens the database the prototype used
#
#   UPSTREAM_SRC=<checkout of v0.30.0-beta.1> s0/lab.sh
#
# Everything lives in a new folder in $TMPDIR; only processes started here are stopped.
set -euo pipefail
cd "$(dirname "$0")/.."
export CGO_ENABLED=0 TS_NO_LOGS_NO_SUPPORT=true
W=$(mktemp -d "${TMPDIR:-/tmp}/s0lab-XXXX")
B=$W/bin
mkdir -p "$B" "$W/hs" "$W/host" "$W/client"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT
say() { printf '\n## %s\n' "$*"; }
run() { printf '$ %s\n' "$*" | sed "s#$W#\$W#g; s#$B/##g"; "$@" 2>&1 | sed "s#$W#\$W#g"; }
fail() { echo "FAILED: $*"; exit 1; }
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

say "build"
go build -o "$B/s0lab-fork" ./cmd/headscale
go build -o "$B/s0lab-fakeca" ./s0/fakeca
go build -o "$B/s0lab-tailscaled" tailscale.com/cmd/tailscaled
go build -o "$B/s0lab-tailscale" tailscale.com/cmd/tailscale
(cd "$UPSTREAM_SRC" && go build -o "$B/s0lab-upstream" ./cmd/headscale)
"$B/s0lab-fork" version | head -2
git -C "$UPSTREAM_SRC" describe --tags --exact-match
"$B/s0lab-upstream" version | head -2

HTTP=$(port) DNS=$(port) CA=$(port) WEB=$(port) SOCKS=$(port)

cat >"$W/policy.json" <<J
{
  "tagOwners": {"tag:waiting": [], "tag:s0-host": []},
  "grants": [{
    "src": ["alice@"],
    "dst": ["100.100.90.10", "fd7a:115c:a1e0::5a0a"],
    "ip":  ["tcp:443"]
  }]
}
J
# The node range is a small one, so that no address here is in use on a tailnet the
# test machine may be on.
cat >"$W/common.yaml" <<Y
server_url: http://127.0.0.1:$HTTP
listen_addr: 127.0.0.1:$HTTP
unix_socket: $W/hs/hs.sock
check_updates: false
noise: {private_key_path: $W/hs/noise.key}
prefixes: {v4: 100.100.90.0/24, v6: "fd7a:115c:a1e0::/48"}
policy: {mode: file, path: $W/policy.json}
derp: {urls: [], paths: [$W/derp.yaml]}
database: {type: sqlite, sqlite: {path: $W/hs/db.sqlite}}
auto_update: {check_client_versions: false}
Y
cat >"$W/derp.yaml" <<Y
regions:
  900:
    regionid: 900
    regioncode: none
    regionname: No relay
    nodes: [{name: none, regionid: 900, hostname: 127.0.0.1, ipv4: 127.0.0.1, derpport: 1}]
Y
SERVICES="services: {enabled: true, sqlite_path: $W/hs/services.sqlite}"
DNS_BASE="dns: {magic_dns: true, base_domain: ts.example.com, override_local_dns: false"
DNS_FORK="$DNS_BASE, certificates: {enabled: true}, challenge: {propagation_timeout: 0s, provider: {name: embedded, listen_addr: \"127.0.0.1:$DNS\", nameserver: ns1.example.com}}}"
{ cat "$W/common.yaml"; echo "$DNS_FORK"; echo "$SERVICES"; } >"$W/fork.yaml"
{ cat "$W/common.yaml"; echo "$DNS_FORK"; } >"$W/half.yaml"
{ cat "$W/common.yaml"; echo "$DNS_BASE}"; } >"$W/upstream.yaml"

HS=0
serve() { # binary config
  "$B/$1" serve -c "$2" >"$W/$1.log" 2>&1 &
  HS=$!
  PIDS+=("$HS")
  for _ in $(seq 100); do
    curl -fs "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && return
    kill -0 "$HS" 2>/dev/null || { cat "$W/$1.log"; fail "$1 did not start"; }
    sleep 0.1
  done
  fail "$1 is not healthy"
}
stop() { kill "$HS"; wait "$HS" || true; }
ts() { local m=$1; shift; "$B/s0lab-tailscale" --socket="$W/$m/ts.sock" "$@"; }

say "start the prototype, a fake CA, a web server and two real machines"
serve s0lab-fork "$W/fork.yaml"
"$B/s0lab-fakeca" -listen "127.0.0.1:$CA" -dns "127.0.0.1:$DNS" -root "$W/ca.pem" >"$W/ca.log" 2>&1 &
PIDS+=($!)
mkdir "$W/www"
echo "hello from svc:web" >"$W/www/index.html"
python3 -m http.server -b 127.0.0.1 -d "$W/www" "$WEB" >/dev/null 2>&1 &
PIDS+=($!)
H=("$B/s0lab-fork" -c "$W/fork.yaml")
"${H[@]}" users create alice >/dev/null
for m in host client; do
  extra=()
  [ $m = client ] && extra=(--socks5-server="127.0.0.1:$SOCKS")
  TS_DEBUG_ACME_DIRECTORY_URL=http://127.0.0.1:$CA/directory \
    "$B/s0lab-tailscaled" --tun=userspace-networking --port=0 --statedir="$W/$m" \
    --socket="$W/$m/ts.sock" "${extra[@]}" >"$W/$m.log" 2>&1 &
  PIDS+=($!)
done
for m in host client; do
  for _ in $(seq 50); do [ -S "$W/$m/ts.sock" ] && break; sleep 0.1; done
done
ts host up --login-server="http://127.0.0.1:$HTTP" --hostname=svchost \
  --auth-key="$("${H[@]}" auth keys create tag:waiting 2>/dev/null)" --timeout=30s
ts client up --login-server="http://127.0.0.1:$HTTP" --hostname=alice-laptop \
  --accept-routes=false --auth-key="$("${H[@]}" auth keys create alice 2>/dev/null)" --timeout=30s

say "part 1: the host runs 'tailscale serve' before it may host the Service"
run ts host serve --service=svc:web --https=443 "http://127.0.0.1:$WEB"
get() { curl -sS --max-time "$1" --cacert "$W/ca.pem" --socks5-hostname "127.0.0.1:$SOCKS" \
  -w 'verify=%{ssl_verify_result} http=%{http_code} time=%{time_total}s\n' https://web.ts.example.com/; }
echo "before approval:"
get 4 2>&1 && fail "the Service answered before its host was approved"
echo "approve: tag the machine tag:s0-host"
"${H[@]}" nodes tags set svchost tag:s0-host --force >/dev/null
start=$(date +%s)
for i in $(seq 30); do
  if out=$(get 40 2>&1); then break; fi
  echo "  try $i after $(($(date +%s) - start))s: $out"
  sleep 1
done
echo "after approval, $(($(date +%s) - start))s:"
run get 40
ts client debug prefs | grep -E '"RouteAll"'
run ts client dns query web.ts.example.com A
cat "$W/ca.log"
HOSTIP=$(ts host ip -4)
echo "the web server's own port on the host, outside the grant ($HOSTIP:<port>):"
curl -sS --max-time 4 --socks5-hostname "127.0.0.1:$SOCKS" "http://$HOSTIP:$WEB/" 2>&1 \
  && fail "the grant opened the host" || true

say "part 2: the prototype's databases"
"${H[@]}" nodes list
"${H[@]}" users list
stop
ls "$W/hs"
python3 s0/schema.py "$W/hs/services.sqlite" services starts
python3 s0/schema.py "$W/hs/db.sqlite" >"$W/schema.before"
python3 s0/schema.py "$W/hs/db.sqlite" users nodes >"$W/rows.before"

say "upstream refuses the fork's lines"
for c in fork half; do
  echo "$c.yaml:"
  if timeout 20 "$B/s0lab-upstream" serve -c "$W/$c.yaml" >"$W/refuse.log" 2>&1; then
    fail "upstream accepted $c.yaml"
  fi
  sed "s#$W#\$W#g" "$W/refuse.log" | tail -4
done

say "control: upstream refuses an extra table in the main database"
mkdir "$W/extra"
cp "$W"/hs/db.sqlite* "$W/extra/"
python3 -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[1]); d.execute("CREATE TABLE services (name TEXT)"); d.commit()' "$W/extra/db.sqlite"
sed "s#$W/hs/db.sqlite#$W/extra/db.sqlite#" "$W/upstream.yaml" >"$W/extra.yaml"
if timeout 20 "$B/s0lab-upstream" serve -c "$W/extra.yaml" >"$W/refuse.log" 2>&1; then
  fail "upstream accepted an extra table"
fi
sed "s#$W#\$W#g" "$W/refuse.log" | tail -4

say "check 4: upstream opens the database once the fork's lines are gone"
echo '$ diff fork.yaml upstream.yaml'
diff "$W/fork.yaml" "$W/upstream.yaml" | sed "s#$W#\$W#g" || true
serve s0lab-upstream "$W/upstream.yaml"
U=("$B/s0lab-upstream" -c "$W/upstream.yaml")
curl -fsS "http://127.0.0.1:$HTTP/version"
echo
for _ in $(seq 40); do
  [ "$("${U[@]}" nodes list -o json | grep -c '"connected": *true')" = 2 ] && break
  sleep 0.5
done
"${U[@]}" nodes list
"${U[@]}" users list
grep -iE ' (WRN|ERR|FTL) |level=(warn|error|fatal)' "$W/s0lab-upstream.log" | sed "s#$W#\$W#g" || echo "no warnings or errors in upstream's log"
stop
python3 s0/schema.py "$W/hs/db.sqlite" >"$W/schema.after"
python3 s0/schema.py "$W/hs/db.sqlite" users nodes >"$W/rows.after"
echo "schema objects: $(wc -l <"$W/schema.before") lines before, $(wc -l <"$W/schema.after") after"
sha256sum "$W/schema.before" "$W/schema.after" | sed "s#$W/##"
cmp "$W/schema.before" "$W/schema.after" && echo "the schema is identical"
[ "$(grep -c '^nodes' "$W/rows.before")" = "$(grep -c '^nodes' "$W/rows.after")" ] || fail "nodes were lost"
ls "$W/hs"

say "ALL PASSED"
