#!/bin/sh
# Batch thirty smoke: the built binary, not only the packages.
#
# What a Windows node would prove - that the SCM starts the process, restarts a
# crash and leaves a refusal alone - cannot be proved here: this host has no
# Service Control Manager, and the report says so rather than papering over it.
# What this smoke does prove on this host:
#
#   1. `a2a selftest --ceremony` still passes: the roster, the three daemons and
#      the wire are untouched by this batch;
#   2. a real node starts, publishes its readiness signal, stops on SIGTERM with
#      exit 0 and leaves no run record behind (the console form, unchanged);
#   3. `a2a daemon --service` fails by name before it starts anything, instead
#      of running a daemon no supervisor owns;
#   4. the console refusal is still exit 78 and never mentions the service
#      manager;
#   5. `a2a service status` over a staged root reports "not installed" and
#      touches no real unit directory.
set -eu
cd "$(dirname "$0")/.."

BIN=${BIN:-/tmp/a2a-b30}
ROOT=${ROOT:-/tmp/a2a-b30-smoke}
rm -rf "$ROOT"
mkdir -p "$ROOT"

wait_ready() { # dir pid
	i=0
	while [ $i -lt 400 ]; do
		if [ -f "$1/run/ready.json" ] && grep -q '"pid": '"$2"',' "$1/run/ready.json"; then
			return 0
		fi
		sleep 0.05
		i=$((i+1))
	done
	echo "no readiness signal naming pid $2 in $1" >&2
	return 1
}

echo "== build"
CGO_ENABLED=0 go build -o "$BIN" ./cmd/a2a
echo "built $BIN"

echo
echo "== 1. the ceremony seal"
D=$ROOT/node
CAP=$ROOT/captain.key
MATE=$ROOT/mate.key
CAP_PUB=$("$BIN" roster keygen --out "$CAP")
MATE_PUB=$("$BIN" roster keygen --out "$MATE")
NODE=$("$BIN" init --data-dir "$D" --node alpha --coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB" --api 127.0.0.1:0)
printf '{"nodes":[%s]}' "$NODE" > "$ROOT/unsigned.json"
"$BIN" roster sign --key "$CAP" --mate-key "$MATE" --in "$ROOT/unsigned.json" --out "$ROOT/roster.json" --data-dir "$D" >/dev/null
"$BIN" roster install "$ROOT/roster.json" --data-dir "$D" >/dev/null
"$BIN" selftest --ceremony --data-dir "$D" --work "$ROOT/work" | tee "$ROOT/selftest.txt" | sed -n '1,10p'
grep -q '^PASS' "$ROOT/selftest.txt" || { echo "FAIL: the ceremony seal did not pass"; exit 1; }

echo
echo "== 2. a real node: start, readiness, SIGTERM, clean stop"
S=$ROOT/node2
NODE2=$("$BIN" init --data-dir "$S" --node beta --coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB" --api 127.0.0.1:0)
printf '{"nodes":[%s]}' "$NODE2" > "$ROOT/unsigned2.json"
"$BIN" roster sign --key "$CAP" --mate-key "$MATE" --in "$ROOT/unsigned2.json" --out "$ROOT/roster2.json" --data-dir "$S" >/dev/null
"$BIN" roster install "$ROOT/roster2.json" --data-dir "$S" >/dev/null
: > "$S/run/keepalive" # what `service install` writes on the other platforms
"$BIN" daemon --data-dir "$S" > "$ROOT/daemon.log" 2>&1 &
PID=$!
wait_ready "$S" "$PID"
echo "ready: $(tr -d '\n' < "$S/run/ready.json")"
kill -TERM "$PID"
if ! wait "$PID"; then echo "FAIL: the daemon exited non-zero after SIGTERM"; cat "$ROOT/daemon.log"; exit 1; fi
[ ! -e "$S/run/instance.json" ] || { echo "FAIL: the run record survived a clean stop"; exit 1; }
[ ! -e "$S/run/keepalive" ] || { echo "FAIL: the restart marker survived a requested stop"; exit 1; }
echo "OK: started, served, stopped with exit 0, record and marker removed"

echo
echo "== 3. daemon --service without a service control manager"
E=$ROOT/empty
mkdir -p "$E"
set +e
out=$("$BIN" daemon --service --data-dir "$E" 2>&1)
code=$?
set -e
echo "exit $code"
echo "$out" | sed 's/^/  /'
[ "$code" -ne 0 ] || { echo "FAIL: daemon --service reported success with no SCM"; exit 1; }
echo "$out" | grep -qi "service control manager" || { echo "FAIL: the refusal does not name the service control manager"; exit 1; }
[ ! -e "$E/run/daemon.lock" ] || { echo "FAIL: daemon --service locked a data directory without a dispatcher"; exit 1; }
echo "OK: refused by name, nothing started"

echo
echo "== 4. the console form still refuses a broken configuration with 78"
set +e
out=$("$BIN" daemon --data-dir "$E" 2>&1)
code=$?
set -e
echo "exit $code"
echo "$out" | sed 's/^/  /'
[ "$code" -eq 78 ] || { echo "FAIL: the console refusal exited $code; want 78"; exit 1; }
case "$out" in
*"service control manager"*) echo "FAIL: the console form mentioned the service manager"; exit 1 ;;
esac
echo "OK: exit 78, no service manager in sight"

echo
echo "== 5. service status over a staged root"
set +e
out=$("$BIN" service status --prefix "$ROOT/staged" --data-dir "$S" 2>&1)
code=$?
set -e
echo "exit $code"
echo "$out" | sed 's/^/  /'
[ "$code" -ne 0 ] || { echo "FAIL: status over a staged root reported a healthy service"; exit 1; }
echo "$out" | grep -q "not installed" || { echo "FAIL: status did not say the service is not installed"; exit 1; }
echo "OK: not installed, exit $code"

echo
echo "smoke: PASS"
