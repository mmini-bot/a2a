#!/bin/sh
# Batch thirty-two smoke: the built binary, not the tests.
#
#   1. `a2a stop` asks the daemon through its local API and the process is gone
#      when the command returns (the stop a platform without SIGTERM can make).
#   2. `a2a doctor`'s endpoints row: WARN when the peer has never been reachable
#      from here, PASS when it answers - and the exit status follows FAIL only.
#
# Usage: sh scripts/batch32-smoke.sh <path-to-a2a-binary>
set -eu
BIN=${1:?usage: batch32-smoke.sh <binary>}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
ROOT=$(mktemp -d /tmp/a2a-smoke32.XXXXXX)
echo "root $ROOT"

wait_ready() {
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

D=$ROOT/node
CAP=$ROOT/captain.key
MATE=$ROOT/mate.key
CAP_PUB=$("$BIN" roster keygen --out "$CAP")
MATE_PUB=$("$BIN" roster keygen --out "$MATE")
NODE=$("$BIN" init --data-dir "$D" --node alpha --api 127.0.0.1:17442 \
	--listen 127.0.0.1:19410 --advertise https://127.0.0.1:19410 \
	--coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB")
printf '{"nodes":[%s]}' "$NODE" > "$ROOT/unsigned.json"
"$BIN" roster sign --key "$CAP" --mate-key "$MATE" --in "$ROOT/unsigned.json" --out "$ROOT/roster.json" --data-dir "$D" >/dev/null
"$BIN" roster install "$ROOT/roster.json" --data-dir "$D" >/dev/null

echo "--- 1. a2a stop"
"$BIN" daemon --data-dir "$D" > "$ROOT/daemon.log" 2>&1 &
PID=$!
wait_ready "$D" "$PID"
"$BIN" stop --data-dir "$D" | tee "$ROOT/stop.txt"
CODE=0
wait "$PID" || CODE=$?
[ "$CODE" -eq 0 ] && echo "daemon exit $CODE"
grep -q 'asked the daemon (pid '"$PID"') to stop; it exited after [0-9]* ms' "$ROOT/stop.txt" \
	&& echo "the line names the pid and the elapsed time"
[ ! -e "$D/run/ready.json" ] && echo "readiness removed"

echo "--- 2. doctor: never reachable from here (WARN, not FAIL)"
set +e
"$BIN" doctor --data-dir "$D" > "$ROOT/doctor-warn.txt" 2>&1
CODE=$?
set -e
echo "doctor exit $CODE"
grep -E '^(WARN|FAIL|PASS) +endpoints' "$ROOT/doctor-warn.txt" || grep -i endpoints "$ROOT/doctor-warn.txt" || true
[ "$CODE" -eq 0 ] && echo "the gate stayed open on an endpoint this node cannot reach"

echo "--- 3. doctor: the endpoint answers (PASS)"
"$BIN" daemon --data-dir "$D" > "$ROOT/daemon2.log" 2>&1 &
PID2=$!
wait_ready "$D" "$PID2"
set +e
"$BIN" doctor --data-dir "$D" > "$ROOT/doctor-pass.txt" 2>&1
CODE=$?
set -e
echo "doctor exit $CODE"
grep -i endpoints "$ROOT/doctor-pass.txt" || true
"$BIN" stop --data-dir "$D" >/dev/null
wait "$PID2" || true

echo "root kept for inspection: $ROOT"
