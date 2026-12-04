#!/bin/sh
# Batch twenty-nine smoke: the built binary, not the tests.
#
#   1. the ceremony seal: a real node, a real ceremony, doctor reads the verdict
#   2. the daemon publishes readiness only with both listeners up, says which
#      process answered, leaves the restart marker on a crash, removes it on a
#      clean stop, and removes it (with a reason) on a configuration refusal.
#
# Usage: sh scripts/batch29-smoke.sh <path-to-a2a-binary>
set -eu
BIN=${1:?usage: batch29-smoke.sh <binary>}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
ROOT=$(mktemp -d /tmp/a2a-smoke29.XXXXXX)
echo "root $ROOT"

# wait_ready <data-dir> <pid>: wait until the readiness signal names that pid.
# A file left by an earlier start names another process and is not readiness
# (the daemon checks that too; this is the same rule from the outside).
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

# --- 1. the ceremony seal -------------------------------------------------
D=$ROOT/node
CAP=$ROOT/captain.key
MATE=$ROOT/mate.key
CAP_PUB=$("$BIN" roster keygen --out "$CAP")
MATE_PUB=$("$BIN" roster keygen --out "$MATE")
NODE=$("$BIN" init --data-dir "$D" --node alpha --coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB")
printf '{"nodes":[%s]}' "$NODE" > "$ROOT/unsigned.json"
"$BIN" roster sign --key "$CAP" --mate-key "$MATE" --in "$ROOT/unsigned.json" --out "$ROOT/roster.json" --data-dir "$D" >/dev/null
"$BIN" roster install "$ROOT/roster.json" --data-dir "$D" >/dev/null
echo "--- selftest --ceremony"
"$BIN" selftest --ceremony --data-dir "$D" --work "$ROOT/work" | tee "$ROOT/selftest.txt" | sed -n '1,12p'
echo "--- doctor"
"$BIN" doctor --data-dir "$D" | grep -E "ceremony_selftest|FAIL" || true

# --- 2. daemon lifecycle --------------------------------------------------
S=$ROOT/node2
NODE2=$("$BIN" init --data-dir "$S" --node beta --coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB")
printf '{"nodes":[%s]}' "$NODE2" > "$ROOT/unsigned2.json"
NB=$("$BIN" roster sign --key "$CAP" --mate-key "$MATE" --in "$ROOT/unsigned2.json" --out "$ROOT/roster2.json" --data-dir "$S")
"$BIN" roster install "$ROOT/roster2.json" --data-dir "$S" >/dev/null

: > "$S/run/keepalive"          # what `service install` writes
"$BIN" daemon --data-dir "$S" > "$ROOT/daemon1.log" 2>&1 &
PID1=$!
wait_ready "$S" "$PID1"
echo "--- readiness"
cat "$S/run/ready.json"
echo
echo "--- the API says which process answered"
ADDR=$(cat "$S/run/api.addr")
curl -s -D - -o /dev/null -H "Authorization: Bearer $(cat "$S/run/api.token")" "http://$ADDR/local/v1/peers" | grep -i '^a2a-'
echo "--- crash leaves the restart marker"
kill -9 "$PID1"; wait "$PID1" 2>/dev/null || true
ls "$S/run/keepalive" && echo "marker kept after SIGKILL"
echo "--- restart, then a clean stop removes it"
rm -f "$S/run/ready.json"   # the crashed start's file: stale evidence, not readiness
"$BIN" daemon --data-dir "$S" > "$ROOT/daemon2.log" 2>&1 &
PID2=$!
wait_ready "$S" "$PID2"
kill -TERM "$PID2"
CODE=0
wait "$PID2" || CODE=$?
echo "clean stop exit $CODE"
[ ! -e "$S/run/ready.json" ] && echo "readiness removed"
[ ! -e "$S/run/keepalive" ] && echo "marker removed after a requested stop"

# --- 3. a configuration refusal -----------------------------------------
R=$ROOT/noroster
"$BIN" init --data-dir "$R" --node gamma --coordinator-key "$CAP_PUB" --mate-key "$MATE_PUB" >/dev/null
: > "$R/run/keepalive"
set +e
"$BIN" daemon --data-dir "$R" > "$ROOT/refusal.log" 2>&1
CODE=$?
set -e
echo "--- refusal: exit $CODE"
[ "$CODE" -eq 78 ] && echo "exit 78"
[ ! -e "$R/run/keepalive" ] && echo "marker removed after the refusal"
cat "$R/run/config_refusal.json"; echo
echo "root kept for inspection: $ROOT"
