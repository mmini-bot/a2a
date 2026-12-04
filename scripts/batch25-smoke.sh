#!/bin/sh
# Batch twenty-five binary smoke: a run record is evidence only while the run is
# alive. Runs the real binary, no test harness.
#
#  1. a running daemon writes run/instance.json with its pid and start time,
#     and doctor reports the record as live;
#  2. kill -9 leaves the record behind, and doctor then reports it as stale,
#     naming the pid and the start time - the crash is visible, not silent;
#  3. the next start (a different pid) replaces the stale record;
#  4. a clean stop (SIGTERM) removes it, so the absence of a record means the
#     stop was clean.
set -eu
BIN=${BIN:-/tmp/a2a-b25}
WORK=${WORK:-/tmp/smoke25}
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"

fail() { echo "FAIL: $*"; exit 1; }

"$BIN" roster keygen --out captain.key > captain.pub
"$BIN" roster keygen --out mate.key > mate.pub
CAP=$(cat captain.pub); MATE=$(cat mate.pub)

mkdir a
"$BIN" init --data-dir a --node a --coordinator-key "$CAP" --mate-key "$MATE" > a.entry.json
printf '{"nodes":[' > unsigned.json
cat a.entry.json >> unsigned.json
printf ']}' >> unsigned.json
"$BIN" roster sign --data-dir a --key captain.key --mate-key mate.key --in unsigned.json --out signed.json
"$BIN" roster install --data-dir a signed.json >/dev/null

# wait_record waits for a record that names this run's pid: a record left by an
# earlier run is not it.
wait_record() {
	want=$1
	i=0
	while :; do
		pid=$(sed -n 's/.*"pid": *\([0-9][0-9]*\).*/\1/p' a/run/instance.json 2>/dev/null | head -1)
		[ "$pid" = "$want" ] && return 0
		i=$((i + 1))
		[ "$i" -lt 300 ] || fail "the daemon (pid $want) wrote no run record"
		sleep 0.1
	done
}

echo "=== 1. running"
"$BIN" daemon --data-dir a > daemon1.log 2>&1 &
DPID=$!
wait_record "$DPID"
cat a/run/instance.json; echo
"$BIN" doctor --data-dir a > running.txt 2>&1 || true
grep stale_run_record running.txt
grep -q '^PASS    stale_run_record the run record is live: pid '"$DPID"' ' running.txt ||
	fail "doctor does not report the running daemon's record as live"

echo "=== 2. kill -9"
kill -9 "$DPID" 2>/dev/null || true
wait "$DPID" 2>/dev/null || true
[ -s a/run/instance.json ] || fail "the record did not survive SIGKILL, so this smoke proves nothing"
"$BIN" doctor --data-dir a > after-kill.txt 2>&1 || true
grep stale_run_record after-kill.txt
grep -q '^WARN    stale_run_record stale run record from pid '"$DPID"' started ' after-kill.txt ||
	fail "doctor does not name the killed pid"
grep -q 'no such process' after-kill.txt || fail "doctor does not say the process is gone"

echo "=== 3. restart replaces it"
"$BIN" daemon --data-dir a > daemon2.log 2>&1 &
NPID=$!
[ "$NPID" != "$DPID" ] || fail "the restarted daemon has the same pid, so this step proves nothing"
wait_record "$NPID"
cat a/run/instance.json; echo
grep -q '"pid": '"$NPID" a/run/instance.json || fail "the record still names the old pid"
"$BIN" doctor --data-dir a > running2.txt 2>&1 || true
grep -q '^PASS    stale_run_record the run record is live: pid '"$NPID"' ' running2.txt ||
	fail "doctor does not accept the restarted daemon's record"

echo "=== 4. clean stop"
kill -TERM "$NPID" 2>/dev/null || true
wait "$NPID" 2>/dev/null || true
if [ -e a/run/instance.json ] || [ -e a/run/api.addr ] || [ -e a/run/data_dir ]; then
	echo "FAIL: a clean stop left the run files behind"
	ls a/run
	exit 1
fi
ls a/run
echo SMOKE-OK
