#!/bin/sh
# Batch twenty-eight binary smoke: the run record is written by the real
# binary, in the directory shapes an operator has.
#
#  1. a running daemon writes run/instance.json with its pid, start time, data
#     directory, binary and the time it was written, and doctor reports it live;
#  2. kill -9 leaves the record behind, and doctor names the pid that died;
#  3. the next start replaces it with the new pid;
#  4. a clean stop (SIGTERM) removes it;
#  5. a data directory with no run/ at all still starts, creates run/, and
#     leaves a record - the case this batch exists for.
set -eu
BIN=${BIN:-/tmp/a2a-b28}
WORK=${WORK:-/tmp/smoke28}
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

# wait_record waits for a record naming this run's pid.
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
grep -q '"written_at"' a/run/instance.json || fail "the record carries no written_at"
grep -q '"binary"' a/run/instance.json || fail "the record carries no binary"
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

echo "=== 4. clean stop"
kill -TERM "$NPID" 2>/dev/null || true
wait "$NPID" 2>/dev/null || true
if [ -e a/run/instance.json ] || [ -e a/run/api.addr ] || [ -e a/run/data_dir ]; then
	echo "FAIL: a clean stop left the run files behind"
	exit 1
fi
echo "no run files after SIGTERM"

echo "=== 5. a data directory with no run/"
rm -rf a/run
"$BIN" daemon --data-dir a > daemon3.log 2>&1 &
RPID=$!
i=0
while [ ! -f a/run/instance.json ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || { echo "FAIL: no record after the 0.1 s x 100 wait"; cat daemon3.log; exit 1; }
	sleep 0.1
done
wait_record "$RPID"
[ -d a/run ] || fail "the daemon did not create run/"
cat a/run/instance.json; echo
"$BIN" doctor --data-dir a > recreated.txt 2>&1 || true
grep -q '^PASS    stale_run_record the run record is live: pid '"$RPID"' ' recreated.txt ||
	fail "doctor does not accept the record written into the recreated run/"
kill -TERM "$RPID" 2>/dev/null || true
wait "$RPID" 2>/dev/null || true

echo "SMOKE-OK"
