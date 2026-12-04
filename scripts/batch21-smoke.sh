#!/bin/sh
# Batch twenty-one binary smoke: a fresh node names the sequence it bootstraps
# from, and a node that does not is refused. Runs the real binary, no daemon.
set -eu
BIN=${BIN:-/tmp/a2a-b21}
WORK=${WORK:-/tmp/smoke21}
rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"

"$BIN" roster keygen --out captain.key > captain.pub
"$BIN" roster keygen --out mate.key > mate.pub
CAP=$(cat captain.pub); MATE=$(cat mate.pub)

mkdir a z
"$BIN" init --data-dir a --node a --coordinator-key "$CAP" --mate-key "$MATE" > a.entry.json
"$BIN" init --data-dir z --node z --coordinator-key "$CAP" --mate-key "$MATE" > z.entry.json

if [ "$(printf '{\"nodes\":[' ; cat a.entry.json ; printf ', ' ; cat z.entry.json ; printf ']}')" ]; then :; fi
printf '{"nodes":[' > unsigned1.json
cat a.entry.json >> unsigned1.json
printf ', ' >> unsigned1.json
cat z.entry.json >> unsigned1.json
printf ']}' >> unsigned1.json

"$BIN" roster sign --data-dir a --key captain.key --mate-key mate.key \
    --in unsigned1.json --out signed1.json
echo "--- install seq 1 on a"
"$BIN" roster install --data-dir a signed1.json

# a second version on top of the first: the same membership, seq 2
"$BIN" roster sign --data-dir a --key captain.key --mate-key mate.key \
    --in unsigned1.json --out signed2.json
echo "--- install seq 2 on a"
"$BIN" roster install --data-dir a signed2.json

echo "--- a fresh node offered seq 2 without naming where it joins (must be refused)"
set +e
"$BIN" roster install --data-dir z signed2.json
RC=$?
set -e
[ "$RC" -ne 0 ] || { echo "FAIL: a fresh node accepted seq 2 without naming it"; exit 1; }
echo "refused as intended (exit $RC)"

echo "--- the same node, naming seq 2"
"$BIN" roster install --data-dir z --bootstrap-seq 2 signed2.json
cat z/roster/bootstrap.json; echo

echo "--- doctor on a (the installed node)"
"$BIN" doctor --data-dir a; echo "doctor a exit $?"

echo "--- doctor on z (joined mid-chain)"
set +e
"$BIN" doctor --data-dir z > z.doctor.txt 2>&1
echo "doctor z exit $?"
grep -i 'roster_chain' z.doctor.txt || true
set -e
echo SMOKE-OK
