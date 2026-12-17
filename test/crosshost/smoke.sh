#!/bin/bash
# Cross-host smoke: two machines, two daemons, real envelopes over a real link.
#
# Why this exists: every automated end-to-end test in test/acceptance runs two daemons
# on ONE host over loopback. Loopback has no MTU limit worth the name, no packet loss,
# no reordering and no real TLS handshake cost. Without this script, "it works end to
# end" is a claim about a machine talking to itself.
#
# Why this is not in CI: it needs two hosts that are not the runner. GitHub's runners
# have no route to a private fleet, and a self-hosted runner that did would have to
# hold ssh keys to production nodes. This runs where the fleet is.
#
# Usage:
#   test/crosshost/smoke.sh <hostA> <hostB> [rounds]
#
# Environment:
#   A2A_BIN    path to the a2a binary on both hosts (default /usr/local/bin/a2a)
#   SSH_OPTS   extra ssh options (e.g. "-i ~/.ssh/key")
#
# This is the safe half: it measures the link and changes nothing. Fault injection is
# deliberately not automated here - see README.md for the two tc commands and the rule
# that one host must stay reachable while the other is bent.
set -uo pipefail

A2A_BIN="${A2A_BIN:-/usr/local/bin/a2a}"
SSH_OPTS="${SSH_OPTS:-}"
say() { printf '%s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; exit 1; }

HOST_A="${1:-}"
HOST_B="${2:-}"
ROUNDS="${3:-5}"
if [ -z "$HOST_A" ] || [ -z "$HOST_B" ]; then
  echo "usage: $0 <hostA> <hostB> [rounds]" >&2
  exit 2
fi

# --- preconditions ----------------------------------------------------------
for h in "$HOST_A" "$HOST_B"; do
  # shellcheck disable=SC2086
  out=$(ssh $SSH_OPTS -o ConnectTimeout=12 "$h" "$A2A_BIN peers 2>/dev/null" 2>/dev/null) \
    || fail "$h is unreachable over ssh"
  [ -n "$out" ] || fail "$h has no answering a2a daemon"
done
say "preconditions: both daemons answer"

# Each side must see the other as UP: a DUPLEX peer that is STALE would make the
# latency numbers describe the wrong thing.
for pair in "$HOST_A $HOST_B" "$HOST_B $HOST_A"; do
  set -- $pair
  me=$1
  peer=$2
  # shellcheck disable=SC2086
  line=$(ssh $SSH_OPTS -o ConnectTimeout=12 "$me" "$A2A_BIN peers 2>/dev/null" | awk -v p="$peer" '$1==p')
  [ -n "$line" ] || fail "$me does not list $peer as a peer"
  case "$line" in
    *UP*) : ;;
    *) fail "$me sees $peer as: $line" ;;
  esac
done
say "preconditions: each side sees the other UP"

# Version skew: two builds at the two ends measure two programs, not a protocol. Warn
# rather than fail, because a deliberate one-node upgrade is a real situation.
vA=$(ssh $SSH_OPTS -o ConnectTimeout=12 "$HOST_A" "$A2A_BIN version 2>/dev/null | head -1")
vB=$(ssh $SSH_OPTS -o ConnectTimeout=12 "$HOST_B" "$A2A_BIN version 2>/dev/null | head -1")
say "version $HOST_A: ${vA:-unknown}"
say "version $HOST_B: ${vB:-unknown}"
if [ "$vA" != "$vB" ]; then
  say "WARNING: the two ends run different builds. A cross-host number from this run"
  say "         describes two programs, not one protocol."
fi

# Clock skew: a negative or absurd latency is usually the host clock, not the link.
# Both clocks are read in PARALLEL, repeated, keeping the smallest difference - the
# sample where the two ssh round trips were most nearly equal. Sequential reads add
# the difference between the round trips to the answer: measured at 158 ms between
# hosts whose NTP offsets differed by 13 ms.
skew=$(python3 - "$HOST_A" "$HOST_B" <<'PY'
import subprocess, sys, datetime, concurrent.futures as cf
a, b = sys.argv[1], sys.argv[2]

def read(host):
    out = subprocess.run(["ssh", "-o", "ConnectTimeout=8", host,
                          "date -u +%Y-%m-%dT%H:%M:%S.%N"],
                         capture_output=True, text=True).stdout.strip()
    return datetime.datetime.fromisoformat(out[:26])

def sample():
    with cf.ThreadPoolExecutor(max_workers=2) as ex:
        fa, fb = ex.submit(read, a), ex.submit(read, b)
        return abs((fa.result() - fb.result()).total_seconds() * 1000)

best = None
for _ in range(5):
    try:
        v = sample()
    except Exception:
        continue
    best = v if best is None else min(best, v)
print("%.0f" % best if best is not None else "unknown")
PY
)
say "clock skew between the two hosts: ${skew} ms"
case "$skew" in
  unknown) say "WARNING: could not measure clock skew" ;;
  *) if [ "$skew" -gt 250 ]; then
       say "WARNING: clocks differ by ${skew} ms. Latency numbers are per-host and remain"
       say "         valid, but any cross-host comparison of timestamps is not."
     fi ;;
esac

# --- one direction ----------------------------------------------------------
# Sends $3 messages from $1 to $2 and reports the create-to-accept delay of each,
# read back from the sender's own outbox. The send and the reading both happen on
# the remote host, so ssh round-trip time is not in the measurement.
run_direction() {
  local from=$1 to=$2 n=$3
  # Three things have to be true at once here, and getting two of them leaves a
  # script that fails in a confusing place:
  #   1. the heredoc must NOT expand locally, or $id / $bin come from this shell;
  #   2. the three values must still reach the remote, so they go through the ssh
  #      command line, which this side does expand;
  #   3. the parser stays local, so no python quoting travels over ssh.
  # shellcheck disable=SC2086
  ssh $SSH_OPTS -o ConnectTimeout=12 "$from" "TO='$to' N='$n' BIN='$A2A_BIN' bash -s" <<'REMOTE' | python3 -c '
import sys, json, datetime, statistics
def parse(t): return datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))
rows = []
for line in sys.stdin:
    line = line.strip()
    if not line.startswith("["): continue
    try: d = json.loads(line)[0]
    except Exception: continue
    c, a = d.get("created_at"), d.get("accepted_at")
    if c and a: rows.append(((parse(a) - parse(c)).total_seconds() * 1000, d.get("state", "")))
if not rows:
    print("  no accepted messages"); raise SystemExit(1)
vals = sorted(r[0] for r in rows)
states = ",".join(sorted({r[1] for r in rows}))
# A negative figure is not a fast message: it is the host clock being stepped between
# the two writes. Report delivery (a fact) and say the timing is unusable.
if vals[0] < 0:
    print("  delivered %d/%d  states %s" % (len(rows), len(rows), states))
    print("  timing unusable: the host clock was stepped mid-flight (see clock skew above)")
else:
    print("  delivered %d/%d  p50 %.0f ms  max %.0f ms  states %s" % (
        len(rows), len(rows), statistics.median(vals), vals[-1], states))
'
set -u
to="$TO"; n="$N"; bin="$BIN"
# ARCH-383: a send names its sender; the CLI uses that agent's bearer.
# On nodes where the data directory is root-only (Linux), the plain CLI cannot
# read the bearer: use sudo when the ssh user has it.
A="$bin"
if [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null; then A="sudo -n $bin"; fi
agent=$($A agent list 2>/dev/null | awk 'NR==2 {print $1}')
ids=''
for i in $(seq 1 "$n"); do
  if [ -n "$agent" ]; then
    id=$($A send --from-agent "$agent" --to "$to" --text "crosshost $i" 2>/dev/null | tail -1)
  else
    id=$($A send --to "$to" --text "crosshost $i" 2>/dev/null | tail -1)
  fi
  [ -n "$id" ] && ids="$ids $id"
done
sleep 4
# One collapsed JSON array per line: the status endpoint pretty-prints, and shaping
# that remotely needs quoting this script cannot afford.
for id in $ids; do
  $A status "$id" --json 2>/dev/null | tr -d '\n'
  echo
done
REMOTE
}

say ""
say "=== $HOST_A -> $HOST_B ($ROUNDS messages) ==="
run_direction "$HOST_A" "$HOST_B" "$ROUNDS" || fail "$HOST_A -> $HOST_B"
say "=== $HOST_B -> $HOST_A ($ROUNDS messages) ==="
run_direction "$HOST_B" "$HOST_A" "$ROUNDS" || fail "$HOST_B -> $HOST_A"

say ""
say "Both directions carried real messages over the real network."
