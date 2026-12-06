#!/bin/sh
# Rollback drain barrier for the L3 boundary (design section 5).
#
# Removing the L3 entries from the receiver allow-list is not enough to roll a
# node back to a responder that does not understand references: a reference or
# an outcome already queued would be answered as text by the old build. This
# script refuses to start that build until both stores are drained or
# quarantined:
#
#   * daemon outbox rows whose envelope carries an L3 marker and whose state is
#     not final;
#   * responder journal rows with l3=1 in a non-terminal state.
#
# It polls for a quiet period (default 60 s) before it gives up. With --start
# it execs the old responder only after the stores are clear; without it, exit
# 0 is the operator's permission to start it by hand.
#
# Usage:
#   rollback-l3-drain.sh --data-dir DIR [--data-dir DIR ...] \
#       [--responder-db PATH] [--quiet-seconds N] [--start CMD ...]

set -eu

DATA_DIRS=""
DB=""
QUIET=60
START=""

while [ $# -gt 0 ]; do
    case "$1" in
        --data-dir) shift; DATA_DIRS="$DATA_DIRS
$1" ;;
        --responder-db) shift; DB="$1" ;;
        --quiet-seconds) shift; QUIET="$1" ;;
        --start) shift; START="$*"; break ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "rollback-l3-drain: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ -z "$(printf '%s' "$DATA_DIRS" | tr -d '[:space:]')" ]; then
    echo "rollback-l3-drain: at least one --data-dir is required" >&2
    exit 2
fi

# One pass returns "clear" or a line per pending item. The JSON is parsed with
# python3 rather than grep so a state and a marker are read as fields, not as
# substrings that a comment could fake.
pending() {
    python3 - "$DB" $DATA_DIRS <<'PY'
import json, os, sqlite3, sys

db = sys.argv[1]
dirs = [d for d in sys.argv[2:] if d]

FINAL = {"DONE", "PROCESSED", "REJECTED", "FAILED_OUTCOME",
         "FAILED_UNDELIVERED", "UNPROCESSABLE"}
ACTIVE = {"ACKING", "ACKED", "THINKING", "DRAFTED", "SENDING", "ANSWERED",
          "RECORDING", "COMPLETING", "RECONCILING"}

def marker_in(value):
    if isinstance(value, dict):
        ct = value.get("content_type") or ""
        if isinstance(ct, str) and "vnd.a2a.l3" in ct:
            return True
        return any(marker_in(v) for v in value.values())
    if isinstance(value, list):
        return any(marker_in(v) for v in value)
    return False

found = 0
for data in dirs:
    outbox = os.path.join(data, "state", "outbox")
    if os.path.isdir(outbox):
        for name in sorted(os.listdir(outbox)):
            if not name.endswith(".json"):
                continue
            path = os.path.join(outbox, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    row = json.load(fh)
            except (OSError, ValueError):
                print("unreadable outbox row: %s" % path)
                found += 1
                continue
            state = str(row.get("state") or "")
            envelope = row.get("envelope")
            if state not in FINAL and marker_in(envelope):
                print("pending outbox: %s state=%s" % (path, state or "?"))
                found += 1

if db and os.path.exists(db):
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
        rows = conn.execute(
            "select id,state from messages where l3=1").fetchall()
        conn.close()
    except sqlite3.Error as exc:
        print("unreadable responder journal: %s" % exc)
        found += 1
        rows = []
    for msg_id, state in rows:
        if state in ACTIVE:
            print("pending responder row: %s state=%s" % (msg_id, state))
            found += 1

sys.exit(1 if found else 0)
PY
}

deadline=$(( $(date +%s) + QUIET ))
while :; do
    if output=$(pending); then
        if [ -n "$START" ]; then
            exec $START
        fi
        exit 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
        echo "$output" >&2
        echo "rollback-l3-drain: L3 traffic is still in flight; the old responder is not started" >&2
        exit 1
    fi
    sleep 2
done
