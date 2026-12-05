import argparse
import json
import os
import sqlite3
import sys
import time

from a2a_responder import IO, Responder, config, roster


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "doctor", "watchdog"):
        commands.add_parser(name).add_argument("--json", action="store_true")
    commands.add_parser("reconcile").add_argument("--rollback", action="store_true")
    dismiss = commands.add_parser("dismiss")
    dismiss.add_argument("msg_id")
    dismiss.add_argument("--reason-file", default="-")
    args = parser.parse_args()
    c = config(os.environ)
    os.umask(0o077)
    if args.command in ("status", "watchdog"):
        reader = Responder.__new__(Responder)
        import threading
        reader.c, reader.now = c, time.time
        reader.stop, reader.mutex = threading.Event(), threading.RLock()
        reader.db = sqlite3.connect("file:" + __import__("pathlib").Path(
            c["A2A_RESPONDER_DB"]).resolve().as_posix() + "?mode=ro", uri=True)
        reader.db.row_factory = sqlite3.Row
        reader.last_ok, reader.last_error, reader.inflight = None, "", None
        try:
            result = reader.snapshot()
        finally:
            reader.db.close()
        if args.command == "watchdog":
            from pathlib import Path
            try:
                heartbeat = json.loads((c["state"] / "heartbeat.json").read_text(encoding="utf-8"))
                stale = time.time() - heartbeat["ts"] > 120
            except (OSError, ValueError, KeyError):
                stale = True
            result = {"heartbeat_stale": stale, "old": result["old"],
                      "flagged": Path(c["A2A_ALERT_FILE"]).exists()}
            print(json.dumps(result))
            return int(any(result.values()))
        heartbeat = c["state"] / "heartbeat.json"
        if heartbeat.exists():
            live = json.loads(heartbeat.read_text(encoding="utf-8"))
            for key in ("state", "inflight", "last_ok", "last_error"):
                result[key] = live[key]
        print(json.dumps(result))
        return 0
    if args.command == "doctor":
        io = IO(c)
        roster(c["A2A_ROSTER_PATH"], c["ROSTER_MAX_AGE"], time.time())
        identity = io.api("whoami")
        disabled = not io.job_enabled()
        inbox = io.api("inbox", "--wait", "0")
        result = {"scope_ok": identity.get("scope") == c["A2A_SCOPE"],
                  "cron_disabled": disabled, "inbox_ok": inbox["status"] == 200,
                  "ownerless_taken": [row["msg_id"] for row in inbox.get("rows", [])
                                      if row.get("state") == "TAKEN" and not row.get("taken_claim")]}
        print(json.dumps(result))
        return int(not all(result[key] for key in ("scope_ok", "cron_disabled", "inbox_ok")))
    responder = Responder(c)
    try:
        if args.command == "dismiss":
            if args.reason_file == "-":
                reason = sys.stdin.read().strip()
            else:
                from pathlib import Path
                reason = Path(args.reason_file).read_text(encoding="utf-8").strip()
            rows = responder.query("SELECT * FROM messages WHERE id=? AND state='PARKED'", (args.msg_id,))
            if not rows or not reason:
                return 1
            responder.change(rows[0], "DISMISSED", reason=reason)
            return 0
        if args.rollback:
            responder.rollback()
        else:
            responder.startup()
            responder.maintenance()
            for row in responder.query("SELECT * FROM messages ORDER BY created"):
                while row["state"] in ("ACKED", "THINKING", "DRAFTED", "SENDING", "ANSWERED", "RECORDING"):
                    if row["retry_at"] > time.time():
                        break
                    responder.step(row)
                    row = responder.query("SELECT * FROM messages WHERE id=?", (row["id"],))[0]
        result = responder.snapshot()
        print(json.dumps(result))
        return int(any(result["states"].get(state) for state in
                       ("ACKING", "ACKED", "THINKING", "DRAFTED", "SENDING",
                        "ANSWERED", "RECORDING", "COMPLETING", "STUCK")))
    finally:
        responder.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error):
        sys.exit("responder command failed")
