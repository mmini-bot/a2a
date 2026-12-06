#!/usr/bin/env python3
"""Operator entry point for the resident responder.

Only the commands the service and its runbook need are implemented here:
run, doctor, status, rollback, dismiss.  The daemon itself is in a2a_responder.
"""
import argparse
import json
import os
import sqlite3
import sys
import time

import l3doc
from a2a_responder import IO, Responder, config, roster


def load_env(filename):
    env = dict(os.environ)
    if filename:
        with open(filename, encoding="utf-8") as source:
            for line in source:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                key, sep, value = line.partition("=")
                if not sep or not key.startswith("A2A_"):
                    raise ValueError("invalid config line")
                if value[:1] == value[-1:] and value[:1] in ('"', "'"):
                    value = value[1:-1]
                env[key] = value
    return env


def journal(config):
    path = os.path.realpath(config["A2A_RESPONDER_DB"])
    db = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def status_rows(config):
    """The operator's read view of the journal.

    An L3 outcome receipt carries only request_id and its outcome code, so the
    pointer sentence is rendered here, from those fields, at read time. This is
    the only place a person sees it; it is never stored.
    """
    db = journal(config)
    try:
        columns = {row[1] for row in db.execute("PRAGMA table_info(messages)")}
        base = "id,state,sender,reason,outcome,admitted"
        l3 = ("l3_kind,request_id,l3_outcome"
              if {"l3_kind", "request_id", "l3_outcome"} <= columns else None)
        query = "SELECT " + (base + ("," + l3 if l3 else "")) + \
                " FROM messages ORDER BY changed DESC"
        rows = []
        for row in db.execute(query):
            item = dict(row)
            if item.get("l3_kind") == "outcome":
                item["pointer"] = l3doc.pointer_for(item)
            rows.append(item)
        return rows
    finally:
        db.close()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--config")
    parser.add_argument("--token-file")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run")
    commands.add_parser("doctor")
    commands.add_parser("status")
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--rollback", action="store_true")
    dismiss = commands.add_parser("dismiss")
    dismiss.add_argument("msg_id")
    dismiss.add_argument("--reason", required=True)
    args = parser.parse_args(argv)

    os.umask(0o077)
    try:
        env = load_env(args.config)
        if args.token_file:
            env["A2A_TOKEN_FILE"] = args.token_file
        c = config(env)
        if args.command == "status":
            print(json.dumps(status_rows(c), indent=2, sort_keys=True))
            return 0
        if args.command == "doctor":
            io = IO(c)
            identity = io.api("whoami")
            try:
                roster(c["A2A_ROSTER_PATH"], c["ROSTER_MAX_AGE"], time.time())
                roster_ok = True
            except (OSError, ValueError, TypeError, AttributeError, KeyError):
                roster_ok = False
            inbox = io.api("inbox", "--wait", "1ms")
            rows = inbox.get("rows", []) if inbox.get("status") == 200 else []
            # The inbox view names a row's state, not its claim: TAKEN rows are
            # the ones a consumer holds. There is no owner field to inspect.
            taken = [row.get("msg_id") for row in rows if row.get("state") == "TAKEN"]
            cron_disabled = False
            try:
                cron_disabled = not io.job_enabled()
            except (OSError, ValueError, KeyError):
                cron_disabled = False
            result = {
                "identity": "ok" if identity.get("scope") == c["A2A_SCOPE"] else "mismatch",
                "roster": "ok" if roster_ok else "unavailable",
                "inbox": "ok" if inbox.get("status") == 200 else "unavailable",
                "cron_disabled": cron_disabled,
                "taken": taken,
            }
            print(json.dumps(result, sort_keys=True))
            return 0 if all((result["identity"] == "ok", result["roster"] == "ok",
                             result["inbox"] == "ok", result["cron_disabled"])) else 1
        responder = Responder(c)
        if args.command == "run":
            responder.run()
        elif args.command == "dismiss":
            responder.dismiss(args.msg_id, args.reason)
        elif args.command == "rollback":
            responder.rollback()
        return 0
    except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
