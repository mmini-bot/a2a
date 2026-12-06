#!/usr/bin/env python3
"""Operator entry point for the resident responder.

Only the commands the service and its runbook need are implemented here:
run, doctor, status, rollback, dismiss, reconcile and verify-receipts.  The
daemon itself is in a2a_responder.

reconcile, dismiss and run take the responder's own lock, so the service must be
stopped for the first two: two writers on one journal is the failure this guard
exists to prevent.
"""
import argparse
import json
import os
import sqlite3
import sys
import time

import l3doc
from a2a_responder import IO, Responder, config, roster, verify_receipts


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


def autoclosed_acknowledged(config):
    """How many closes this journal records, by their meaning (design 3.6.6).

    Read defensively: a journal from before the D2 migration has no
    `autoclose`/`close_meaning` columns, and a status read must not fail on it.
    """
    db = journal(config)
    try:
        columns = {row[1] for row in db.execute("PRAGMA table_info(messages)")}
        if not {"autoclose", "close_meaning"} <= columns:
            return 0
        return db.execute(
            "SELECT count(*) FROM messages WHERE autoclose=1 "
            "AND state='COMPLETED' AND close_meaning='acknowledged'").fetchone()[0]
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
    # The two operator verbs of design 3.6.3. They are different decisions and
    # never one verb: settling a row does not free its parent, and freeing a
    # parent does not settle the row.
    reconcile = commands.add_parser("reconcile")
    reconcile.add_argument("--msg-id")
    reconcile.add_argument("--park")
    reconcile.add_argument("--release-parent")
    reconcile.add_argument("--reason")
    reconcile.add_argument("--evidence")
    verify = commands.add_parser("verify-receipts")
    verify.add_argument("--since", type=float)
    args = parser.parse_args(argv)

    os.umask(0o077)
    try:
        env = load_env(args.config)
        if args.token_file:
            env["A2A_TOKEN_FILE"] = args.token_file
        c = config(env)
        if args.command == "status":
            # A counter beside the rows, because the row list alone cannot say
            # how many closes happened and what they meant. The name carries
            # the meaning (design 3.6.6): a counter called `autoclosed` reads
            # as "finished" to anyone who has not read the design.
            print(json.dumps({"rows": status_rows(c),
                              "counters": {"autoclosed_acknowledged":
                                           autoclosed_acknowledged(c)}},
                             indent=2, sort_keys=True))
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
        if args.command == "verify-receipts":
            # Read-only: no responder lock, so the check can run while the
            # service is up (the watchdog and the gate both need that).
            result = verify_receipts(c, time.time(), args.since)
            print(json.dumps(result, indent=2, sort_keys=True))
            # An overdue RECONCILING row is a mismatch too: it is a close that
            # neither finished nor was refused, and the gate must not read it as
            # a pass (design 3.6.6, case 15).
            overdue = [row for row in result["reconcile"]
                       if row.get("age_s", 0) > c["RETENTION"]]
            broken = (result["missing_event"] or result["orphan_event"]
                      or result["duplicate_parent"] or result["close_meaning_missing"]
                      or overdue)
            return 1 if broken else 0
        responder = Responder(c)
        if args.command == "run":
            responder.run()
        elif args.command == "dismiss":
            responder.dismiss(args.msg_id, args.reason)
        elif args.command == "rollback":
            responder.rollback()
        elif args.command == "reconcile":
            if args.msg_id and args.park:
                print(json.dumps(responder.park_manual(args.msg_id, args.park), sort_keys=True))
            elif args.release_parent:
                if not args.reason:
                    print("reconcile --release-parent needs --reason", file=sys.stderr)
                    return 2
                print(json.dumps(responder.release_parent(
                    args.release_parent, args.reason, args.evidence or ""), sort_keys=True))
            else:
                print("reconcile needs --msg-id with --park, or --release-parent",
                      file=sys.stderr)
                return 2
        return 0
    except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
