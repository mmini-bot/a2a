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

from a2a_responder import Responder, config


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
    db = sqlite3.connect(config["A2A_RESPONDER_DB"])
    db.row_factory = sqlite3.Row
    return db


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
            db = journal(c)
            try:
                rows = [dict(row) for row in db.execute(
                    "SELECT id,state,sender,reason,outcome,admitted FROM messages ORDER BY changed DESC")]
            finally:
                db.close()
            print(json.dumps(rows, indent=2, sort_keys=True))
            return 0
        responder = Responder(c)
        if args.command == "run":
            responder.run()
        elif args.command == "doctor":
            responder.startup()
            print(json.dumps({"identity": "ok", "roster": "ok", "cron_disabled": True}))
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
