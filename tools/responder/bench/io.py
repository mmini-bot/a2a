"""The daemon double for node B, at the deployed vocabulary.

This is deliberately the same surface ``test_d2_receipts.D2Fake`` models: the
production responder only ever sees ``status``, ``ack``, ``complete``, ``inbox``,
``send`` and ``whoami``, and a bench that passes against a friendlier double
would be evidence about the bench.  Two differences matter here:

* every call is appended to ``b/recorder/api.jsonl`` and every receipt the peer
  would observe is appended to ``b/recorder/peer.jsonl``, so each fixture has a
  per-step artifact;
* ``mem`` shells out to the real recording stub on disk (the production argv
  construction), while ``brain`` shells out to the fake brain.
"""
import json
import subprocess
import sys
from pathlib import Path

from . import stubs

DEFAULT_GUARD = {"verdict": "deny", "rule": "R5",
                 "reason": "sender is an agent, not a person", "facts": {}}


class BenchIO:
    def __init__(self, root, clock):
        self.root = Path(root)
        self.clock = clock
        self.api_log = self.root / "b" / "recorder" / "api.jsonl"
        self.peer_log = self.root / "b" / "recorder" / "peer.jsonl"
        self.api_log.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.outbox = {}
        self.inbox = {}
        self.items = {}
        self.claims = {}
        self.done = {}
        self.by_idem = {}
        self.ack_calls = []
        self.complete_calls = []
        self.send_calls = []
        self.status_calls = []
        self.brain_calls = 0
        self.status_mode = "ok"          # ok | error | malformed | multi
        self.status_rows = None
        self.inbox_fail = False
        self.mem_missing = False
        self.mem_timeout = False
        self.guard_missing = False
        self.guard_timeout = False
        self.mem_cmd = None
        self.mem_env = {}
        self.brain_sleep = 0

    # -- fixtures ---------------------------------------------------------

    def add_parent(self, msg, **kw):
        row = {"msg_id": msg, "peer": kw.get("peer", "a"),
               "kind": kw.get("kind", "msg.text"),
               "state": kw.get("state", "ACCEPTED"),
               "content_type": kw.get("content_type", "text/plain; charset=utf-8"),
               "content_type_known": kw.get("known", True)}
        self.outbox[msg] = row
        return row

    def add_receipt(self, msg, parent, **kw):
        item = {"msg_id": msg, "from": kw.get("node", "a"),
                "from_agent": kw.get("sender", "op"),
                "kind": kw.get("kind", "msg.text"),
                "content_type": kw.get("content_type",
                                       "application/vnd.a2a.receipt+json"),
                "text": kw.get("text", '{"schema":"a2a.receipt/1"}'),
                "in_reply_to": kw.get("in_reply_to", parent),
                "blobs": kw.get("blobs", [])}
        # A fixture may build an item with an absent field on purpose.
        for key in kw.get("drop", ()):
            item.pop(key, None)
        self.inbox[msg] = {"state": kw.get("state", "AVAILABLE"),
                           "from": item.get("from", ""),
                           "from_agent": item.get("from_agent", ""),
                           "kind": item.get("kind", "msg.text")}
        self.items[msg] = item
        return item

    def inbox_item(self, msg):
        return self.items[msg]

    def arrive(self, msg, parent, **kw):
        return self.add_receipt(msg, parent, **kw)

    # -- recording --------------------------------------------------------

    def _record(self, path, entry):
        with open(path, "a", encoding="utf-8") as out:
            out.write(json.dumps(entry, sort_keys=True) + "\n")

    def _api(self, command, args, text, result):
        self._record(self.api_log, {"side": "daemon", "command": command,
                                    "args": list(args), "text": text,
                                    "result": result, "ts": self.clock.now()})

    def _peer(self, op, **fields):
        entry = {"side": "peer", "op": op, "ts": self.clock.now()}
        entry.update(fields)
        self._record(self.peer_log, entry)

    def api_records(self):
        path = Path(self.api_log)
        if not path.exists():
            return []
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def peer_records(self):
        path = Path(self.peer_log)
        if not path.exists():
            return []
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()]

    # -- the API ----------------------------------------------------------

    def job_enabled(self):
        return False

    def api(self, command, *args, text=None):
        if command == "whoami":
            result = {"status": 200, "scope": "agent:b/responder-test", "kind": "agent",
                      "node": "b"}
            self._api(command, args, text, result)
            return result
        if command == "status":
            result = self._status(args)
            self._api(command, args, text, result)
            return result
        if command == "ack":
            result = self._ack(args)
            self._api(command, args, text, result)
            return result
        if command == "complete":
            result = self._complete(args)
            self._api(command, args, text, result)
            return result
        if command == "inbox":
            if self.inbox_fail:
                result = {"status": 0}
            else:
                rows = [{"msg_id": msg, "state": row["state"], "from": row["from"],
                         "from_agent": row["from_agent"], "kind": row["kind"]}
                        for msg, row in self.inbox.items()]
                result = {"status": 200, "rows": rows}
            self._api(command, args, text, result)
            return result
        if command == "send":
            self.send_calls.append(args)
            idem = ""
            if "--idem" in args:
                idem = args[args.index("--idem") + 1]
            reply_to = ""
            if "--reply-to" in args:
                reply_to = args[args.index("--reply-to") + 1]
            msg_id = "answer-" + (idem or str(args[-1]))
            self.by_idem[idem] = {"msg_id": msg_id, "reply_to": reply_to,
                                  "peer": args[args.index("--to") + 1]
                                  if "--to" in args else ""}
            result = {"status": 200, "msg_id": msg_id}
            self._api(command, args, text, result)
            self._peer("answer_sent", args=list(args))
            return result
        result = {"status": 200}
        self._api(command, args, text, result)
        return result

    def _status(self, args):
        target = args[-1]
        self.status_calls.append(target)
        if self.status_mode == "error":
            return {"status": 0}
        if self.status_mode == "malformed":
            return {"status": 200, "rows": "not-a-list"}
        if args and args[0] == "--idem":
            # The idempotency read the answer path makes: it must name the
            # outbox row this answer produced, with reply_to proving it.
            row = self.by_idem.get(target)
            if not row:
                return {"status": 404}
            return {"status": 200, "msg_id": row["msg_id"],
                    "reply_to": row["reply_to"]}
        row = self.outbox.get(target)
        if self.status_rows is not None:
            rows = list(self.status_rows)
        elif row is None:
            rows = []
        else:
            rows = [dict(row)]
        if self.status_mode == "multi":
            rows = rows + [dict(rows[0])] if rows else [{"msg_id": target}]
        return {"status": 200, "rows": rows}

    def _ack(self, args):
        claim = args[args.index("--claim-id") + 1]
        # The production call is (--claim-id, <claim>, <msg_id>) and appends
        # --claim-only last, so the id is the third positional argument.
        msg = args[2]
        claim_only = "--claim-only" in args
        self.ack_calls.append((msg, claim, claim_only))
        row = self.inbox.get(msg)
        if row is None:
            return {"status": 404, "code": "NOT_FOUND"}
        state = row["state"]
        if state == "TAKEN":
            if self.claims.get(msg) == claim:
                return {"status": 200}
            return {"status": 409, "code": "CONFLICT"}
        if state != "AVAILABLE":
            return {"status": 409, "code": "CONFLICT"}
        if claim_only:
            return {"status": 404, "code": "NOT_FOUND"}
        self.claims[msg] = claim
        row["state"] = "TAKEN"
        self._peer("acked", msg_id=msg)
        return {"status": 200}

    def _complete(self, args):
        claim = args[args.index("--claim-id") + 1]
        msg = args[-1]
        outcome = args[args.index("--outcome") + 1]
        text = args[args.index("--text") + 1]
        self.complete_calls.append((msg, outcome, text))
        row = self.inbox.get(msg)
        if row is None:
            return {"status": 404, "code": "NOT_FOUND"}
        if row["state"] == "COMPLETED":
            # The daemon's inbox vocabulary (internal/envelope: RxCompleted).
            # The outbox word for the same thing is DONE; an inbox double that
            # says DONE would send recovery down a path the real daemon never
            # produces.
            if self.claims.get(msg) != claim:
                return {"status": 409, "code": "CONFLICT"}
            done = self.done.get(msg, ("done", ""))[0]
            return {"status": 409, "code": "ALREADY_COMPLETED", "msg_id": msg,
                    "message": "message %s is already COMPLETED with outcome %s"
                               % (msg, done)}
        if row["state"] == "AVAILABLE":
            self.claims[msg] = claim
            row["state"] = "TAKEN"
        if row["state"] != "TAKEN":
            return {"status": 409, "code": "CONFLICT"}
        if self.claims.get(msg) != claim:
            return {"status": 409, "code": "CONFLICT"}
        row["state"] = "COMPLETED"
        self.done[msg] = (outcome, text)
        self._peer("completed", msg_id=msg, outcome=outcome, text=text)
        return {"status": 200}

    # -- helpers ----------------------------------------------------------

    def mem(self, command, *args, text=None):
        recorder = self.root / "b" / "recorder" / "mem.jsonl"
        if self.mem_timeout or (command == "guard" and self.guard_timeout):
            self._record(recorder, {"sub": command, "argv": [command, *args],
                                    "timeout": True, "rc": 2})
            return 2, ""
        if self.mem_missing or (command == "guard" and self.guard_missing):
            self._record(recorder, {"sub": command, "argv": [command, *args],
                                    "missing": True, "rc": 2})
            return 2, ""
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root),
               "LANG": "C.UTF-8", "A2A_BENCH_STUB_ROOT": str(self.root)}
        if self.mem_cmd:
            import shlex
            argv = shlex.split(self.mem_cmd) + [command, *args]
            env.update(self.mem_env)
        else:
            argv = [sys.executable, str(self.root / "b" / "stubs" / "stub_mem.py"),
                    command, *args]
        try:
            proc = subprocess.run(argv,
                                  input="" if text is None else text,
                                  text=True, encoding="utf-8",
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=env, timeout=10)
            return proc.returncode, proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            self._record(recorder, {"sub": command, "argv": [command, *args],
                                    "error": True, "rc": 2})
            return 2, ""

    def brain(self, prompt):
        self.brain_calls += 1
        stub = self.root / "b" / "stubs" / "stub_brain.py"
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root),
               "LANG": "C.UTF-8", "A2A_BENCH_STUB_ROOT": str(self.root)}
        try:
            proc = subprocess.run([sys.executable, str(stub)], input=prompt,
                                  text=True, encoding="utf-8",
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=env, timeout=30)
            return proc.returncode, proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            return 2, ""


def guard_control(verdict="deny", rule="R5", rc=3, missing=False, out=None):
    if out is None:
        out = json.dumps({"verdict": verdict, "rule": rule,
                          "reason": "agent", "facts": {}})
    return {"rc": rc, "out": out, "missing": missing}


def install_guard(root, **kwargs):
    stubs.write_mem_control(root, {"guard": guard_control(**kwargs)})


def install_scan(root, rc=0, out=""):
    stubs.write_mem_control(root, {"scan": {"rc": rc, "out": out}})
