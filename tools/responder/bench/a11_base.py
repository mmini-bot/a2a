"""Per-fixture context and result accounting for A11.

A11's rule is that every variant named in the design table is its own fixture
with its own expected outcome.  There is deliberately no aggregate PASS: a
fixture that is not run is BLOCKED, a fixture whose checks fail is FAIL, and the
report counts them separately.

Each fixture gets a fresh node B under ``<run>/cases/<slug>/`` so one fixture's
journal can never be evidence about the next one.  The run root's marker still
covers every case directory, and :func:`bench.paths.assert_under` is checked
before a case directory is created.
"""
import json
import os
import re
import sys
from pathlib import Path

from . import paths, stubs, tokens as tokenmod
from .clock import Clock
from .node import NodeB, PEER_AGENT, PEER_NODE, HUMAN, SELF_AGENT

MARKER_TYPE = "application/vnd.a2a.receipt+json"
MARKER_BODY = '{"schema":"a2a.receipt/1"}'
CLOSE_TEXT = "receipt_auto_closed"
CLOSE_MEANING = "acknowledged"

PASS, FAIL, BLOCKED = "PASS", "FAIL", "BLOCKED"
REPO_MEM = Path(__file__).resolve().parents[2] / "memory" / "a2a_mem.py"


class FixtureFailure(Exception):
    """A fixture cannot be driven at all; recorded as BLOCKED, not PASS."""


class Result:
    def __init__(self, case, name, mode, expected):
        self.case = case
        self.name = name
        self.mode = mode
        self.expected = expected
        self.checks = []
        self.verdict = PASS
        self.blocked = None
        self.error = None
        self.artifacts = []

    def check(self, label, actual, expected):
        ok = actual == expected
        self.checks.append({"label": label, "actual": actual, "expected": expected,
                            "ok": ok})
        if not ok:
            self.verdict = FAIL
        return ok

    def truth(self, label, value, detail=""):
        ok = bool(value)
        self.checks.append({"label": label, "actual": ok, "expected": True,
                            "ok": ok, "detail": detail})
        if not ok:
            self.verdict = FAIL
        return ok

    def fail(self, label, detail):
        self.checks.append({"label": label, "actual": detail, "expected": "clean",
                            "ok": False})
        self.verdict = FAIL

    def block(self, reason):
        self.verdict = BLOCKED
        self.blocked = reason

    def to_dict(self):
        return {"case": self.case, "fixture": self.name, "mode": self.mode,
                "expected": self.expected, "verdict": self.verdict,
                "blocked": self.blocked, "error": self.error,
                "checks": self.checks, "artifacts": self.artifacts}


class Context:
    """One fresh node B and the helpers every fixture uses."""

    def __init__(self, run_root, result, mode="marker", literal=True,
                 nodes=None, roster=None, clock_start=None, node_kwargs=None):
        self.run_root = Path(run_root)
        self.result = result
        self.slug = _slug(result.case + "-" + result.name)
        self.root = self.run_root / "cases" / self.slug
        if not paths.under(self.run_root, self.root):
            raise FixtureFailure("case root escapes the bench root")
        paths.assert_under(self.run_root, self.root)
        self.root.mkdir(parents=True, mode=0o700, exist_ok=False)
        os.chmod(self.root, 0o700)
        # Each case gets its own token set so a leaked token is local to it.
        self.tokens = tokenmod.RunTokens(self.root)
        stubs.install_stubs(self.root)
        # Default control: a clean scan and a licensing guard deny (R5).
        stubs.write_mem_control(self.root, {
            "scan": {"rc": 0, "out": ""},
            "guard": {"rc": 3, "out": json.dumps(
                {"verdict": "deny", "rule": "R5", "reason": "agent", "facts": {}})},
        })
        self.clock = Clock(clock_start)
        self.node = NodeB(self.root, self.clock, self.tokens)
        self.mode = mode
        if nodes is None:
            entry = {"agents": [PEER_AGENT]}
            if literal:
                entry["literal"] = [PEER_AGENT]
            nodes = {"a": entry}
        self.node.write_nodes(nodes)
        if roster is not None:
            self.node.write_roster(raw=roster)
        env = {}
        if mode != "unset":
            env["A2A_RECEIPT_AUTOCLOSE"] = mode
        else:
            env["A2A_RECEIPT_AUTOCLOSE"] = None
        if node_kwargs:
            env.update(node_kwargs)
        self.node.open(**env)
        self.node.startup()
        tokenmod.seed_sinks(self.root, self.tokens)
        tokenmod.seed_databases(self.node.r, self.tokens)
        self.io = self.node.io
        self.result.artifacts.append(str(self.root))

    # -- fixture helpers ---------------------------------------------------

    def use_real_mem(self):
        """Point the responder at the real bundled a2a-mem (case 12)."""
        import sys as _sys
        self.io.mem_cmd = "%s %s" % (_sys.executable, REPO_MEM)
        self.io.mem_env = {"A2A_MEM_DB": str(self.node.mem_db),
                           "A2A_DATA_DIR": str(self.node.data)}

    def write_store(self, msg, envelope, where="inbox", peer="a", state="AVAILABLE"):
        """Write one real daemon-store record (the guard's data source)."""
        record = {"msg_id": msg, "state": state,
                  "created_at": "2026-12-07T00:00:00Z", "envelope": envelope}
        if where == "inbox":
            directory = self.node.data / "state" / "inbox" / peer
        else:
            directory = self.node.data / "state" / "outbox"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        path = directory / (msg + ".json")
        path.write_text(json.dumps(record, sort_keys=True), encoding="utf-8")
        os.chmod(path, 0o600)
        return path

    def parent(self, msg, **kw):
        return self.io.add_parent(msg, **kw)

    def receipt(self, msg, parent, **kw):
        if parent not in self.io.outbox:
            self.parent(parent)
        before_ack = len(self.io.ack_calls)
        before_complete = len(self.io.complete_calls)
        self.io.arrive(msg, parent, **kw)
        self.node.r.receive(self.io.inbox_item(msg), self.node.r.members())
        self._last = (before_ack, before_complete)
        return self.node.row(msg)

    def receive(self, msg, text_before=0):
        """Deliver an item the fixture already placed in the inbox."""
        before_ack = len(self.io.ack_calls)
        before_complete = len(self.io.complete_calls)
        self.node.r.receive(self.io.inbox_item(msg), self.node.r.members())
        self._last = (before_ack, before_complete)

    def new_ack_complete(self):
        before_ack, before_complete = self._last
        return (len(self.io.ack_calls) - before_ack,
                len(self.io.complete_calls) - before_complete)

    # -- assertions --------------------------------------------------------

    def expect_closed(self, msg, carrier="marker", value="", single_event=True,
                      require_ack=True):
        row = self.node.row(msg)
        if not row:
            self.result.fail("row " + msg + " exists", "no journal row")
            return None
        self.result.check("state", row["state"], "COMPLETED")
        self.result.check("outcome", row["outcome"], "done")
        self.result.check("reason", row["reason"], CLOSE_TEXT)
        self.result.check("close_meaning", row["close_meaning"], CLOSE_MEANING)
        self.result.check("carrier", row["carrier"], carrier)
        self.result.check("carrier_value", row["carrier_value"] or "", value)
        self.result.check("admitted", row["admitted"], 0)
        events = self.node.events()
        if single_event:
            self.result.truth("one logical event", len(events) == 1 and msg in events,
                              "events=%s" % sorted(events))
        else:
            self.result.truth("event for this close", msg in events,
                              "events=%s" % sorted(events))
        if msg in events:
            self.result.check("event close_meaning", events[msg].get("close_meaning"),
                              CLOSE_MEANING)
        self.result.check("brain calls", self.io.brain_calls, 0)
        self.result.check("non-receipt outbox rows", self.io.send_calls, [])
        self.result.check("memory turns", _count(self.node.mem_records(), "record"), 0)
        # A pair is what the peer observed, not how many calls recovery made:
        # a repeated complete answers ALREADY_COMPLETED and writes no second
        # peer record.  This is the "one receipt pair" the design names.
        completed = [r for r in self.node.peer_records()
                     if r.get("op") == "completed" and r.get("msg_id") == msg]
        acked = [r for r in self.node.peer_records()
                 if r.get("op") == "acked" and r.get("msg_id") == msg]
        self.result.check("one completion pair", len(completed), 1)
        if require_ack:
            self.result.check("one ack", len(acked), 1)
        else:
            self.result.check("at most one ack", len(acked) <= 1, True)
        self.result.truth("no approval language",
                          not any(_approval(entry) for entry in self.node.audit_lines()))
        return row

    def expect_parked(self, msg, reason, body_empty=True):
        row = self.node.row(msg)
        if not row:
            self.result.fail("row " + msg + " exists", "no journal row")
            return None
        self.result.check("state", row["state"], "PARKED")
        self.result.check("reason", row["reason"], reason)
        self.result.check("autoclose", row["autoclose"], 0)
        if body_empty:
            self.result.check("body", row["body"] or "", "")
        new_ack, new_complete = self.new_ack_complete()
        self.result.check("new acks", new_ack, 0)
        self.result.check("new completes", new_complete, 0)
        return row

    def expect_row_state(self, msg, state):
        self.result.check("state", self.node.state(msg), state)

    def expect_parent_unchanged(self, parent, before):
        after = dict(self.io.outbox[parent])
        self.result.check("parent outbox byte-identical", after, before)

    def alert_reasons(self):
        return [entry.get("reason") for entry in self.node.alerts()]


def _slug(text):
    import hashlib
    raw = text
    text = text.lower().replace("+", "p").replace("/", "-")
    text = re.sub(r"[^a-z0-9._-]+", "-", text).strip("-")
    # Two fixtures can normalise to the same slug ("ACK " and "ack").  The
    # suffix uses the un-normalised name so their case directories stay
    # distinct without changing evidence.
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return (text[:64] or "case") + "-" + digest


def _count(records, sub):
    return sum(1 for record in records if record.get("sub") == sub)


def _approval(entry):
    blob = json.dumps(entry, sort_keys=True).lower()
    return "approval" in blob or "verdict" in blob


def close_counts(io, msg):
    return (sum(1 for m, _c, _o in io.ack_calls if m == msg),
            sum(1 for m, _o, _t in io.complete_calls if m == msg))
