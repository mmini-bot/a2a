"""D2 — pure-receipt auto-close, revision 20.

The four invariants the Captain made acceptance criteria, each with its named
fixture (class names in brackets):

1. one close per parent, held by a slot that a park does not release;
   [Slot] test_the_database_refuses_a_second_completed_holder,
   test_park_does_not_release_the_parent, test_reconcile_park_keeps_the_slot.
2. a second carrier never closes a parent whose first close is unproven;
   [Slot] test_second_carrier_while_the_holder_is_acking,
   test_second_carrier_after_the_first_closed,
   test_release_then_second_close_is_clean_in_the_watch.
3. a close says acknowledged and changes nothing but its own row and the audit;
   [Meaning] test_close_changes_only_its_row_and_the_audit,
   test_event_carries_close_meaning_and_no_body,
   test_authorization_parent_reply_is_only_an_acknowledgement.
4. unavailable evidence waits, definite negative evidence parks;
   [Recovery] test_parent_read_failure_waits_in_recovery,
   test_guard_unavailable_waits_in_recovery,
   test_parent_not_found_parks_in_recovery, test_guard_allow_parks_in_recovery.

The transport double models the daemon's live vocabulary (internal/daemon/
local.go, internal/localapi): claim-only returns NOT_FOUND for AVAILABLE and
CONFLICT for a row that is TAKEN or dead, `inbox --all` shows every state, and
`status <id> --json` is an array of rows carrying `content_type` and
`content_type_known`. A test that passes against a friendlier double would not
be evidence about the deployed system.
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE.parent / "memory") not in sys.path:
    sys.path.insert(0, str(HERE.parent / "memory"))

from a2a_mem import build_parser  # noqa: E402
from a2a_responder import (  # noqa: E402
    CLOSE_MEANING, CLOSE_TEXT, MARKER_BODY, MARKER_TYPE, Responder, agent_nodes,
    config, parse_guard, receipt_mode, verify_receipts,
)
import l3doc  # noqa: E402

NODE = "NODE_B"
PEER = "PEER_AGENT"
PARENT = "parent-0001"


class Crash(Exception):
    """A process death injected at a named point."""


class D2Fake:
    """The daemon's local API, at the vocabulary the responder actually uses."""

    def __init__(self):
        self.now = 1000.0
        self.outbox = {}
        self.inbox = {}
        self.items = {}
        self.claims = {}
        self.done = {}
        self.ack_calls = []
        self.complete_calls = []
        self.mem_calls = []
        self.send_calls = []
        self.record_calls = 0
        self.brain_calls = 0
        self.status_fail = False
        self.status_override = None
        self.inbox_fail = False
        self.scan_result = (0, "")
        self.guard_result = (3, json.dumps({"verdict": "deny", "rule": "R5",
                                            "reason": "sender is an agent, not a person",
                                            "facts": {}}))
        self.guard_fail = False

    # -- fixtures ---------------------------------------------------------

    def add_parent(self, msg=PARENT, **kw):
        row = {"msg_id": msg, "peer": kw.get("peer", NODE),
               "kind": kw.get("kind", "msg.text"),
               "state": kw.get("state", "ACCEPTED"),
               "content_type": kw.get("content_type", "text/plain; charset=utf-8"),
               "content_type_known": kw.get("known", True)}
        self.outbox[msg] = row
        return row

    def add_receipt(self, msg, parent=PARENT, **kw):
        item = {"msg_id": msg, "from": kw.get("node", NODE),
                "from_agent": kw.get("sender", PEER),
                "kind": kw.get("kind", "msg.text"),
                "content_type": kw.get("content_type", MARKER_TYPE),
                "text": kw.get("text", MARKER_BODY),
                "in_reply_to": kw.get("in_reply_to", parent),
                "blobs": kw.get("blobs", [])}
        self.inbox[msg] = {"state": "AVAILABLE", "from": item["from"],
                           "from_agent": item["from_agent"]}
        self.items[msg] = item
        return item

    def inbox_item(self, msg):
        return self.items[msg]

    def arrive(self, msg, parent=PARENT, **kw):
        """A receipt that the daemon has accepted: AVAILABLE in the inbox."""
        return self.add_receipt(msg, parent, **kw)

    # -- the API ----------------------------------------------------------

    def job_enabled(self):
        return False

    def api(self, command, *args, text=None):
        if command == "whoami":
            return {"status": 200, "scope": "agent:NODE_A/AGENT_A", "kind": "agent"}
        if command == "status":
            return self._status(args)
        if command == "ack":
            return self._ack(args)
        if command == "complete":
            return self._complete(args)
        if command == "inbox":
            if self.inbox_fail:
                return {"status": 0}
            rows = [{"msg_id": msg, "state": row["state"], "from": row["from"],
                     "from_agent": row.get("from_agent", ""), "kind": "msg.text"}
                    for msg, row in self.inbox.items()]
            return {"status": 200, "rows": rows}
        if command == "send":
            self.send_calls.append(args)
            return {"status": 200, "msg_id": "answer-" + args[-1]}
        return {"status": 200}

    def _status(self, args):
        if self.status_fail:
            return {"status": 0}
        if self.status_override is not None:
            return self.status_override
        target = args[-1]
        rows = [self.outbox[target]] if target in self.outbox else []
        return {"status": 200, "rows": rows}

    def _ack(self, args):
        claim = args[args.index("--claim-id") + 1]
        msg = args[2]
        self.ack_calls.append((msg, claim, "--claim-only" in args))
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
        if "--claim-only" in args:
            return {"status": 404, "code": "NOT_FOUND"}
        self.claims[msg] = claim
        row["state"] = "TAKEN"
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
            if self.claims.get(msg) != claim:
                return {"status": 409, "code": "CONFLICT"}
            return {"status": 409, "code": "ALREADY_COMPLETED"}
        if row["state"] == "AVAILABLE":
            self.claims[msg] = claim
            row["state"] = "TAKEN"
        if row["state"] != "TAKEN":
            return {"status": 409, "code": "CONFLICT"}
        if self.claims.get(msg) != claim:
            return {"status": 409, "code": "CONFLICT"}
        row["state"] = "COMPLETED"
        self.done[msg] = (outcome, text)
        return {"status": 200}

    def mem(self, command, *args, text=None):
        self.mem_calls.append((command, args, text))
        build_parser().parse_args([command, *args])
        if command == "scan":
            return self.scan_result
        if command == "guard":
            if self.guard_fail:
                return 2, ""
            return self.guard_result
        if command == "record":
            self.record_calls += 1
        return 0, ""

    def brain(self, prompt):
        self.brain_calls += 1
        return 0, "draft"


class Base(unittest.TestCase):
    MODE = "marker"
    LITERAL = ("PEER_AGENT",)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        data = Path(self.temp.name)
        self.roster = data / "roster.json"
        self.write_roster()
        self.nodes_path = data / "agent-nodes.json"
        self.write_nodes({"NODE_B": {"agents": [PEER], "literal": list(self.LITERAL)},
                          "NODE_C": {"agents": ["OTHER_AGENT"]}})
        self.fake = D2Fake()
        self.base_env = {
            "A2A_DATA_DIR": str(data), "A2A_SCOPE": "agent:NODE_A/AGENT_A",
            "A2A_ROSTER_PATH": str(self.roster), "A2A_BRAIN_CMD": "BRAIN",
            "A2A_BRAIN_MODEL": "MODEL", "A2A_JOB_ID": "JOB", "A2A_JOB_HOME": "HOME",
            "A2A_AGENT_NODES": str(self.nodes_path),
            "A2A_MEM_DB": str(data / "memory.sqlite3"),
            "A2A_RECEIPT_AUTOCLOSE": self.MODE,
            "A2A_ROSTER_MAX_AGE": "100000000",
        }
        self.data = data
        self.r = self.open()
        self.r.startup()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.r.close()
        except Exception:
            pass

    def write_roster(self, humans=("HUMAN_A",), agents=(PEER,)):
        self.roster.write_text(json.dumps(
            {"humans": list(humans),
             "nodes": {"NODE_B": {"agents": list(agents)}}}), encoding="utf-8")
        os.utime(self.roster, (1000, 1000))

    def write_nodes(self, value):
        self.nodes_path.write_text(json.dumps(value), encoding="utf-8")

    def open(self, **overrides):
        env = dict(self.base_env)
        env.update(overrides)
        self.c = config(env)
        return Responder(self.c, self.fake, lambda: self.fake.now)

    def restart(self, advance=100, **overrides):
        self.r.close()
        self.fake.now += advance
        self.r = self.open(**overrides)
        self.r.startup()
        self.r.maintenance()
        return self.r

    # -- helpers ----------------------------------------------------------

    def deliver(self, msg, parent=PARENT, **kw):
        self.fake.arrive(msg, parent, **kw)
        self.r.receive(self.fake.inbox_item(msg), self.r.members())

    def close_one(self, msg, parent=PARENT, **kw):
        self.fake.add_parent(parent)
        self.deliver(msg, parent, **kw)

    def row(self, msg):
        rows = self.r.query("SELECT * FROM messages WHERE id=?", (msg,))
        return dict(rows[0]) if rows else None

    def state(self, msg):
        row = self.row(msg)
        return row["state"] if row else None

    def events(self):
        return self.r.receipt_events()

    def alerts(self):
        path = self.c["state"] / "audit.jsonl"
        out = []
        if path.exists():
            for line in path.read_text(encoding="ascii").splitlines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("event") == "critical":
                    out.append(entry)
        return out

    def assert_parked(self, msg, reason):
        row = self.row(msg)
        self.assertIsNotNone(row)
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["reason"], reason)
        self.assertEqual(row["autoclose"], 0)
        return row

    def assert_closed(self, msg, carrier="marker", value=""):
        row = self.row(msg)
        self.assertIsNotNone(row)
        self.assertEqual(row["state"], "COMPLETED")
        self.assertEqual(row["outcome"], "done")
        self.assertEqual(row["reason"], CLOSE_TEXT)
        self.assertEqual(row["close_meaning"], CLOSE_MEANING)
        self.assertEqual(row["carrier"], carrier)
        self.assertEqual(row["carrier_value"] or "", value)
        self.assertEqual(row["admitted"], 0)
        event = self.events().get(msg)
        self.assertIsNotNone(event, "a close must have one logical event")
        self.assertEqual(event["close_meaning"], CLOSE_MEANING)
        return row


class MarkerLadder(Base):
    # -- step 2, 4, 5: the marker carrier ---------------------------------

    def test_marker_closes(self):
        self.close_one("c1")
        row = self.assert_closed("c1")
        self.assertEqual(row["parent_msg_id"], PARENT)
        self.assertEqual(self.fake.brain_calls, 0)
        self.assertEqual(self.fake.send_calls, [])
        self.assertEqual(self.fake.record_calls, 0)

    def test_marker_default_mode_is_marker(self):
        self.assertEqual(receipt_mode({}), ("marker", None))

    def test_unset_mode_closes_a_marker(self):
        self.r.close()
        self.fake.now += 1
        env = dict(self.base_env)
        env.pop("A2A_RECEIPT_AUTOCLOSE", None)
        self.c = config(env)
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.r.startup()
        self.close_one("c1")
        self.assert_closed("c1")

    def test_marker_body_variants_are_shape_errors(self):
        self.fake.add_parent(PARENT)
        variants = [
            '{"schema":"a2a.receipt/1","extra":1}',
            ' {"schema":"a2a.receipt/1"}',
            '{"schema":"a2a.receipt/1"}\n',
            '{"schema": "a2a.receipt/1"}',
            '{"schema":"a2a.receipt/1"}{"x":1}',
            '',
        ]
        for index, body in enumerate(variants):
            msg = "c%d" % index
            self.deliver(msg, text=body)
            self.assert_parked(msg, "receipt_shape_invalid")
        self.assertEqual(self.fake.ack_calls, [])
        self.assertEqual(self.fake.complete_calls, [])

    def test_media_type_variants_are_not_carriers(self):
        self.fake.add_parent(PARENT)
        variants = [
            MARKER_TYPE + "; charset=utf-8",
            "Application/vnd.a2a.receipt+json",
            MARKER_TYPE + " ",
            "text/plain",
            "",
        ]
        for index, media in enumerate(variants):
            msg = "c%d" % index
            self.deliver(msg, content_type=media)
            if media == "":
                # ARCH-346 option A: no content type at all is plain mail from an
                # agent, so it is answered. It still must not close as a carrier.
                self.assertEqual(self.state(msg), "ACKED")
            else:
                self.assert_parked(msg, "non-human sender")

    def test_marker_with_literal_body_is_a_shape_error(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1", text="ACK")
        self.assert_parked("c1", "receipt_shape_invalid")

    def test_literal_mode_off_parks_an_untyped_ack(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1", content_type="", text="ACK")
        self.assert_parked("c1", "non-human sender")

    # -- step 3 identity --------------------------------------------------

    def test_undeclared_pair_is_unverified(self):
        self.write_nodes({})
        self.restart(advance=1)
        self.fake.add_parent(PARENT)
        self.deliver("c1")
        self.assert_parked("c1", "receipt_sender_unverified")

    def test_operator_pair_closes(self):
        self.write_nodes({"NODE_B": {"agents": ["operator"]}})
        self.restart(advance=1)
        self.close_one("c1", sender="operator")
        self.assert_closed("c1")

    def test_roster_overlap_resolves_to_agent(self):
        self.write_roster(humans=("HUMAN_A", "OVERLAP"), agents=(PEER, "OVERLAP"))
        self.write_nodes({"NODE_B": {"agents": ["OVERLAP"]}})
        self.restart(advance=1)
        self.close_one("c1", sender="OVERLAP")
        self.assert_closed("c1")

    def test_agent_nodes_closed_schema_refuses_the_file(self):
        bad = [
            {"*": {"agents": [PEER]}},
            {"NODE_B": {"agents": []}},
            {"NODE_B": {"agents": [""]}},
            {"NODE_B": {"agents": [PEER], "unknown": []}},
            {"NODE_B": {"agents": [PEER], "literal": ["OTHER"]}},
            {"NODE_B": {"agents": [PEER], "literal": [""]}},
            {"": {"agents": [PEER]}},
            {"NODE_B": {"agents": "PEER"}},
            {"NODE_B": {"agents": [PEER], "literal": "PEER"}},
        ]
        for value in bad:
            path = self.data / "bad-nodes.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaises(ValueError, msg="accepted %r" % (value,)):
                agent_nodes(path)

    def test_agent_nodes_empty_map_is_valid_and_grants_nothing(self):
        path = self.data / "empty-nodes.json"
        path.write_text("{}", encoding="utf-8")
        self.assertEqual(agent_nodes(path), {})

    # -- step 5 the link --------------------------------------------------

    def test_link_refusals(self):
        self.fake.add_parent(PARENT)
        cases = [
            ("no-reply", {"in_reply_to": ""}),
            ("bad-grammar", {"in_reply_to": "-bad"}),
            ("unknown-id", {"in_reply_to": "no-such-message"}),
            ("receipt-parent", {"in_reply_to": "receipt-parent"}),
            ("other-peer", {"in_reply_to": "other-peer"}),
            ("queued", {"in_reply_to": "queued"}),
            ("in-flight", {"in_reply_to": "in-flight"}),
            ("failed-outcome", {"in_reply_to": "failed-outcome"}),
            ("rejected", {"in_reply_to": "rejected"}),
            ("blob-waiting", {"in_reply_to": "blob-waiting"}),
            ("unknown-state", {"in_reply_to": "unknown-state"}),
            ("missing-class", {"in_reply_to": "missing-class"}),
            ("missing-known", {"in_reply_to": "missing-known"}),
            ("typed-class", {"in_reply_to": "typed-class"}),
            ("typed-known", {"in_reply_to": "typed-known"}),
        ]
        self.fake.add_parent("receipt-parent", kind="receipt")
        self.fake.add_parent("other-peer", peer="NODE_C")
        self.fake.add_parent("queued", state="QUEUED")
        self.fake.add_parent("in-flight", state="IN_FLIGHT")
        self.fake.add_parent("failed-outcome", state="FAILED_OUTCOME")
        self.fake.add_parent("rejected", state="REJECTED")
        self.fake.add_parent("blob-waiting", state="BLOB_WAITING")
        self.fake.add_parent("unknown-state", state="FUTURE_STATE")
        missing_class = self.fake.add_parent("missing-class")
        missing_class.pop("content_type")
        missing_known = self.fake.add_parent("missing-known")
        missing_known.pop("content_type_known")
        self.fake.add_parent("typed-class", content_type=7)
        self.fake.add_parent("typed-known", known="true")
        for index, (name, kw) in enumerate(cases):
            msg = "c%d" % index
            self.deliver(msg, **kw)
            self.assert_parked(msg, "receipt_link_unverified")
        self.assertEqual(self.fake.ack_calls, [])
        self.assertEqual(self.fake.complete_calls, [])

    def test_link_accepts_the_three_delivery_states(self):
        for index, state in enumerate(("ACCEPTED", "PROCESSED", "DONE")):
            parent = "p-%s" % state
            self.fake.add_parent(parent, state=state)
            self.deliver("c-%s" % state, parent=parent)
            self.assert_closed("c-%s" % state)

    def test_unknown_class_parent_parks_l3(self):
        self.fake.add_parent(PARENT, known=False)
        self.deliver("c1")
        self.assert_parked("c1", "receipt_l3_parent")

    def test_l3_parent_parks(self):
        self.fake.add_parent(PARENT, content_type=l3doc.MEDIA_REF)
        self.deliver("c1")
        self.assert_parked("c1", "receipt_l3_parent")

    def test_status_read_failure_parks_on_the_decision_path(self):
        self.fake.status_fail = True
        self.deliver("c1")
        self.assert_parked("c1", "receipt_link_unverified")

    def test_status_answer_with_two_rows_parks(self):
        self.fake.status_override = {"status": 200, "rows": [self.fake.add_parent(PARENT),
                                                            self.fake.add_parent("x")]}
        self.deliver("c1")
        self.assert_parked("c1", "receipt_link_unverified")

    # -- step 1 vetoes ----------------------------------------------------

    def test_vetoes(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1", blobs=[{"hash": "sha256:aa"}])
        self.deliver("c2", kind="file")
        self.deliver("c3", blobs="not-a-list")
        self.deliver("c4", content_type=7)
        for msg in ("c1", "c2", "c3", "c4"):
            self.assert_parked(msg, "non-human sender")

    def test_well_formed_l3_row_is_vetoed(self):
        body = json.dumps({"schema": "a2a.l3-outcome/1", "request_id": "ARCH-342",
                           "outcome": "done"})
        self.fake.add_parent(PARENT)
        self.deliver("c1", content_type=l3doc.MEDIA_OUTCOME, text=body)
        self.assert_parked("c1", "non-human sender")

    # -- step 7 the guard -------------------------------------------------

    def test_guard_refusals(self):
        self.fake.add_parent(PARENT)
        cases = [
            ("allow", (0, json.dumps({"verdict": "allow", "rule": ""})),
             "receipt_guard_allow"),
            ("loop-rule", (3, json.dumps({"verdict": "deny", "rule": "R4"})),
             "receipt_guard_rule"),
            ("unknown-key", (3, json.dumps({"verdict": "deny", "rule": "R5",
                                            "extra": 1})), "receipt_guard_unevaluable"),
            ("trailing", (3, json.dumps({"verdict": "deny", "rule": "R5"}) + " x"),
             "receipt_guard_unevaluable"),
            ("disagree", (0, json.dumps({"verdict": "deny", "rule": "R5"})),
             "receipt_guard_unevaluable"),
            ("exit2", (2, ""), "receipt_guard_unevaluable"),
            ("numeric-rule", (3, json.dumps({"verdict": "deny", "rule": 5})),
             "receipt_guard_unevaluable"),
            ("missing-rule", (3, json.dumps({"verdict": "deny"})),
             "receipt_guard_unevaluable"),
        ]
        for index, (name, out, reason) in enumerate(cases):
            self.fake.guard_result = out
            msg = "c%d" % index
            self.deliver(msg)
            self.assert_parked(msg, reason)
        self.assertEqual(self.fake.complete_calls, [])

    def test_guard_parser_is_closed(self):
        self.assertEqual(parse_guard(json.dumps({"verdict": "deny", "rule": "R5"})),
                         ("deny", "R5"))
        for bad in ('{"verdict":"deny","verdict":"deny","rule":"R5"}',
                    '{"verdict":"deny","rule":"R5","x":1}',
                    '{"verdict":"allow"}',
                    '[]', '""', '{"verdict":"maybe","rule":"R5"}',
                    '{"verdict":"deny","rule":""}'):
            with self.assertRaises(ValueError, msg=bad):
                parse_guard(bad)


class LiteralLadder(Base):
    MODE = "marker+literal"

    def test_literal_granted_closes_with_its_value(self):
        self.close_one("c1", content_type="", text="ACK")
        self.assert_closed("c1", carrier="literal", value="ACK")

    def test_literal_receipt_word_closes(self):
        self.close_one("c1", content_type="", text="RECEIPT")
        self.assert_closed("c1", carrier="literal", value="RECEIPT")

    def test_literal_not_granted_parks(self):
        self.write_nodes({"NODE_B": {"agents": [PEER]}})
        self.restart(advance=1)
        self.fake.add_parent(PARENT)
        self.deliver("c1", content_type="", text="ACK")
        self.assert_parked("c1", "receipt_carrier_not_granted")

    def test_literal_near_misses_are_answered_as_mail_not_closed(self):
        # ARCH-346 option A: a near-miss body from a roster agent is ordinary
        # mail, so it is answered. What must not happen is a close as a carrier.
        self.fake.add_parent(PARENT)
        for index, body in enumerate(("ack", "ACK ", "ACK.", "ACK please",
                                      "received", "A C K")):
            msg = "c%d" % index
            self.deliver(msg, content_type="", text=body)
            # Answered as mail, or completed as a terminal no-answer when the
            # body is only an acknowledgement; never closed as a carrier.
            self.assertIn(self.state(msg), ("ACKED", "COMPLETED"))

    def test_plain_text_is_not_a_literal_carrier(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1", content_type="text/plain", text="ACK")
        self.assert_parked("c1", "non-human sender")

    def test_marker_type_with_literal_body_is_shape(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1", text="ACK")
        self.assert_parked("c1", "receipt_shape_invalid")


class HumanBranch(Base):
    def test_human_is_never_a_d2_candidate(self):
        self.fake.add_parent(PARENT)
        item = self.fake.add_receipt("h1", sender="HUMAN_A")
        self.r.receive(item, self.r.members())
        row = self.row("h1")
        self.assertNotEqual(row["state"], "PARKED")
        self.assertEqual(row["autoclose"], 0)
        self.assertIsNone(row["parent_msg_id"])
        self.assertNotIn("h1", self.events())

    def test_human_acknowledgement_is_never_a_receipt(self):
        """Case 9: the person branch wins before the ladder is consulted."""
        self.fake.scan_result = (4, "")
        item = self.fake.add_receipt("h3", sender="HUMAN_A", text="ACK")
        self.r.receive(item, self.r.members())
        row = self.row("h3")
        self.assertEqual(row["autoclose"], 0)
        self.assertFalse(row["reason"] and row["reason"].startswith("receipt_"))
        self.assertEqual(self.fake.ack_calls[-1][0], "h3")
        self.assertEqual(self.fake.brain_calls, 0)

    def test_human_marker_takes_the_question_path(self):
        item = self.fake.add_receipt("h2", sender="HUMAN_A",
                                     text="what is the status?")
        self.r.receive(item, self.r.members())
        row = self.row("h2")
        self.assertEqual(row["autoclose"], 0)
        self.assertIsNone(row["parent_msg_id"])
        # The human path continues to the brain exactly as before D2.
        self.fake.guard_result = (0, json.dumps({"verdict": "allow", "rule": ""}))
        self.r.step(self.r.query("SELECT * FROM messages WHERE id='h2'")[0])
        self.assertEqual(self.fake.brain_calls, 1)


class Migration(Base):
    def test_a_pre_d2_journal_gains_the_columns_and_the_slot(self):
        self.r.close()
        db = sqlite3.connect(self.c["A2A_RESPONDER_DB"])
        db.execute("DROP INDEX IF EXISTS messages_parent_slot")
        for column in ("autoclose", "carrier", "carrier_value", "close_meaning",
                       "parent_msg_id", "guard_rule", "reserved_at",
                       "last_attempt_at", "audited", "slot_released"):
            db.execute("ALTER TABLE messages DROP COLUMN " + column)
        db.commit()
        db.close()
        self.r = self.open()
        self.r.startup()
        columns = {row[1] for row in self.r.query("PRAGMA table_info(messages)")}
        for column in ("autoclose", "parent_msg_id", "slot_released"):
            self.assertIn(column, columns)
        indexes = {row[0] for row in self.r.query(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        self.assertIn("messages_parent_slot", indexes)
        # The slot the migration restored is still the whole invariant.
        self.close_one("c1")
        item = {"msg_id": "c2", "from": NODE, "from_agent": PEER, "kind": "msg.text",
                "text": MARKER_BODY, "content_type": MARKER_TYPE,
                "in_reply_to": PARENT}
        with self.assertRaises(sqlite3.IntegrityError):
            self.r._insert(item, "COMPLETED", autoclose=1, parent_msg_id=PARENT)


class Slot(Base):
    """Invariant 1 — one close per parent, held by a slot a park does not free."""

    def test_second_carrier_while_the_holder_is_acking(self):
        self.fake.add_parent(PARENT)
        # The holder exists but has not closed: a crash before its ack.
        self.r.decide({"msg_id": "hold-1", "from": NODE, "from_agent": PEER,
                       "kind": "msg.text", "content_type": MARKER_TYPE,
                       "text": MARKER_BODY, "in_reply_to": PARENT},
                      {"carrier": "marker", "carrier_value": "", "parent": PARENT,
                       "guard_rule": "R5", "sender": PEER})
        self.deliver("c1")
        self.assert_parked("c1", "receipt_parent_held")

    def test_second_carrier_after_the_first_closed(self):
        self.close_one("c1")
        self.fake.add_receipt("c2", PARENT)
        self.deliver("c2")
        self.assert_parked("c2", "receipt_duplicate_parent")

    def test_the_database_refuses_a_second_completed_holder(self):
        """Invariant 2 at the last line of defence: the slot is an index."""
        self.close_one("c1")
        item = {"msg_id": "c2", "from": NODE, "from_agent": PEER, "kind": "msg.text",
                "text": MARKER_BODY, "content_type": MARKER_TYPE,
                "in_reply_to": PARENT}
        with self.assertRaises(sqlite3.IntegrityError):
            self.r._insert(item, "COMPLETED", body=MARKER_BODY, reason=CLOSE_TEXT,
                           admitted=1, autoclose=1, close_meaning=CLOSE_MEANING,
                           parent_msg_id=PARENT, carrier="marker")

    def test_a_completed_live_holder_always_has_a_meaning(self):
        self.close_one("c1")
        self.close_one("c2", parent="p-2")
        rows = self.r.query("SELECT state, close_meaning, autoclose FROM messages")
        for row in rows:
            if row["state"] == "COMPLETED" and row["autoclose"]:
                self.assertEqual(row["close_meaning"], CLOSE_MEANING)

    def test_park_does_not_release_the_parent(self):
        # A holder that decided but never heard its ack, then parked by hand.
        self.fake.add_parent(PARENT)
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt("c1"), self.r.members())
        self.fake.api = original
        self.r.park_manual("c1", "receipt_park_manual")
        row = self.row("c1")
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["slot_released"], 0)
        self.fake.add_receipt("c2", PARENT)
        self.deliver("c2")
        self.assert_parked("c2", "receipt_parent_held")

    def test_release_requires_a_fresh_read_and_a_parked_holder(self):
        self.close_one("c1")
        with self.assertRaises(ValueError):
            self.r.release_parent(PARENT, "receipt_park_manual", "")
        with self.assertRaises(ValueError):
            self.r.release_parent(PARENT, "receipt_park_manual", "read")

    def test_release_then_second_close_is_clean_in_the_watch(self):
        # Make a holder that parks: the ack answer is unavailable.
        self.fake.add_parent(PARENT)
        self.fake.status_fail = False
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt("c1"), self.r.members())
        self.fake.api = original
        self.assertEqual(self.state("c1"), "RECONCILING")
        self.r.park_manual("c1", "receipt_park_manual")
        self.assertEqual(self.state("c1"), "PARKED")
        # Release with the fresh read the operator is asserting.
        self.r.release_parent(PARENT, "receipt_park_manual", "inbox read: c1 PARKED")
        self.fake.add_receipt("c2", PARENT)
        self.deliver("c2")
        self.assert_closed("c2")
        report = verify_receipts(self.c, self.fake.now)
        self.assertEqual(report["duplicate_parent"], [])

    def test_a_completed_holder_cannot_be_released(self):
        self.close_one("c1")
        with self.assertRaises(ValueError):
            self.r.release_parent(PARENT, "receipt_park_manual", "read")

    def test_pruned_completed_holder_and_a_second_close_is_reported(self):
        self.close_one("c1")
        # Age past retention so the completed holder is pruned; then a second
        # carrier for the same parent is admitted by the index.
        self.fake.now += 90000
        self.r.maintenance()
        self.assertIsNone(self.row("c1"))
        self.fake.add_receipt("c2", PARENT)
        self.deliver("c2")
        self.assert_closed("c2")
        report = verify_receipts(self.c, self.fake.now)
        self.assertIn(PARENT, report["duplicate_parent"])

    def test_reconcile_park_keeps_the_slot(self):
        self.fake.add_parent(PARENT)
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt("c1"), self.r.members())
        self.fake.api = original
        self.r.park_manual("c1", "receipt_park_manual")
        row = self.row("c1")
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["slot_released"], 0)
        self.fake.add_receipt("c2", PARENT)
        self.deliver("c2")
        self.assert_parked("c2", "receipt_parent_held")


class Meaning(Base):
    """Invariant 3 — a close says acknowledged and changes nothing else."""

    def test_close_changes_only_its_row_and_the_audit(self):
        parent = self.fake.add_parent(PARENT)
        before = dict(parent)
        self.deliver("c1")
        self.assert_closed("c1")
        self.assertEqual(parent, before)
        self.assertEqual(self.fake.outbox, {PARENT: before})
        self.assertEqual(self.fake.send_calls, [])
        self.assertEqual(self.fake.record_calls, 0)
        self.assertEqual(self.fake.brain_calls, 0)
        self.assertEqual(self.row("c1")["admitted"], 0)

    def test_event_carries_close_meaning_and_no_body(self):
        self.close_one("c1")
        event = self.events()["c1"]
        self.assertEqual(event["close_meaning"], "acknowledged")
        self.assertEqual(event["parent_msg_id"], PARENT)
        self.assertEqual(event["carrier"], "marker")
        for forbidden in ("text", "body", "detail", "excerpt"):
            self.assertNotIn(forbidden, event)

    def test_authorization_parent_reply_is_only_an_acknowledgement(self):
        self.fake.add_parent(PARENT)
        self.deliver("c1")
        self.assert_closed("c1")
        # Nothing that could read as an approval was written anywhere.
        for entry in self.events().values():
            blob = json.dumps(entry).lower()
            for word in ("approv", "consent", "granted", "authoriz"):
                self.assertNotIn(word, blob)

    def test_status_counts_autoclosed_acknowledged(self):
        self.close_one("c1")
        snap = self.r.snapshot()
        self.assertEqual(snap["autoclosed_acknowledged"], 1)
        self.assertNotIn("autoclosed", snap)

    def test_verify_flags_a_missing_or_wrong_close_meaning(self):
        self.close_one("c1")
        self.fake.now += 400  # let the close age past the five-minute window
        with self.r.db:
            self.r.db.execute("UPDATE messages SET close_meaning='completed' WHERE id='c1'")
        report = verify_receipts(self.c, self.fake.now)
        self.assertIn("c1", report["close_meaning_missing"])


class Evidence(Base):
    """Invariant 4 — unavailable evidence waits, definite evidence parks."""

    def _acking_holder(self, msg="c1", parent=PARENT):
        """A decision whose ack never answered: ACKING, slot held."""
        self.fake.add_parent(parent)
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt(msg, parent), self.r.members())
        self.fake.api = original
        return self.row(msg)

    def test_unavailable_ack_waits_not_parks(self):
        row = self._acking_holder()
        self.assertEqual(row["state"], "RECONCILING")
        self.assertEqual(row["slot_released"], 0)
        self.assertTrue(any(a["reason"] == "receipt reconcile" for a in self.alerts()))

    def test_recovery_waits_before_the_age_gate(self):
        self._acking_holder()
        acks = len(self.fake.ack_calls)
        self.r.maintenance()
        self.assertEqual(len(self.fake.ack_calls), acks)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_parent_read_failure_waits_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        self.fake.status_fail = True
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_parent_not_found_parks_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        del self.fake.outbox[PARENT]
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "PARKED")
        self.assertEqual(self.row("c1")["reason"], "receipt_link_unverified")

    def test_guard_unavailable_waits_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        self.fake.guard_result = (2, "")
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_guard_allow_parks_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        self.fake.guard_result = (0, json.dumps({"verdict": "allow", "rule": ""}))
        self.restart(advance=100)
        self.assertEqual(self.row("c1")["reason"], "receipt_guard_allow")

    def test_scanner_unavailable_waits_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        self.fake.scan_result = (2, "")
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_scan_refused_parks_in_recovery(self):
        self._acking_holder()
        self.fake.inbox["c1"]["state"] = "AVAILABLE"
        self.fake.scan_result = (3, "")
        self.restart(advance=100)
        self.assertEqual(self.row("c1")["reason"], "scan_refused")


class Recovery(Base):
    """The eight recovery cases and the full-ladder policy revalidation."""

    def _crash(self, msg="c1", point="ack-before"):
        self.fake.add_parent(PARENT)
        item = self.fake.add_receipt(msg)
        real_api, real_cas, real_export = self.fake.api, self.r.cas, self.r.export

        def api(command, *args, text=None):
            if point == "ack-before" and command == "ack":
                raise Crash()
            if point == "complete-before" and command == "complete":
                raise Crash()
            return real_api(command, *args, text=text)

        def cas(row, expect, state, **fields):
            if point == "after-ack" and state == "ACKED":
                raise Crash()
            if point == "after-complete" and state == "COMPLETED":
                raise Crash()
            return real_cas(row, expect, state, **fields)

        def export(row):
            if point == "before-event":
                raise Crash()
            return real_export(row)

        self.fake.api, self.r.cas, self.r.export = api, cas, export
        try:
            self.r.receive(item, self.r.members())
        except Crash:
            pass
        finally:
            self.fake.api, self.r.cas, self.r.export = real_api, real_cas, real_export
        return self.row(msg)

    def _reconciling(self, msg="c1"):
        """Drive a decided row into RECONCILING: the ack answer never arrives."""
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.fake.now += 100
        self.r.maintenance()
        self.fake.api = original
        return self.row(msg)

    def test_window_after_insert_before_ack(self):
        self._crash(point="ack-before")
        self.assertEqual(self.state("c1"), "ACKING")
        self.restart(advance=100)
        self.assert_closed("c1")

    def test_window_after_ack_before_local_transition(self):
        self._crash(point="after-ack")
        self.assertEqual(self.state("c1"), "ACKING")
        self.assertEqual(self.fake.inbox["c1"]["state"], "TAKEN")
        self.restart(advance=100)
        self.assert_closed("c1")

    def test_window_after_ack_before_complete(self):
        self._crash(point="complete-before")
        self.assertEqual(self.state("c1"), "COMPLETING")
        self.restart(advance=100)
        self.assert_closed("c1")

    def test_window_after_daemon_complete_before_local_transition(self):
        self._crash(point="after-complete")
        self.assertEqual(self.state("c1"), "COMPLETING")
        self.assertEqual(self.fake.inbox["c1"]["state"], "COMPLETED")
        self.restart(advance=100)
        self.assert_closed("c1")

    def test_window_after_completed_before_event(self):
        self._crash(point="before-event")
        self.assertEqual(self.state("c1"), "COMPLETED")
        self.assertNotIn("c1", self.events())
        self.restart(advance=100)
        self.assert_closed("c1")
        self.assertEqual(len(self.events()), 1)

    def test_window_lost_append_after_the_flag(self):
        self.close_one("c1")
        # The flag says audited, the line is gone: the intent is authority.
        path = self.c["state"] / "audit.jsonl"
        lines = [ln for ln in path.read_text(encoding="ascii").splitlines()
                 if '"receipt_autoclose"' not in ln]
        path.write_text("\n".join(lines) + "\n", encoding="ascii")
        self.assertNotIn("c1", self.events())
        self.r.maintenance()
        self.assertIn("c1", self.events())

    def test_duplicate_raw_lines_are_one_logical_event(self):
        self.close_one("c1")
        path = self.c["state"] / "audit.jsonl"
        line = [ln for ln in path.read_text(encoding="ascii").splitlines()
                if '"receipt_autoclose"' in ln][0]
        with path.open("a", encoding="ascii") as out:
            out.write(line + "\n")
        self.assertEqual(len(self.events()), 1)

    def test_taken_with_our_claim_completes(self):
        row = self._crash(point="after-ack")
        self.fake.claims["c1"] = row["claim"]
        self.restart(advance=100)
        self.assert_closed("c1")

    def test_already_completed_done_completes(self):
        self.close_one("c1")
        self.assertEqual(self.state("c1"), "COMPLETED")

    def test_already_completed_under_our_claim_completes(self):
        self.fake.add_parent(PARENT)
        self.fake.add_receipt("c1")
        # The real CLI returns only 409 ALREADY_COMPLETED; the daemon gates it
        # on the caller holding this row's claim, and D2 always completes done.
        self.fake.inbox["c1"]["state"] = "COMPLETED"
        self.fake.claims["c1"] = "stored-claim"
        self.r._insert({"msg_id": "c1", "from": NODE, "from_agent": PEER,
                        "kind": "msg.text", "content_type": MARKER_TYPE,
                        "text": MARKER_BODY, "in_reply_to": PARENT},
                       "RECONCILING", reason=CLOSE_TEXT, autoclose=1, claim="stored-claim",
                       close_meaning=CLOSE_MEANING, parent_msg_id=PARENT, carrier="marker")
        self.fake.now += 100
        self.r.maintenance()
        self.assertEqual(self.state("c1"), "COMPLETED")

    def test_foreign_claim_parks(self):
        row = self._crash(point="after-ack")
        self.fake.claims["c1"] = "someone-else"
        self.restart(advance=100)
        self.assertEqual(self.row("c1")["reason"], "receipt_claim_conflict")

    def test_expired_row_waits(self):
        self._crash(point="after-ack")
        self.fake.inbox["c1"]["state"] = "EXPIRED"
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_hidden_row_waits(self):
        self._crash(point="after-ack")
        del self.fake.inbox["c1"]
        self.restart(advance=100)
        self.assertEqual(self.state("c1"), "RECONCILING")

    def test_operator_park_settles_and_keeps_the_slot(self):
        self._crash(point="ack-before")
        self._reconciling()
        self.assertEqual(self.state("c1"), "RECONCILING")
        self.r.park_manual("c1", "receipt_park_manual")
        row = self.row("c1")
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["slot_released"], 0)
        lines = (self.c["state"] / "audit.jsonl").read_text(encoding="ascii")
        self.assertIn("receipt_park_manual", lines)

    def test_late_ack_reverses_a_park(self):
        self._crash(point="ack-before")
        self._reconciling()
        self.r.park_manual("c1", "receipt_park_manual")
        row = self.row("c1")
        # The ack lands late, with the claim the decision stored.
        self.fake.claims["c1"] = row["claim"]
        self.fake.inbox["c1"]["state"] = "TAKEN"
        self.fake.now += 100
        self.r.reversal_pass()
        self.assert_closed("c1")
        lines = (self.c["state"] / "audit.jsonl").read_text(encoding="ascii")
        self.assertIn("receipt_late_ack_reversal", lines)

    def test_released_slot_refuses_the_late_ack(self):
        self._crash(point="ack-before")
        self._reconciling()
        self.r.park_manual("c1", "receipt_park_manual")
        self.r.release_parent(PARENT, "receipt_park_manual", "fresh read")
        row = self.row("c1")
        self.fake.claims["c1"] = row["claim"]
        self.fake.inbox["c1"]["state"] = "TAKEN"
        self.fake.now += 100
        self.r.reversal_pass()
        self.assertEqual(self.state("c1"), "PARKED")
        lines = (self.c["state"] / "audit.jsonl").read_text(encoding="ascii")
        self.assertIn("receipt_late_ack_refused", lines)

    # -- policy revalidation ---------------------------------------------

    def test_rollback_park_when_mode_turns_off(self):
        self._crash(point="ack-before")
        self.restart(advance=100, A2A_RECEIPT_AUTOCLOSE="off")
        self.assertEqual(self.row("c1")["reason"], "receipt_autoclose_off")

    def test_narrowed_mode_is_a_policy_park(self):
        self.fake.add_parent(PARENT)
        item = self.fake.add_receipt("c1", content_type="", text="ACK")
        # The decision is made under marker+literal, then the ack is lost.
        self.r.close()
        self.c = config(dict(self.base_env, A2A_RECEIPT_AUTOCLOSE="marker+literal"))
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.r.startup()
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(item, self.r.members())
        self.fake.api = original
        self.restart(advance=100, A2A_RECEIPT_AUTOCLOSE="marker")
        self.assertEqual(self.row("c1")["reason"], "receipt_autoclose_policy")

    def test_removed_pair_is_a_policy_park(self):
        self._crash(point="ack-before")
        self.write_nodes({})
        self.restart(advance=100)
        self.assertEqual(self.row("c1")["reason"], "receipt_autoclose_policy")

    def test_revoked_literal_grant_is_a_policy_park(self):
        self.r.close()
        self.c = config(dict(self.base_env, A2A_RECEIPT_AUTOCLOSE="marker+literal"))
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.r.startup()
        self.fake.add_parent(PARENT)
        item = self.fake.add_receipt("c1", content_type="", text="ACK")
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(item, self.r.members())
        self.fake.api = original
        self.write_nodes({"NODE_B": {"agents": [PEER]}})
        self.restart(advance=100, A2A_RECEIPT_AUTOCLOSE="marker+literal")
        self.assertEqual(self.row("c1")["reason"], "receipt_autoclose_policy")

    def test_parent_now_rejected_parks_link(self):
        self._crash(point="ack-before")
        self.fake.outbox[PARENT]["state"] = "REJECTED"
        self.restart(advance=100)
        self.assertEqual(self.row("c1")["reason"], "receipt_link_unverified")


class Budget(Base):
    def test_the_twenty_first_reserved_close_is_refused(self):
        for index in range(20):
            parent = "p-%02d" % index
            self.close_one("c-%02d" % index, parent=parent)
        self.fake.add_parent("p-20")
        self.deliver("c-20", parent="p-20")
        row = self.assert_parked("c-20", "receipt_budget")
        self.assertEqual(row["autoclose"], 0)
        # The refusal took no slot, and once the peer is back under its window
        # a later carrier for the same parent closes.
        self.fake.now += 3700
        self.fake.add_receipt("c-21", "p-20")
        self.deliver("c-21", parent="p-20")
        self.assert_closed("c-21")

    def test_a_reconciling_row_occupies_its_budget_slot(self):
        for index in range(19):
            self.close_one("c-%02d" % index, parent="p-%02d" % index)
        self.fake.add_parent("p-19")
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt("c-19", "p-19"), self.r.members())
        self.fake.api = original
        self.assertEqual(self.state("c-19"), "RECONCILING")
        self.fake.add_parent("p-20")
        self.deliver("c-20", parent="p-20")
        self.assert_parked("c-20", "receipt_budget")

    def test_another_peer_is_unaffected(self):
        for index in range(20):
            self.close_one("c-%02d" % index, parent="p-%02d" % index)
        self.write_roster(agents=(PEER, "OTHER_AGENT"))
        self.write_nodes({"NODE_B": {"agents": [PEER]},
                          "NODE_C": {"agents": ["OTHER_AGENT"]}})
        self.restart(advance=1)
        self.fake.add_parent("q-1", peer="NODE_C")
        self.fake.add_receipt("cq", "q-1", node="NODE_C", sender="OTHER_AGENT")
        self.deliver("cq", parent="q-1", node="NODE_C", sender="OTHER_AGENT")
        self.assert_closed("cq")


class Replay(Base):
    def test_the_same_msg_id_three_times_is_one_close(self):
        self.fake.add_parent(PARENT)
        item = self.fake.add_receipt("c1")
        self.r.receive(item, self.r.members())
        self.r.receive(item, self.r.members())
        self.r.receive(item, self.r.members())
        self.assert_closed("c1")
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(len(self.fake.complete_calls), 1)


class Verify(Base):
    def test_verify_clean_after_a_close(self):
        self.close_one("c1")
        self.fake.now += 400
        report = verify_receipts(self.c, self.fake.now)
        self.assertEqual(report["missing_event"], [])
        self.assertEqual(report["duplicate_parent"], [])
        self.assertEqual(report["close_meaning_missing"], [])
        self.assertEqual(report["pair_evidence"], "unverified")

    def test_verify_names_a_close_with_no_event(self):
        self.close_one("c1")
        self.fake.now += 400
        path = self.c["state"] / "audit.jsonl"
        path.write_text("", encoding="ascii")
        report = verify_receipts(self.c, self.fake.now)
        self.assertIn("c1", report["missing_event"])

    def test_verify_orphan_is_only_the_young_event(self):
        self.close_one("c1")
        self.fake.now += 400
        path = self.c["state"] / "audit.jsonl"
        line = [ln for ln in path.read_text(encoding="ascii").splitlines()
                if '"receipt_autoclose"' in ln][0]
        entry = json.loads(line)
        entry["msg_id"] = "gone"
        entry["id"] = "gone"
        entry["ts"] = self.fake.now - 10
        old = dict(entry, msg_id="ancient", id="ancient", ts=self.fake.now - 90000)
        with path.open("a", encoding="ascii") as out:
            out.write(json.dumps(entry) + "\n" + json.dumps(old) + "\n")
        report = verify_receipts(self.c, self.fake.now)
        self.assertIn("gone", report["orphan_event"])
        self.assertNotIn("ancient", report["orphan_event"])

    def test_verify_since_inside_retention_is_partial(self):
        report = verify_receipts(self.c, self.fake.now, self.fake.now - 1000)
        self.assertTrue(report["since_inside_retention"])
        self.assertTrue(report["duplicate_partial"])

    def test_overdue_reconcile_is_reported_with_its_age(self):
        self.fake.add_parent(PARENT)
        original = self.fake.api

        def api(command, *args, text=None):
            if command == "ack":
                return {"status": 0}
            return original(command, *args, text=text)
        self.fake.api = api
        self.r.receive(self.fake.add_receipt("c1"), self.r.members())
        self.fake.api = original
        self.fake.now += 90000
        report = verify_receipts(self.c, self.fake.now)
        self.assertEqual([r["msg_id"] for r in report["reconcile"]], ["c1"])
        self.assertGreater(report["reconcile"][0]["age_s"], self.c["RETENTION"])


if __name__ == "__main__":
    unittest.main()
