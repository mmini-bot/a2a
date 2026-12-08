#!/usr/bin/env python3
"""Tests for the loop-guard subcommand of a2a_mem.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import a2a_mem  # noqa: E402


def iso(minutes_ago: int = 0) -> str:
    moment = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return moment.isoformat(timespec="seconds")


class _GuardBase:  # helper mixin: collected only through GuardTest
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        self.db = self.root / "memory.db"
        self.node = "peerA"

    # -- fixtures ---------------------------------------------------------

    def _write(self, record, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")
        return path

    def inbox(
        self,
        msg_id,
        node=None,
        from_agent=None,
        frm=None,
        kind="msg.text",
        text=None,
        parent=None,
        created=None,
        peer_dir=None,
    ):
        """An inbound record. `node` is the receiving node id (the peer dir)."""
        node = node or self.node
        envelope = {
            "msg_id": msg_id,
            "from": frm if frm is not None else node,
            "to": "responder-b",
            "kind": kind,
            "created_at": created or iso(),
        }
        if from_agent is not None:
            envelope["from_agent"] = from_agent
        if parent:
            envelope["in_reply_to"] = parent
        if text is not None:
            envelope["text"] = text
        record = {
            "msg_id": msg_id,
            "from": envelope["from"],
            "kind": kind,
            "created_at": envelope["created_at"],
            "envelope": envelope,
        }
        if text is not None:
            record["text"] = text
        path = self.data / "state" / "inbox" / (peer_dir or node) / (msg_id + ".json")
        return self._write(record, path)

    def outbox(self, msg_id, to=None, parent=None, created=None):
        to = to or self.node
        envelope = {
            "msg_id": msg_id,
            "from": "responder-b",
            "to": to,
            "kind": "msg.text",
            "created_at": created or iso(),
        }
        if parent:
            envelope["in_reply_to"] = parent
        record = {
            "msg_id": msg_id,
            "from": "responder-b",
            "peer": to,
            "kind": "msg.text",
            "created_at": envelope["created_at"],
            "envelope": envelope,
        }
        return self._write(record, self.data / "state" / "outbox" / (msg_id + ".json"))

    # -- helpers ----------------------------------------------------------

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2a_mem.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def guard(self, msg_id, *extra):
        return self.run_main(
            "guard",
            "--msg-id",
            msg_id,
            "--data-dir",
            str(self.data),
            "--db",
            str(self.db),
            *extra,
        )

    def record_turn(self, msg_id):
        code, _out, err = self.run_main(
            "record",
            "--msg-id",
            msg_id,
            "--conclusion",
            "answer",
            "--data-dir",
            str(self.data),
            "--db",
            str(self.db),
        )
        self.assertEqual(code, 0, err)

    def assert_allow(self, code, out, err):
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "ALLOW\n")
        self.assertEqual(err, "")

    def assert_deny(self, rule, code, out, err):
        self.assertEqual(code, 3, err)
        lines = out.splitlines()
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("DENY %s: " % rule), out)

    # -- R5 / allow -------------------------------------------------------

    def test_human_root_is_allowed(self):
        self.inbox("m1", from_agent="operator")
        self.assert_allow(*self.guard("m1"))

    def test_bare_from_operator_is_a_person(self):
        # No from_agent: the from field itself says operator.
        self.inbox("m1", frm="operator")
        self.assert_allow(*self.guard("m1"))

    def test_empty_root_author_is_treated_as_a_person(self):
        self.inbox("m1", frm="")
        self.assert_allow(*self.guard("m1"))

    def test_a_peer_node_sender_is_answered(self):
        # ARCH-346 option A: a roster agent may address a responder, so being an
        # agent is not a refusal. The principal is still reported in the facts.
        self.inbox("m1", from_agent="peerA")
        code, out, _err = self.guard("m1", "--json")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["facts"]["sender"], "peerA")

    def test_a_peer_directory_sender_without_from_agent_is_answered(self):
        self.inbox("m1", frm="peerB", peer_dir="peerB")
        self.assert_allow(*self.guard("m1"))

    def test_a_bot_named_sender_is_answered(self):
        self.inbox("m1", from_agent="ops-bot")
        self.assert_allow(*self.guard("m1"))

    def test_a_responder_named_sender_is_answered(self):
        self.inbox("m1", from_agent="responder-two")
        self.assert_allow(*self.guard("m1"))

    # -- R2 ---------------------------------------------------------------

    def test_receipt_kind_is_denied(self):
        self.inbox("r1", from_agent="operator", kind="receipt.delivered")
        self.assert_deny("R2", *self.guard("r1"))

    def test_bare_receipt_kind_is_denied(self):
        self.inbox("r1", from_agent="operator", kind="receipt")
        self.assert_deny("R2", *self.guard("r1"))

    def test_body_that_is_only_an_ack_is_denied(self):
        self.inbox("m1", from_agent="operator", text="\u6536\u5230\uff01")
        self.assert_deny("R2", *self.guard("m1"))

    def test_receipt_precedes_budget(self):
        # A receipt that is also over budget must report R2.
        self.inbox("r1", from_agent="operator", kind="receipt.read")
        for i in range(5):
            self.outbox("s%d" % i)
        self.assert_deny("R2", *self.guard("r1", "--cap", "1"))

    # -- R1 ---------------------------------------------------------------

    def test_the_same_message_answered_twice_is_denied(self):
        # R4: one answer per message. The rest of the thread carrying turns is
        # normal, so the test is the message id, not the thread.
        self.inbox("root", from_agent="operator", created=iso(10))
        self.inbox("reply", from_agent="operator", parent="root", created=iso(5))
        self.record_turn("reply")
        self.assert_deny("R4", *self.guard("reply"))

    def test_a_follow_up_in_an_answered_thread_is_allowed(self):
        # The conversation has turns on both sides; that is what a thread is.
        # Denying here would make every second question unanswerable.
        self.inbox("root", from_agent="operator", created=iso(10))
        self.inbox("reply", from_agent="operator", parent="root", created=iso(5))
        self.record_turn("root")
        self.assert_allow(*self.guard("reply"))

    def test_our_own_message_is_denied(self):
        # A message of ours that comes back is not a request; R5 judges the
        # sender, and the sender of our own outbox row is us.
        self.inbox("root", from_agent="operator", created=iso(10))
        self.outbox("ours", parent="root", created=iso(5))
        self.assert_deny("R5", *self.guard("ours"))

    def test_depth_alone_is_not_the_test(self):
        parent = None
        for i in range(5):
            msg = "d%d" % i
            self.inbox(msg, from_agent="operator", parent=parent, created=iso(10 - i))
            parent = msg
        code, out, _err = self.guard("d4", "--json", "--max-turn", "10")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(doc["verdict"], "allow")
        self.assertEqual(doc["facts"]["thread_depth"], 5)
        self.assertEqual(doc["facts"]["our_turns"], 0)

    def test_r4_precedes_budget(self):
        self.inbox("root", from_agent="operator", created=iso(20))
        self.inbox("reply", from_agent="operator", parent="root", created=iso(10))
        self.record_turn("reply")
        for i in range(5):
            self.outbox("s%d" % i)
        self.assert_deny("R4", *self.guard("reply", "--cap", "1"))

    def test_a_second_answer_to_the_same_message_is_refused_by_r4(self):
        # ARCH-346 option A: identity no longer refuses an agent, so the guard
        # that stops a second answer is R4 — one answer per message.
        self.inbox("ag", from_agent="peerA")
        self.record_turn("ag")
        self.assert_deny("R4", *self.guard("ag"))

    def test_two_agents_cannot_ping_pong_past_the_turn_cap(self):
        # ARCH-346 option A loop safety: identity no longer refuses an agent, so
        # the only thing bounding an agent-to-agent exchange is the turn cap.
        parent = None
        for i in range(4):
            msg = "p%d" % i
            self.inbox(msg, from_agent="peerA" if i % 2 == 0 else "peerB",
                       parent=parent, created=iso(10 - i))
            parent = msg
        self.assert_deny("A5", *self.guard("p3"))

    def test_the_round_cap_denies_a_long_agent_thread(self):
        parent = None
        for i in range(4):
            msg = "d%d" % i
            self.inbox(msg, from_agent="operator", parent=parent, created=iso(10 - i))
            parent = msg
        self.assert_deny("A5", *self.guard("d3"))

    def test_the_cap_answers_turns_one_to_three(self):
        # Q1: the deployed cap is 3, so turns 1, 2 and 3 are answered and the
        # fourth is silent. The chain includes the message under test.
        parent = None
        for i in range(4):
            msg = "c%d" % i
            self.inbox(msg, from_agent="operator", parent=parent, created=iso(10 - i))
            parent = msg
        code, out, _err = self.guard("c2", "--json")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["facts"]["thread_depth"], 3)
        code, out, _err = self.guard("c3", "--json")
        self.assertEqual(code, 3, out)
        doc = json.loads(out)
        self.assertEqual(doc["rule"], "A5")
        self.assertEqual(doc["facts"]["thread_depth"], 4)

    # -- R6 ---------------------------------------------------------------

    def test_budget_at_the_cap_is_denied(self):
        self.inbox("root", from_agent="operator", created=iso(40))
        self.outbox("o1", created=iso(30))
        self.outbox("o2", created=iso(20))
        code, out, _err = self.guard("root", "--cap", "2")
        self.assertEqual(code, 3)
        self.assertIn("DENY R6:", out)
        self.assertIn("2 sends", out)
        self.assertIn("cap 2", out)

    def test_sends_outside_the_window_do_not_count(self):
        self.inbox("root", from_agent="operator", created=iso(10))
        for i in range(5):
            self.outbox("old%d" % i, created=iso(240 + i))
        self.assert_allow(*self.guard("root", "--cap", "2"))

    def test_sends_to_another_peer_do_not_count(self):
        self.inbox("root", from_agent="operator")
        for i in range(5):
            self.outbox("other%d" % i, to="peerC")
        self.assert_allow(*self.guard("root", "--cap", "2"))

    # -- R7 ---------------------------------------------------------------

    def test_last_three_agent_messages_trip_the_wire(self):
        # The inbound is from a person; the three turns before it are agents.
        self.inbox("root", from_agent="operator", created=iso(50))
        self.outbox("ours", parent="root", created=iso(40))
        self.inbox("a1", from_agent="peerA", parent="ours", created=iso(30))
        self.inbox("a2", from_agent="peerA", parent="a1", created=iso(20))
        self.inbox("a3", from_agent="peerA", parent="a2", created=iso(10))
        self.inbox("h4", from_agent="operator", parent="a3", created=iso(0))
        self.assert_deny("R7", *self.guard("h4", "--max-turn", "10"))

    def test_two_agent_messages_do_not_trip_the_wire(self):
        self.inbox("root", from_agent="operator", created=iso(20))
        self.inbox("a1", from_agent="peerA", parent="root", created=iso(10))
        self.inbox("h2", from_agent="operator", parent="a1", created=iso(0))
        self.assert_allow(*self.guard("h2", "--max-turn", "10"))

    def test_a_person_in_the_last_three_keeps_it_allowed(self):
        self.inbox("root", from_agent="operator", created=iso(40))
        self.inbox("a1", from_agent="peerA", parent="root", created=iso(30))
        self.outbox("ours", parent="a1", created=iso(20))
        self.inbox("h2", from_agent="operator", parent="ours", created=iso(10))
        self.inbox("h3", from_agent="operator", parent="h2", created=iso(0))
        self.assert_allow(*self.guard("h3", "--max-turn", "10"))


    def test_an_agent_sender_in_a_human_thread_is_answered(self):
        self.inbox("root", from_agent="operator", created=iso(20))
        self.inbox("a1", from_agent="peerA", parent="root", created=iso(10))
        self.assert_allow(*self.guard("a1"))

    def test_a_human_message_inside_an_agent_rooted_thread_is_answered(self):
        # ARCH-346 option A: an agent-originated thread is mail now; the turn cap
        # bounds it, not the identity of the root author.
        self.inbox("root", from_agent="peerA", created=iso(20))
        self.inbox("h1", from_agent="operator", parent="root", created=iso(10))
        self.assert_allow(*self.guard("h1"))

    def test_a_human_follow_up_in_a_human_thread_is_allowed(self):
        self.inbox("root", from_agent="operator", created=iso(20))
        self.inbox("h1", from_agent="operator", parent="root", created=iso(10))
        self.assert_allow(*self.guard("h1"))

    # -- R3 ---------------------------------------------------------------

    def test_check_text_denies_a_chinese_acknowledgement(self):
        self.inbox("m1", from_agent="operator")
        code, out, _err = self.guard("m1", "--check-text", "\u6536\u5230\u3002")
        self.assertEqual(code, 3)
        self.assertIn("DENY R3:", out)

    def test_check_text_denies_an_english_acknowledgement(self):
        self.inbox("m1", from_agent="operator")
        self.assert_deny("R3", *self.guard("m1", "--check-text", "No action needed."))

    def test_check_text_allows_a_substantive_draft(self):
        self.inbox("m1", from_agent="operator")
        code, out, _err = self.guard(
            "m1", "--json", "--check-text", "Port 7443 is open; I checked the listener."
        )
        self.assertEqual(code, 0, out)
        doc = json.loads(out)
        self.assertEqual(doc["verdict"], "allow")
        self.assertEqual(doc["facts"]["text_verdict"], "substantive")

    def test_check_text_does_not_override_r2(self):
        self.inbox("r1", from_agent="operator", kind="receipt.read")
        self.assert_deny(
            "R2", *self.guard("r1", "--check-text", "Port 7443 is open.")
        )

    # -- --json -----------------------------------------------------------

    def test_json_allow_has_the_full_fact_set(self):
        self.inbox("j1", from_agent="operator")
        code, out, err = self.guard("j1", "--json")
        self.assertEqual(code, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["verdict"], "allow")
        self.assertIsNone(doc["rule"])
        self.assertEqual(doc["reason"], "")
        facts = doc["facts"]
        self.assertEqual(facts["kind"], "msg.text")
        self.assertEqual(facts["root_author"], "operator")
        self.assertEqual(facts["root_from_agent"], "operator")
        self.assertEqual(facts["thread_depth"], 1)
        self.assertEqual(facts["our_turns"], 0)
        self.assertEqual(facts["peer_sends_in_window"], 0)
        # The message under evaluation is not one of the turns before it.
        self.assertEqual(facts["last_three_authors"], [])
        self.assertEqual(facts["sender"], "operator")
        self.assertNotIn("text_verdict", facts)

    def test_json_deny_carries_the_budget_facts(self):
        self.inbox("root", from_agent="operator", created=iso(40))
        self.outbox("o1", created=iso(30))
        self.outbox("o2", created=iso(20))
        code, out, err = self.guard("root", "--json", "--cap", "2")
        self.assertEqual(code, 3, err)
        doc = json.loads(out)
        self.assertEqual(doc["verdict"], "deny")
        self.assertEqual(doc["rule"], "R6")
        self.assertIn("cap 2", doc["reason"])
        self.assertEqual(doc["facts"]["peer_sends_in_window"], 2)

    # -- unevaluable ------------------------------------------------------

    def test_missing_store_exits_2_not_0(self):
        # No data/state at all: this must never read as permission to answer.
        code, out, err = self.guard("anything")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("guard could not be evaluated", err)

    def test_unknown_message_exits_2(self):
        self.inbox("m1", from_agent="operator")
        code, out, err = self.guard("nope")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("guard could not be evaluated", err)

    # -- acknowledgement matching directly ---------------------------------

    # The non-English strings below are the operators' own acknowledgements,
    # kept verbatim as test data. They are written as \u escapes so every
    # tracked file stays ASCII; the values are unchanged.
    def test_acknowledgement_normalisation(self):
        for text in ("\u6536\u5230", "\u6536\u5230\uff01", "  \u597d\u7684\u3002 ",
                     "\u660e\u767d", "\u5df2\u786e\u8ba4", "ack", "OK!", "understood.",
                     "noted", "no action needed", "No Action Needed."):
            self.assertTrue(a2a_mem.is_acknowledgement(text), text)
        for text in (
            "Port 7443 is open.",
            "ok, port 7443 is open",
            "\u6536\u5230\uff0c\u7aef\u53e3 7443 \u5df2\u5f00\u653e",
            "\u597d\u7684\uff0c\u6211\u4e0b\u5348\u5904\u7406",
            "",
        ):
            self.assertFalse(a2a_mem.is_acknowledgement(text), text)


class GuardTest(_GuardBase, unittest.TestCase):
    """Every guard rule, on real store fixtures."""

    # -- A6: a key inside an answer is a leak, and a leak is never allowed --

    def test_token_plan_key_in_draft_is_denied(self):
        self.inbox("s1", from_agent="operator")
        code, out, _ = self.guard(
            "s1", "--check-text",
            "\u7528\u8fd9\u4e2a\u5c31\u884c tp-cyc31d8oanswbj59nt0zz4nxdq0d2rxcgelh66u17slbk5hu",
        )
        self.assertEqual(code, 3, out)
        self.assertIn("DENY A6:", out)
        self.assertIn("mimo_token_plan", out)

    def test_common_key_shapes_are_denied(self):
        self.inbox("s2", from_agent="operator")
        for draft in (
            "export OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz012345",
            "https://ghp_" + "a" * 36 + "@github.com/x/y",
            "AKIAIOSFODNN7EXAMPLE",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ):
            with self.subTest(draft=draft):
                code, out, _ = self.guard("s2", "--check-text", draft)
                self.assertEqual(code, 3, out)
                self.assertIn("DENY A6:", out)

    def test_a_commit_id_is_not_a_secret(self):
        self.inbox("s3", from_agent="operator")
        code, out, _ = self.guard(
            "s3", "--json", "--check-text",
            "\u5df2\u90e8\u7f72\u5230 "
            "1978fb5b73b6ef2a2e1a1f7f7e98002a8b774398ca27f1c16ff449fc10241b99",
        )
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["facts"]["secret_verdict"], "clean")

    def test_a_leak_is_reported_ahead_of_the_acknowledgement_rule(self):
        self.inbox("s4", from_agent="operator")
        code, out, _ = self.guard(
            "s4", "--check-text", "\u6536\u5230 tp-cyc31d8oanswbj59nt0zz4nxdq0d2rxcgelh66u17slbk5hu"
        )
        self.assertEqual(code, 3, out)
        self.assertIn("DENY A6:", out)

    def test_allow_carries_a_clean_secret_verdict(self):
        self.inbox("s5", from_agent="operator")
        code, out, _ = self.guard(
            "s5", "--json", "--check-text",
            "\u7aef\u53e3 7443 \u5df2\u5f00\u653e\uff0c\u914d\u7f6e\u89c1 docs/operations.md",
        )
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["facts"]["secret_verdict"], "clean")


if __name__ == "__main__":
    unittest.main()
