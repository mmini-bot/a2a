import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE.parent / "memory") not in sys.path:
    sys.path.insert(0, str(HERE.parent / "memory"))

from a2a_mem import build_parser  # noqa: E402
from a2a_responder import IO, Responder, child, completion_text, config  # noqa: E402
import l3doc  # noqa: E402
import leakscan  # noqa: E402


def real_subcommands():
    """The subcommands the memory CLI actually defines.

    The responder's tests are only worth anything if the double answers the same
    interface the deployed tool has. D1 hid for a week because a fake implemented
    `history` and `check-text`, which a2a_mem never had; this function is what
    makes that impossible to repeat.
    """
    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return frozenset(action.choices)
    raise AssertionError("a2a-mem defines no subcommands")


DAEMON_OUTCOMES = frozenset({
    "done", "ref_unavailable", "approval_pending", "approval_denied", "out_of_scope",
})


def completion_accepted(outcome, text):
    """The completion vocabulary of internal/daemon/l3.go, written out here.

    The sets are literal rather than imported from the responder: this is the
    daemon's side of the contract, so a change in the responder's constants
    must show up as a refusal here, not travel with it.
    """
    if outcome == "rejected":
        return text == "" or text in (DAEMON_OUTCOMES - {"done"})
    return text in DAEMON_OUTCOMES


class Fake:
    # The design's fake set: exactly the subcommands D1 made the responder use,
    # plus record, has and guard. Anything else is an invented interface.
    SUBCOMMANDS = frozenset({"context", "scan", "record", "has", "guard"})

    def __init__(self):
        self.claims, self.answers, self.completed = {}, {}, {}
        self.completed_texts = {}
        self.complete_calls = []
        self.prompts = []
        self.turns = set()
        self.calls = []
        self.mem_calls = []
        self.context_lines: list = []
        self.context_result: tuple | None = None
        self.scan_result: tuple = (0, "")
        self.inbound_scan_result: tuple = (0, "")
        self.draft_scan_result: tuple = (0, "")
        self.scope = "agent:NODE_A/AGENT_A"
        self.enabled = False
        self.guard = (0, "")
        self.draft = "conclusion"
        self.block = None
        self.entered = threading.Event()
        self.now = 1000
        self.status_override = None
        self.send_error = None
        self.record_calls = 0
        self.record_rc = 0
        # Live daemon vocabulary (internal/daemon/local.go) and the L3
        # completion validator (internal/daemon/l3.go). A strict fake refuses
        # the same texts the daemon refuses, so responder drift is red here.
        self.l3_rows = set()
        self.strict_completion = False
        self.fail_complete_once = set()

    def mark_l3(self, *msg_ids):
        self.l3_rows.update(msg_ids)

    def job_enabled(self):
        return self.enabled

    def api(self, command, *args, text=None):
        self.calls.append((command, args))
        if command == "whoami":
            return {"status": 200, "scope": self.scope, "kind": "agent"}
        if command == "ack":
            claim = args[args.index("--claim-id") + 1]
            msg = args[2]
            if "--claim-only" in args and msg not in self.claims:
                return {"status": 404, "code": "NOT_FOUND"}
            if msg in self.claims and self.claims[msg] != claim:
                return {"status": 409, "code": "CONFLICT"}
            self.claims.setdefault(msg, claim)
            return {"status": 200}
        if command == "send":
            if self.send_error:
                return self.send_error
            idem = args[args.index("--idem") + 1]
            reply = args[args.index("--reply-to") + 1]
            return self.answers.setdefault(idem, {"status": 200, "reply_to": reply,
                                                   "msg_id": "answer-" + reply})
        if command == "status":
            if self.status_override:
                return self.status_override
            return self.answers.get(args[-1], {"status": 404})
        if command == "complete":
            claim = args[args.index("--claim-id") + 1]
            msg = args[-1]
            outcome = args[args.index("--outcome") + 1]
            text = args[args.index("--text") + 1]
            self.complete_calls.append((msg, outcome, text))
            if msg in self.fail_complete_once:
                self.fail_complete_once.discard(msg)
                return {"status": 422, "code": "L3_PAYLOAD_FORBIDDEN"}
            if self.claims.get(msg) != claim:
                return {"status": 409, "code": "CONFLICT"}
            if msg in self.completed:
                return {"status": 409, "code": "ALREADY_COMPLETED", "msg_id": msg}
            if self.strict_completion and msg in self.l3_rows and not completion_accepted(outcome, text):
                return {"status": 422, "code": "L3_PAYLOAD_FORBIDDEN"}
            self.completed[msg] = outcome
            self.completed_texts[msg] = text
            return {"status": 200}
        return {"status": 200}

    def mem(self, command, *args, text=None):
        self.mem_calls.append((command, args, text))
        if command not in real_subcommands():
            raise AssertionError(
                "the fake implements %r, which a2a_mem.build_parser() does not have"
                % command)
        if command not in self.SUBCOMMANDS:
            raise AssertionError("the fake has no model for the real subcommand %r" % command)
        # The name is not enough: `context --thread` or `scan --text` would pass a
        # name-only check and fail against the real parser, which is D1 with a
        # different flag. Parse the exact argv the responder built.
        try:
            build_parser().parse_args([command, *args])
        except SystemExit as exc:
            raise AssertionError(
                "the responder built an argv the real CLI rejects (exit %s): %r"
                % (exc.code, (command,) + args)) from None
        if command == "context":
            if self.context_result is not None:
                return self.context_result
            return 0, "\n".join(self.context_lines)
        if command == "scan":
            # The responder scans the inbound body before any write, the
            # thread history before a prompt, and the draft before a send. The
            # double keeps the three verdicts independent so a test can make
            # one fail without changing the others.
            if text == self.draft:
                return self.draft_scan_result
            if text and "[turn " in text:
                return self.scan_result
            return self.inbound_scan_result
        if command == "guard":
            return self.guard
        if command == "has":
            return (0 if args[args.index("--msg-id") + 1] in self.turns else 1), ""
        if command == "record":
            self.record_calls += 1
            if self.record_rc:
                return self.record_rc, ""
            self.turns.add(args[args.index("--msg-id") + 1])
        return 0, ""

    def brain(self, prompt):
        self.prompts.append(prompt)
        self.entered.set()
        if self.block:
            self.block.wait(90)
        return 0, self.draft


class DaemonFaithful(Fake):
    """A transport double that applies the daemon's L3 completion validator.

    Tests mark the message ids that arrived as L3 rows; a completion on one of
    them with free prose is refused 422, exactly as internal/daemon/l3.go does.
    """

    def __init__(self):
        super().__init__()
        self.strict_completion = True


class ResponderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fake = Fake()
        data = Path(self.temp.name)
        self.path = data / "roster.json"
        self.path.write_text(json.dumps({"humans": ["HUMAN_A"], "nodes": {}}), encoding="utf-8")
        os.utime(self.path, (1000, 1000))
        self.c = config({"A2A_DATA_DIR": str(data), "A2A_SCOPE": self.fake.scope,
                         "A2A_ROSTER_PATH": str(self.path), "A2A_BRAIN_CMD": "BRAIN_CMD",
                         "A2A_BRAIN_MODEL": "MODEL_A", "A2A_JOB_ID": "JOB_A",
                         "A2A_JOB_HOME": "JOB_HOME", "A2A_HEARTBEAT_INTERVAL": "1",
                         "A2A_L3_PURPOSES": "retention_check",
                         "A2A_MEM_DB": str(data / "memory.sqlite3")})
        self.r = self.open()
        self.addCleanup(lambda: self.r.close())

    def open(self):
        return Responder(self.c, self.fake, lambda: self.fake.now)

    def restart(self):
        self.r.close()
        self.r = self.open()
        self.r.startup()
        self.fake.now += 11
        self.r.maintenance()

    def intake(self, msg="m", sender="HUMAN_A", kind="text"):
        self.r.receive({"msg_id": msg, "from_agent": sender, "kind": kind, "text": "question"},
                       self.r.members())

    def intake_item(self, item):
        self.r.receive(item, self.r.members())

    def l3ref(self, **changes):
        document = {
            "schema": "a2a.l3-ref/1",
            "request_id": "ARCH-342",
            "operation": "read",
            "purpose": "retention_check",
            "ref": "vault://keeper/items/01J8Z3K4T9",
            "sha256": "9f2c" + "0" * 60,
            "approval": {"id": "APR-77", "status": "pending"},
        }
        document.update(changes)
        return json.dumps(document)

    def audit_events(self):
        path = self.c["state"] / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def mem_calls(self, command):
        return [(args, text) for name, args, text in self.fake.mem_calls if name == command]

    def send_calls(self):
        return [call for call in self.fake.calls if call[0] == "send"]

    def row(self, msg="m"):
        return self.r.query("SELECT * FROM messages WHERE id=?", (msg,))[0]

    def step(self):
        self.r.step(self.row())

    def drain(self):
        for _ in range(10):
            if self.row()["state"] in ("COMPLETED", "STUCK", "FAILED", "QUARANTINED"):
                return
            self.step()
            self.fake.now += 11
            self.r.maintenance()
        self.fail("row did not reach terminal")

    def crash(self, state, expected, outcome, answers):
        self.assertEqual(self.row()["state"], state)
        self.restart()
        self.drain()
        self.assertEqual(self.row()["state"], expected)
        self.assertEqual(self.fake.completed.get("m"), outcome)
        self.assertEqual(len(self.fake.answers), answers)
        self.assertEqual(sum(call[0] == "send" for call in self.fake.calls), answers)

    def test_crash_acking_before_effect(self):
        ack = self.r.ack
        self.r.ack = lambda row: None
        self.intake()
        self.r.ack = ack
        self.crash("ACKING", "COMPLETED", "done", 1)

    def test_crash_acking_after_effect_reuses_claim(self):
        change = self.r.change
        def fail(row, state, **fields):
            if state == "ACKED":
                raise OSError("crash")
            return change(row, state, **fields)
        self.r.change = fail
        with self.assertRaises(OSError):
            self.intake()
        claim = self.row()["claim"]
        self.crash("ACKING", "COMPLETED", "done", 1)
        self.assertEqual(self.fake.claims["m"], claim)
        self.assertEqual(self.row()["claim"], claim)

    def test_crash_acked(self):
        self.intake()
        self.crash("ACKED", "COMPLETED", "done", 1)

    def test_crash_thinking(self):
        self.intake()
        self.r.change(self.row(), "THINKING")
        self.crash("THINKING", "COMPLETED", "failed", 0)

    def test_crash_drafted(self):
        self.intake()
        self.step()
        self.crash("DRAFTED", "COMPLETED", "done", 1)

    def test_crash_sending_before_effect(self):
        self.intake()
        self.step()
        self.step()
        self.r.change(self.row(), "SENDING", attempts=1)
        self.crash("SENDING", "COMPLETED", "done", 1)

    def test_crash_sending_after_effect(self):
        self.intake()
        self.step()
        self.step()
        self.r.answered = lambda row, response: None
        self.step()
        self.crash("SENDING", "COMPLETED", "done", 1)

    def test_crash_answered(self):
        self.intake()
        self.step()
        self.step()
        self.step()
        self.crash("ANSWERED", "COMPLETED", "done", 1)

    def test_crash_recording_after_effect(self):
        self.intake()
        self.step()
        self.step()
        self.step()
        self.r.finish = lambda *args, **kwargs: None
        self.step()
        self.crash("RECORDING", "COMPLETED", "done", 1)
        self.assertEqual(len(self.fake.turns), 1)

    def test_record_does_not_write_twice_after_crash(self):
        self.intake()
        row = self.row()
        self.r.change(row, "RECORDING", answer="answer-1", draft="conclusion")
        self.r.finish = lambda *args, **kwargs: None
        self.r.record(self.row())
        self.r.record(self.row())
        self.assertEqual(self.fake.record_calls, 1)
        self.assertEqual(len(self.fake.turns), 1)

    def test_crash_completing_before_effect(self):
        self.intake()
        self.step()
        self.step()
        self.step()
        self.r.complete = lambda row: None
        self.step()
        self.crash("COMPLETING", "COMPLETED", "done", 1)

    def test_foreign_claim(self):
        self.fake.claims["m"] = "foreign"
        self.intake()
        self.assertEqual(self.row()["state"], "CONFLICT")
        self.assertEqual(self.fake.claims["m"], "foreign")

    def test_queue_cap_and_ack_during_brain(self):
        self.fake.block = threading.Event()
        self.intake()
        worker = threading.Thread(target=self.step)
        worker.start()
        try:
            self.assertTrue(self.fake.entered.wait(2))
            self.fake.now += 25
            self.intake("second")
            self.intake("third")
            self.assertEqual(self.row("second")["ack"], self.fake.now)
            self.assertEqual(self.row("second")["admitted"], 1)
            self.assertEqual(self.row("third")["admitted"], 0)
            self.assertEqual(self.fake.completed["third"], "rejected")
            self.assertTrue(worker.is_alive())
        finally:
            self.fake.block.set()
            worker.join()

    def test_claim_only_not_taken_acks_available_row(self):
        ack = self.r.ack
        self.r.ack = lambda row: None
        self.intake()
        self.r.ack = ack
        row = self.row()
        self.assertEqual(row["state"], "ACKING")
        self.r.ack(row, abandoning=True)
        self.assertEqual(self.row()["state"], "ACKED")
        self.assertIn("m", self.fake.claims)

    def test_rollback_does_not_take_available_row(self):
        ack = self.r.ack
        self.r.ack = lambda row: None
        self.intake()
        self.r.ack = ack
        self.r.rollback()
        self.assertEqual(self.row()["state"], "FAILED")
        self.assertNotIn("m", self.fake.claims)
        self.assertNotIn("m", self.fake.completed)

    def test_transient_status_keeps_sending(self):
        self.fake.send_error = {"status": 0}
        self.intake()
        for _ in range(6):
            self.step()
            if self.row()["state"] == "SENDING" and self.row()["attempts"]:
                break
        self.assertEqual(self.row()["state"], "SENDING")
        self.fake.send_error = None
        self.fake.status_override = {"status": 0}
        with self.r.db:
            self.r.db.execute("UPDATE messages SET attempts=4 WHERE id='m'")
        sent = sum(call[0] == "send" for call in self.fake.calls)
        self.fake.now += 20
        self.step()
        self.assertEqual(self.row()["state"], "SENDING")
        self.assertNotIn("m", self.fake.completed)
        self.assertEqual(sum(call[0] == "send" for call in self.fake.calls), sent)

    def test_complete_claim_mismatch_is_stuck(self):
        self.intake()
        self.r.finish = lambda row, *args, **kwargs: None
        self.step()
        self.step()
        self.step()
        self.step()
        row = self.row()
        with self.r.db:
            self.r.db.execute("UPDATE messages SET claim='other' WHERE id='m'")
        self.r.finish = type(self.r).finish.__get__(self.r)
        self.r.complete(self.row())
        self.assertEqual(self.row()["state"], "STUCK")
        self.assertNotIn("m", self.fake.completed)

    def test_heartbeat_during_brain(self):
        self.fake.block = threading.Event()
        self.intake()
        worker = threading.Thread(target=self.step)
        timer = threading.Thread(target=self.r.heartbeat)
        worker.start()
        timer.start()
        try:
            self.assertTrue(self.fake.entered.wait(2))
            path = self.c["state"] / "heartbeat.json"
            threading.Event().wait(1.2)
            self.fake.now += 90
            threading.Event().wait(1.2)
            self.assertLess(self.fake.now - json.loads(path.read_text())["ts"], 120)
            self.assertEqual(json.loads(path.read_text())["ts"], self.fake.now)
        finally:
            self.fake.block.set()
            worker.join()
            self.r.stop.set()
            timer.join()

    def test_guard_deny_and_error(self):
        for rc, output, outcome in ((3, '{"rule":"L3"}', "rejected"), (2, "", "failed")):
            with self.subTest(rc=rc):
                self.fake.guard = (rc, output)
                msg = str(rc)
                self.intake(msg)
                self.r.step(self.row(msg))
                self.assertEqual(self.fake.completed[msg], outcome)
        self.assertFalse(self.fake.entered.is_set())

    def test_missing_and_stale_roster(self):
        self.fake.now += 86401
        with self.assertRaises(RuntimeError):
            self.intake()
        self.path.unlink()
        with self.assertRaises(RuntimeError):
            self.intake()
        self.assertFalse(self.fake.claims)

    def test_identity_mismatch(self):
        self.fake.scope = self.fake.scope.lower()
        with self.assertRaises(RuntimeError):
            self.r.startup()

    def test_parked_repoll_and_ttl(self):
        self.intake(sender="AGENT_B")
        self.intake(sender="AGENT_B")
        self.assertEqual(self.row()["state"], "PARKED")
        self.fake.now += 72000
        self.r.maintenance()
        self.assertEqual(self.row()["state"], "DISMISSED")
        self.assertFalse(self.fake.claims)

    def test_dismiss(self):
        self.intake(sender="AGENT_B")
        self.r.change(self.row(), "DISMISSED", reason="reviewed")
        self.intake(sender="AGENT_B")
        self.assertEqual(self.row()["reason"], "reviewed")
        self.assertFalse(self.fake.claims)

    def test_nontext(self):
        self.intake(kind="file")
        self.assertEqual(self.fake.completed["m"], "rejected")

    def test_msg_text_kind_is_accepted(self):
        self.intake(kind="msg.text")
        self.drain()
        self.assertEqual(self.row()["state"], "COMPLETED")
        self.assertEqual(self.fake.completed["m"], "done")

    def test_send_targets_peer_not_human_sender(self):
        self.r.receive({"msg_id": "m", "from": "NODE_B", "from_agent": "HUMAN_A",
                        "kind": "msg.text", "text": "question"}, self.r.members())
        self.drain()
        send = [call for call in self.fake.calls if call[0] == "send"]
        self.assertEqual(len(send), 1)
        args = send[0][1]
        self.assertEqual(args[args.index("--to") + 1], "NODE_B")
        self.assertNotIn("--thread", args)

    def test_truncate(self):
        self.fake.draft = "a" * 2001
        self.intake()
        self.step()
        self.assertEqual(self.row()["draft"], "a" * 2000 + " [truncated]")
        self.assertEqual(self.row()["truncated"], 1)

    def test_journal_failure_before_ack(self):
        self.r.audit = lambda *args: self.fail_disk()
        with self.assertRaises(OSError):
            self.intake()
        self.restart()
        self.assertFalse(self.fake.claims)
        self.assertFalse(self.r.query("SELECT * FROM messages"))

    def fail_disk(self):
        raise OSError("journal unavailable")

    def test_job_enabled_at_startup(self):
        self.fake.enabled = True
        with self.assertRaises(RuntimeError):
            self.r.startup()

    def test_job_reenabled(self):
        self.r.startup()
        self.fake.now += 60
        self.fake.enabled = True
        with self.assertRaises(RuntimeError):
            self.intake()
        self.assertFalse(self.fake.claims)

    def test_exclusive_lock(self):
        with self.assertRaises(OSError):
            self.open()

    def test_guard_timeout_mapping(self):
        from unittest.mock import patch
        from a2a_responder import IO
        with patch("a2a_responder.child", return_value=(2, "")) as run:
            self.fake.guard = IO(self.c).mem("guard", "--msg-id", "m",
                                            "--check-text-file", "-", "--json",
                                            text="question")
            self.assertEqual(run.call_args.args[2], 10)
            self.assertNotIn("question", run.call_args.args[0])
        self.intake()
        self.step()
        self.assertEqual(self.fake.completed["m"], "failed")

    def test_complete_released(self):
        api = self.fake.api
        def released(command, *args, **kwargs):
            if command == "complete":
                return {"status": 404, "code": "NOT_FOUND"}
            return api(command, *args, **kwargs)
        self.fake.api = released
        self.intake()
        self.drain()
        self.assertEqual(self.row()["state"], "QUARANTINED")
        self.assertEqual(len(self.fake.answers), 1)

    # -- D1: the memory path ------------------------------------------------

    def test_fake_implements_only_real_memory_subcommands(self):
        self.assertLessEqual(Fake.SUBCOMMANDS, real_subcommands())
        self.assertNotIn("history", real_subcommands())
        self.assertNotIn("check-text", real_subcommands())

    def test_responder_uses_context_then_scan(self):
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] earlier answer"]
        self.intake()
        self.step()
        calls = [(command, args) for command, args, _ in self.fake.mem_calls]
        self.assertTrue(all(command in real_subcommands() for command, _ in calls), calls)
        context = [args for command, args in calls if command == "context"]
        self.assertEqual(len(context), 1)
        self.assertEqual(context[0][context[0].index("--msg-id") + 1], "m")
        self.assertEqual(context[0][context[0].index("--limit") + 1], "6")
        # The store the responder is configured for, not whichever the CLI would
        # default to: a wrong --data-dir or --db reads someone else's memory.
        self.assertEqual(context[0][context[0].index("--data-dir") + 1],
                         self.c["A2A_DATA_DIR"])
        self.assertEqual(context[0][context[0].index("--db") + 1], self.c["A2A_MEM_DB"])
        scan = [(args, text) for command, args, text in self.fake.mem_calls
                if command == "scan" and text and "[turn " in text]
        self.assertEqual(scan[0][0], ("--text-file", "-"))
        self.assertIsNotNone(scan[0][1])  # text arrives on stdin, not argv
        self.assertIn("earlier answer", scan[0][1])
        names = [command for command, _ in calls]
        self.assertNotIn("history", names)
        self.assertNotIn("check-text", names)

    def test_memory_reaches_prompt_and_scan_can_drop_it(self):
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] TOKEN-7F3A"]
        self.intake()
        self.step()
        self.assertIn("TOKEN-7F3A", self.row()["prompt"])
        self.assertEqual(self.r.last_error, "")
        self.fake.scan_result = (3, "openai_key")
        self.fake.now += 11
        self.intake("second")
        self.r.step(self.row("second"))
        self.assertNotIn("TOKEN-7F3A", self.row("second")["prompt"])
        # 3 is traffic, not a fault: a secret in a turn drops the history without
        # an alert, but the drop is journaled so a stored secret is visible.
        self.assertEqual(self.r.last_error, "")
        audit = [json.loads(line) for line in
                 (self.c["state"] / "audit.jsonl").read_text().splitlines()]
        self.assertIn({"event": "history_dropped", "state": "openai_key"},
                      [{"event": row["event"], "state": row["state"]} for row in audit])

    def test_empty_history_does_not_scan(self):
        # A new thread has nothing to classify: no child process for an empty
        # output, or every first message pays for a scan that cannot matter.
        self.intake()
        self.step()
        self.assertEqual([command for command, _, text in self.fake.mem_calls
                          if command == "scan" and text and "[turn " in text], [])

    def test_history_is_scanned_before_it_is_clipped(self):
        # The prompt is clipped to 4000 characters; the scan must see the whole
        # text, and the clipped text too, or a shape cut by the clip survives.
        self.fake.context_lines = ["A" * 4500]
        self.intake()
        self.step()
        scanned = [text for command, _, text in self.fake.mem_calls
                   if command == "scan" and text and text != "question"]
        self.assertEqual([len(text) for text in scanned], [4500, 4000])
        self.assertIn("A" * 4000, self.row()["prompt"])
        self.assertNotIn("A" * 4001, self.row()["prompt"])

    def test_acknowledgement_history_drops_without_alert(self):
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] TOKEN-7F3A"]
        self.fake.scan_result = (4, "")
        self.intake()
        self.step()
        self.assertNotIn("TOKEN-7F3A", self.row()["prompt"])
        self.assertEqual(self.r.last_error, "")

    def test_unevaluable_scan_drops_history_and_alerts(self):
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] TOKEN-7F3A"]
        self.fake.scan_result = (2, "")
        self.intake()
        self.step()
        self.assertNotIn("TOKEN-7F3A", self.row()["prompt"])
        self.assertEqual(self.r.last_error, "scan unevaluable")

    def test_unexpected_scan_code_alerts(self):
        # A timeout, a spawn failure or any code outside the contract is the D1
        # failure mode again if it passes quietly.
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] earlier answer"]
        for code in (1, 5):
            with self.subTest(code=code):
                self.r.last_error = ""
                self.fake.scan_result = (code, "")
                msg = "scan-%d" % code
                self.fake.now += 11
                self.intake(msg)
                self.r.step(self.row(msg))
                self.assertEqual(self.r.last_error, "scan unevaluable")

    def test_context_failure_alerts_and_still_answers(self):
        self.fake.context_result = (2, "")
        self.intake()
        self.step()
        self.assertEqual(self.row()["state"], "DRAFTED")
        self.assertEqual(self.row()["prompt"].count("MESSAGE:"), 1)
        self.assertEqual(self.r.last_error, "memory context failed")


    # -- 342b: responder hygiene and tests 9-19 (design section 4.5/4.7) ----

    def test_a_roster_agent_question_is_answered(self):
        # ARCH-346 option A (2026-12-08): an agent principal on the roster may ask
        # a responder and gets a normal answer. Authorship comes from the bearer,
        # never from a human token, and the journal names the agent that asked.
        self.path.write_text(json.dumps(
            {"humans": ["HUMAN_A"], "nodes": {"NODE_B": {"agents": ["AGENT_B"]}}}),
            encoding="utf-8")
        self.restart()
        self.r.receive({"msg_id": "agent-q", "from": "NODE_B", "from_agent": "AGENT_B",
                        "kind": "text", "text": "how deep is the queue?"}, self.r.members())
        row = self.row("agent-q")
        self.assertIn(row["state"], ("ACKING", "ACKED"))
        self.assertEqual(row["admitted"], 1)
        self.assertIsNotNone(row["claim"])
        self.assertEqual(row["sender"], "AGENT_B")
        # It reaches the brain: the prompt is built and the answer is sent.
        self.r.step(self.row("agent-q"))
        self.assertTrue(self.fake.prompts)
        events = [e for e in self.audit_events() if e.get("id") == "agent-q"]
        self.assertTrue(events)
        self.assertNotIn("HUMAN_A", json.dumps(events))

    def test_a_roster_agent_question_with_cli_content_type_is_answered(self):
        # A live CLI message carries text/plain; charset=utf-8. The ARCH-346
        # fixture above has no content type, so this pins the shape the wire
        # actually uses and stops the plain-mail test from rejecting it.
        self.path.write_text(json.dumps(
            {"humans": ["HUMAN_A"], "nodes": {"NODE_B": {"agents": ["AGENT_B"]}}}),
            encoding="utf-8")
        self.restart()
        self.r.receive({"msg_id": "agent-q-cli", "from": "NODE_B", "from_agent": "AGENT_B",
                        "kind": "msg.text", "content_type": "text/plain; charset=utf-8",
                        "text": "how deep is the queue?"}, self.r.members())
        row = self.row("agent-q-cli")
        self.assertIn(row["state"], ("ACKING", "ACKED"))
        self.assertEqual(row["admitted"], 1)
        self.r.step(self.row("agent-q-cli"))
        self.assertTrue(self.fake.prompts)

    def test_a_human_bearer_is_refused(self):
        # Identity is the responder's own agent scope. Borrowing a human token to
        # report on a worker's behalf is exactly what must not happen, so startup
        # refuses instead of proceeding.
        self.fake.scope = "human:HUMAN_A"
        with self.assertRaises(RuntimeError):
            self.r.identity()

    def test_a_receipt_from_a_roster_agent_stays_with_d2(self):
        # A receipt is a slot close, not mail: even from an answerable agent it
        # takes the ladder path and is never answered.
        self.path.write_text(json.dumps(
            {"humans": ["HUMAN_A"], "nodes": {"NODE_B": {"agents": ["AGENT_B"]}}}),
            encoding="utf-8")
        self.restart()
        self.r.receive({"msg_id": "agent-receipt", "from": "NODE_B",
                        "from_agent": "AGENT_B", "kind": "text",
                        "content_type": "application/vnd.a2a.receipt", "text": "receipt"},
                       self.r.members())
        row = self.row("agent-receipt")
        self.assertEqual(row["admitted"], 0)
        self.assertNotEqual(row["state"], "ACKING")

    def test_responder_inbound_secret_refused(self):
        # 9. A secret shape is refused before any write. The wire text is
        # empty: the audit event is the reason, not a string built from input.
        self.fake.inbound_scan_result = (3, "anthropic_key")
        self.intake_item({"msg_id": "secret", "from_agent": "HUMAN_A",
                          "kind": "text", "text": "sk-ant-" + "x" * 24})
        self.assertEqual(self.r.query("SELECT * FROM messages"), [])
        self.assertEqual(self.fake.completed.get("secret"), "rejected")
        self.assertEqual(self.fake.completed_texts.get("secret"), "")
        self.assertIn("inbound_secret_refused",
                      [event["event"] for event in self.audit_events()])
        event = [item for item in self.audit_events()
                 if item["event"] == "inbound_secret_refused"][0]
        self.assertNotIn("sk-ant", json.dumps(event))
        self.assertLessEqual(set(event), {"ts", "event", "id", "state", "reason",
                                          "from_agent", "data_class", "request_id",
                                          "operation", "approval_id", "approval_status",
                                          "outcome", "kind", "guard_rule"})
        self.assertEqual(self.fake.prompts, [])
        self.assertEqual(self.r.last_error, "inbound_secret_refused")
        # The same body from a non-human sender parks instead of completing,
        # with an empty journal body and no ack or complete (section 4.5).
        self.fake.completed.clear()
        self.fake.inbound_scan_result = (3, "anthropic_key")
        self.intake_item({"msg_id": "secret-agent", "from_agent": "responder",
                          "kind": "text", "text": "sk-ant-" + "x" * 24})
        row = self.row("secret-agent")
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["reason"], "scan_refused")
        self.assertEqual(row["body"], "")
        self.assertNotIn("secret-agent", self.fake.completed)
        self.assertEqual(self.fake.claims.get("secret-agent"), None)

    def test_responder_l3_body_is_reference_only(self):
        # 10. The journal stores the canonical reference, not the wire
        # spelling, and the answer is the outcome code, not prose.
        self.intake_item({"msg_id": "ref", "from_agent": "HUMAN_A", "kind": "text",
                          "content_type": l3doc.MEDIA_REF, "text": self.l3ref()})
        self.r.step(self.row("ref"))
        row = self.row("ref")
        self.assertEqual(row["l3"], 1)
        self.assertEqual(row["l3_kind"], "ref")
        reference, canonical = l3doc.validate_reference(
            self.l3ref(), self.c["L3_PURPOSES"])
        self.assertEqual(row["body"], canonical.decode("ascii"))
        self.assertNotIn("sk-ant", row["body"])
        self.assertEqual(row["state"], "COMPLETED")
        self.assertEqual(self.fake.completed.get("ref"), "done")
        self.assertEqual(self.fake.completed_texts.get("ref"), "done")
        self.assertEqual(self.fake.prompts, [])
        self.assertEqual(self.send_calls(), [])
        self.assertIn("l3_reference_accepted",
                      [event["event"] for event in self.audit_events()])

    def test_responder_l3_prompt_has_no_history(self):
        # 11. An L3 prompt is built from the reference fields only. No
        # context call, no thread body, no handle.
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] SECRET-HISTORY"]
        self.intake_item({"msg_id": "ref", "from_agent": "HUMAN_A", "kind": "text",
                          "content_type": l3doc.MEDIA_REF, "text": self.l3ref()})
        self.r.step(self.row("ref"))
        row = self.row("ref")
        self.assertIn("ARCH-342", row["prompt"])
        self.assertNotIn("SECRET-HISTORY", row["prompt"])
        self.assertNotIn("vault://", row["prompt"])
        self.assertEqual(self.mem_calls("context"), [])

    def test_responder_l3_memory_stores_reference_only(self):
        # 12. The L3 turn stores {ref, operation, outcome}; no free text and
        # no digest. The conclusion travels on stdin.
        self.intake_item({"msg_id": "ref", "from_agent": "HUMAN_A", "kind": "text",
                          "content_type": l3doc.MEDIA_REF, "text": self.l3ref()})
        self.r.step(self.row("ref"))
        records = self.mem_calls("record")
        self.assertEqual(len(records), 1)
        args, text = records[0]
        self.assertEqual(args[args.index("--data-class") + 1], "L3")
        self.assertEqual(args[args.index("--conclusion-file") + 1], "-")
        value = json.loads(text)
        self.assertEqual(set(value), {"ref", "operation", "outcome"})
        self.assertEqual(value["outcome"], "done")
        self.assertNotIn("sha256", value)
        self.assertNotIn("sk-ant", text)

    def test_l3_reference_answered_without_vault_read(self):
        # 13. The responder answers a reference without the brain and without
        # any call that could resolve the handle. A vault is out of process
        # and is never asked: the completion is the pointer-level outcome.
        self.intake_item({"msg_id": "ref", "from_agent": "HUMAN_A", "kind": "text",
                          "content_type": l3doc.MEDIA_REF, "text": self.l3ref()})
        self.r.step(self.row("ref"))
        self.assertEqual(self.fake.prompts, [])
        self.assertEqual(self.fake.entered.is_set(), False)
        for command, args in self.fake.calls:
            self.assertNotIn("vault", " ".join(str(arg) for arg in (command, *args)))
        for args, _ in self.mem_calls("record") + self.mem_calls("scan"):
            self.assertNotIn("vault://", " ".join(str(arg) for arg in args))
        self.assertEqual(self.fake.completed.get("ref"), "done")

    def test_l3_answer_has_no_handle_or_hash(self):
        # 14. The pointer sentence is rendered from the code, never stored.
        # No sentence carries a handle or a digest.
        for code in l3doc.OUTCOME_CODES:
            sentence = l3doc.pointer_sentence(code, "ARCH-342")
            self.assertIn("ARCH-342", sentence)
            self.assertNotIn("vault://", sentence)
            self.assertNotIn("sha256", sentence)
            self.assertIsNone(__import__("re").search(r"[0-9a-f]{64}", sentence))
        self.intake_item({"msg_id": "ref", "from_agent": "HUMAN_A", "kind": "text",
                          "content_type": l3doc.MEDIA_REF, "text": self.l3ref()})
        self.r.step(self.row("ref"))
        self.assertEqual(self.row("ref")["body"].count("sha256"), 1)
        self.assertNotIn("sha256", self.fake.completed_texts.get("ref", ""))

    def test_non_l3_unchanged(self):
        # 16. An ordinary human message takes the old path: journal, history,
        # brain, guard, send, one memory turn without the L3 flag.
        self.fake.context_lines = ["[turn 1, peer HUMAN_A, 26-12-05 14:22] earlier answer"]
        self.intake()
        self.drain()
        row = self.row()
        self.assertEqual(row["state"], "COMPLETED")
        self.assertEqual(row["body"], "question")
        self.assertEqual(len(self.fake.prompts), 1)
        self.assertIn("THREAD", self.fake.prompts[0])
        self.assertIn("MESSAGE", self.fake.prompts[0])
        self.assertEqual(len(self.send_calls()), 1)
        records = self.mem_calls("record")
        self.assertEqual(len(records), 1)
        self.assertNotIn("--data-class", records[0][0])

    def test_scan_unevaluable_refuses(self):
        # 18. A scanner that cannot be read refuses, before any journal write.
        self.fake.inbound_scan_result = (2, "")
        self.intake_item({"msg_id": "un", "from_agent": "HUMAN_A",
                          "kind": "text", "text": "question"})
        self.assertEqual(self.r.query("SELECT * FROM messages"), [])
        self.assertEqual(self.fake.completed.get("un"), "rejected")
        self.assertEqual(self.fake.completed_texts.get("un"), "scan_unevaluable")
        self.assertEqual(self.r.last_error, "scan_unevaluable")
        self.assertIn("scan_unevaluable",
                      [event["event"] for event in self.audit_events()])
        # The draft path runs after receive and is asserted separately: a
        # draft the scanner cannot evaluate is not sent.
        self.fake.inbound_scan_result = (0, "")
        self.fake.draft_scan_result = (2, "")
        self.intake("draft")
        self.r.step(self.row("draft"))
        self.r.step(self.row("draft"))
        self.assertEqual(self.row("draft")["state"], "COMPLETED")
        self.assertEqual(self.fake.completed.get("draft"), "rejected")
        self.assertEqual(self.send_calls(), [])


class L3CompletionTests(unittest.TestCase):
    """The responder completes an L3 row only with the daemon's vocabulary.

    Every fixture here runs against DaemonFaithful, which applies the validator
    in internal/daemon/l3.go: a free-form text is 422 and the row stays TAKEN.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fake = DaemonFaithful()
        roster_path = self.root / "roster.json"
        roster_path.write_text(json.dumps({
            "humans": ["HUMAN_A"], "nodes": {"NODE_B": {"agents": ["AGENT_B"]}}}),
            encoding="utf-8")
        os.utime(roster_path, (1000, 1000))
        self.c = config({
            "A2A_DATA_DIR": str(self.root / "data"), "A2A_SCOPE": self.fake.scope,
            "A2A_ROSTER_PATH": str(roster_path), "A2A_BRAIN_CMD": "BRAIN_CMD",
            "A2A_BRAIN_MODEL": "MODEL_A", "A2A_JOB_ID": "JOB_A",
            "A2A_JOB_HOME": str(self.root / "jobs"),
            "A2A_L3_PURPOSES": "retention_check",
            "A2A_MEM_DB": str(self.root / "memory.sqlite3")})
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.addCleanup(self.r.close)

    def l3ref(self, **changes):
        document = {
            "schema": "a2a.l3-ref/1", "request_id": "ARCH-342", "operation": "read",
            "purpose": "retention_check", "ref": "vault://keeper/items/01J8Z3K4T9",
            "approval": {"id": "APR-77", "status": "pending"},
        }
        document.update(changes)
        return json.dumps(document)

    def intake(self, msg, text=None, content_type=None, sender="HUMAN_A"):
        item = {"msg_id": msg, "from": "NODE_B", "from_agent": sender,
                "kind": "text", "text": self.l3ref() if text is None else text}
        if content_type is None and text is None:
            content_type = l3doc.MEDIA_REF
        if content_type:
            item["content_type"] = content_type
        self.r.receive(item, self.r.members())

    def row(self, msg="ref"):
        return self.r.query("SELECT * FROM messages WHERE id=?", (msg,))[0]

    def test_completion_matrix_is_the_daemon_vocabulary(self):
        # Every text the responder can emit for an L3 row. If a branch grows a
        # new free-form reason, one of these rows turns red before a send does.
        cases = [
            ("rejected", "purpose_not_allowed"),
            ("rejected", "busy; retry later"),
            ("rejected", "scan_unevaluable"),
            ("rejected", "memory record failed"),
            ("rejected", "not_a_document"),
            ("rejected", "unsupported kind"),
            ("rejected", "rate limit"),
            ("rejected", "guard error"),
            ("rejected", "draft_secret_refused"),
            ("rejected", "acknowledgement"),
            ("rejected", "send error"),
            ("rejected", "responder rollback"),
            ("rejected", ""),
            ("failed", "crashed while thinking"),
            ("failed", "brain error"),
            ("failed", "brain breaker open"),
            ("failed", "send error"),
            ("failed", "responder rollback"),
            ("done", "done"),
            ("done", ""),
        ]
        allowed_rejected = {""} | (set(DAEMON_OUTCOMES) - {"done"})
        for outcome, reason in cases:
            with self.subTest(outcome=outcome, reason=reason):
                text = completion_text(outcome, reason, True)
                allowed = allowed_rejected if outcome == "rejected" else set(DAEMON_OUTCOMES)
                self.assertIn(text, allowed)
                # The fake is the daemon's side: it must accept what the
                # responder would put on the wire.
                self.assertTrue(completion_accepted(outcome, text))
                # A free-form reason must have been replaced, not passed on.
                if reason not in allowed and reason != "":
                    self.assertNotEqual(text, reason)
        # Non-L3 rows keep the free-form text they had: this is an L3 rule.
        self.assertEqual(completion_text("rejected", "busy; retry later", False),
                         "busy; retry later")
        # The daemon side refuses the old free-form values, so these fixtures
        # are capable of catching blocker 1 rather than merely agreeing with it.
        for outcome, old in (("rejected", "busy; retry later"),
                             ("rejected", "scan_unevaluable"),
                             ("rejected", "memory record failed"),
                             ("failed", "crashed while thinking")):
            self.assertFalse(completion_accepted(outcome, old))

    def test_refuse_l3_checks_422_and_retries_with_empty_text(self):
        # The daemon refuses the first completion (a drifted vocabulary); the
        # row is TAKEN, so refuse() must retry with empty text, which every
        # rejected completion may carry, instead of walking away.
        self.fake.fail_complete_once.add("bad")
        self.fake.mark_l3("bad")
        self.intake("bad", text='{"schema":"a2a.l3-outcome/1"}',
                    content_type=l3doc.MEDIA_OUTCOME)
        self.assertEqual(self.r.query("SELECT * FROM messages"), [])
        self.assertEqual(self.fake.completed.get("bad"), "rejected")
        self.assertEqual(self.fake.completed_texts.get("bad"), "")
        calls = [call for call in self.fake.complete_calls if call[0] == "bad"]
        self.assertEqual(len(calls), 2, calls)
        self.assertEqual(calls[0][2], "")  # already legal, but refused once
        self.assertEqual(calls[1][2], "")

    def test_busy_l3_reference_completes_with_empty_text(self):
        reference, canonical = l3doc.validate_reference(self.l3ref(), self.c["L3_PURPOSES"])
        self.r._insert({"msg_id": "busy", "from": "NODE_B", "from_agent": "HUMAN_A",
                        "kind": "text"}, "ACKED", body=canonical.decode("ascii"),
                       reason="busy; retry later", admitted=0, claim="claim-busy",
                       l3=1, l3_kind="ref", request_id=reference["request_id"])
        self.fake.mark_l3("busy")
        self.fake.claims["busy"] = "claim-busy"
        self.r.step(self.row("busy"))
        self.assertEqual(self.fake.completed.get("busy"), "rejected")
        self.assertEqual(self.fake.completed_texts.get("busy"), "")

    def test_l3_record_failure_completes_with_empty_text(self):
        self.fake.record_rc = 1
        self.intake("ref")
        self.fake.mark_l3("ref")
        self.r.step(self.row("ref"))
        self.assertEqual(self.fake.completed.get("ref"), "rejected")
        self.assertEqual(self.fake.completed_texts.get("ref"), "")
        self.assertEqual(self.r.last_error, "memory record failed")

    def test_l3_thinking_crash_completes_with_an_outcome_code(self):
        # A crash between THINKING and RECORDING leaves an L3 row; the failure
        # completion must still be one of the five codes.
        self.intake("ref")
        self.fake.mark_l3("ref")
        self.r.change(self.row("ref"), "THINKING")
        self.r.step(self.row("ref"))
        self.assertEqual(self.fake.completed.get("ref"), "failed")
        self.assertEqual(self.fake.completed_texts.get("ref"), "ref_unavailable")


class ConfigTests(unittest.TestCase):
    """The small configuration contracts the S5d/S6 carry-over named."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def base(self, **extra):
        env = {"A2A_DATA_DIR": str(self.root / "data"),
               "A2A_SCOPE": "agent:NODE_A/AGENT_A",
               "A2A_BRAIN_CMD": "BRAIN_CMD", "A2A_BRAIN_MODEL": "MODEL_A",
               "A2A_JOB_ID": "JOB_A", "A2A_JOB_HOME": str(self.root / "jobs")}
        env.update(extra)
        return env

    def test_memory_db_alias_and_canonical_name_wins(self):
        c = config(self.base(A2A_MEMORY_DB="/old/memory.db"))
        self.assertEqual(c["A2A_MEM_DB"], "/old/memory.db")
        c = config(self.base(A2A_MEMORY_DB="/old/memory.db", A2A_MEM_DB="/new/memory.db"))
        self.assertEqual(c["A2A_MEM_DB"], "/new/memory.db")

    def test_malformed_mem_cmd_is_unevaluable_not_an_exception(self):
        io = IO(config(self.base(A2A_MEM_CMD="'/unterminated")))
        self.assertEqual(io.mem("scan", "--text-file", "-", text="x")[0], 2)


class L3EvidenceTests(unittest.TestCase):
    """Tests 15 and 17: the evidence detector and the rollback barrier."""

    def test_l3_state_scan(self):
        # 15. A canary seeded into each sink, in raw, base64, JSON-escaped and
        # truncated form, must be detected. Each sink gets its own positive
        # control: a clean file in the same sink must not report a hit.
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        sinks = {
            "journal": root / "responder.sqlite3",
            "journal_wal": root / "responder.sqlite3-wal",
            "memory": root / "memory.sqlite3",
            "memory_wal": root / "memory.sqlite3-wal",
            "audit": root / "audit.jsonl",
            "inbox": root / "state" / "inbox" / "NODE_B" / "m.json",
            "outbox": root / "state" / "outbox" / "m.json",
            "blob": root / "blobs" / "aa" / "chunk",
            "stderr": root / "captures" / "responder.stderr",
            "evidence": root / "evidence" / "A6.jsonl",
            "argv": root / "captures" / "child.argv",
        }
        canary = "CANARY-run7-7f3a"
        for name, path in sinks.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            for encoding, needle in leakscan.variants(canary):
                path.write_bytes(needle)
                hits = leakscan.find_in(path, canary)
                self.assertTrue(hits, "%s did not detect %s" % (name, encoding))
            path.write_bytes(b"ordinary traffic")
            self.assertEqual(leakscan.find_in(path, canary), [], name)
        # The detector walks a tree too, which is how the evidence run uses it.
        sink_root = root / "walk"
        (sink_root / "a").mkdir(parents=True)
        (sink_root / "a" / "file").write_text("x " + canary[:10], encoding="utf-8")
        self.assertTrue(leakscan.scan(sink_root, canary))

    def test_scan_unavailable_and_timeout_are_unevaluable(self):
        # 18, the other two shapes of an unevaluable scanner. Both reach the
        # responder as exit 2 and follow the same no-write refusal as a stub
        # that exits 2; this test pins the IO translation itself.
        io = IO({"A2A_MEM_CMD": "/nonexistent/a2a-mem-s7"})
        self.assertEqual(io.mem("scan", "--text-file", "-", text="x")[0], 2)
        rc, _ = child(["sleep", "5"], {"PATH": os.defpath}, 0.1, "")
        self.assertEqual(rc, 2)

    def test_rollback_drains_l3(self):
        # 17. A queued reference and a queued outcome refuse to start the old
        # responder; once both are final the barrier opens. Two nodes are held
        # across the change in one invocation.
        script = HERE.parents[1] / "scripts" / "rollback-l3-drain.sh"
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)

        def node(name, marker):
            data = root / name
            outbox = data / "state" / "outbox"
            outbox.mkdir(parents=True)
            row = {"msg_id": "m-" + name, "state": "QUEUED",
                   "envelope": {"payload": {"content_type": marker}}}
            (outbox / "m.json").write_text(json.dumps(row), encoding="utf-8")
            db = data / "responder.sqlite3"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE messages (id TEXT, state TEXT, l3 INTEGER)")
            conn.execute("INSERT INTO messages VALUES ('m', 'SENDING', 1)")
            conn.commit()
            conn.close()
            return data, db, outbox

        one, db1, outbox1 = node("one", l3doc.MEDIA_REF)
        two, db2, outbox2 = node("two", l3doc.MEDIA_OUTCOME)
        command = ["sh", str(script), "--data-dir", str(one), "--data-dir", str(two),
                   "--responder-db", str(db1), "--quiet-seconds", "0"]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        self.assertIn("pending outbox", combined)
        self.assertIn("pending responder row", combined)

        for outbox in (outbox1, outbox2):
            row = json.loads((outbox / "m.json").read_text(encoding="utf-8"))
            row["state"] = "DONE"
            (outbox / "m.json").write_text(json.dumps(row), encoding="utf-8")
        for db in (db1, db2):
            conn = sqlite3.connect(str(db))
            conn.execute("UPDATE messages SET state='COMPLETED'")
            conn.commit()
            conn.close()
        result = subprocess.run(command[:-2] + ["--start", "true"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class FakeTransportRealMemory(Fake):
    """A transport double whose memory calls go to the real CLI.

    No subcommand whitelist here on purpose: a2a_mem's own argparse is the judge,
    so an invented name fails as an exit-2 usage error exactly as it would in a
    deployment.
    """

    def __init__(self, io):
        super().__init__()
        self.io = io

    def mem(self, command, *args, text=None):
        self.mem_calls.append((command, args, text))
        return self.io.mem(command, *args, text=text)


class RealScanOnly(Fake):
    """Canned context lines, the real scanner.

    Used to prove where the scan is applied, not what it decides.
    """

    def __init__(self, io):
        super().__init__()
        self.io = io

    def mem(self, command, *args, text=None):
        self.mem_calls.append((command, args, text))
        if command == "context":
            return 0, "\n".join(self.context_lines)
        if command == "scan":
            return self.io.mem(command, *args, text=text)
        return 0, ""


class RealMemoryPathTests(unittest.TestCase):
    """D1 through tools/memory/a2a_mem.py itself, not a fake."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.db = self.root / "memory.sqlite3"
        for msg, parent in (("m0", None), ("m1", "m0"), ("m2", "m1")):
            envelope = {"msg_id": msg, "from": "NODE_B", "from_agent": "HUMAN_A",
                        "to": "AGENT_A", "kind": "text",
                        "created_at": "2026-12-05T14:22:00+08:00"}
            if parent:
                envelope["in_reply_to"] = parent
            record = {"msg_id": msg, "from": "NODE_B", "from_agent": "HUMAN_A",
                      "kind": "text", "text": "question",
                      "created_at": envelope["created_at"], "envelope": envelope}
            path = self.data / "state" / "inbox" / "NODE_B" / (msg + ".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(record), encoding="utf-8")
        self.roster = self.root / "roster.json"
        self.roster.write_text(json.dumps({"humans": ["HUMAN_A"], "nodes": {}}), encoding="utf-8")
        self.env = {"A2A_DATA_DIR": str(self.data), "A2A_MEM_DB": str(self.db),
                    "A2A_SCOPE": "agent:NODE_A/AGENT_A", "A2A_ROSTER_PATH": str(self.roster),
                    "A2A_BRAIN_CMD": "BRAIN_CMD", "A2A_BRAIN_MODEL": "MODEL_A",
                    "A2A_JOB_ID": "JOB_A", "A2A_JOB_HOME": str(self.root / "jobs")}
        self.c = config(self.env)
        self.io = IO(self.c)
        rc, out = self.io.mem("record", "--msg-id", "m0", "--db", str(self.db),
                              "--data-dir", str(self.data), "--conclusion-file", "-",
                              text="The data port is 7443. TOKEN-7F3A")
        self.assertEqual(rc, 0, out)
        self.fake = FakeTransportRealMemory(self.io)
        self.r = Responder(self.c, self.fake)
        self.addCleanup(self.r.close)

    def intake(self, msg):
        self.r.receive({"msg_id": msg, "from": "NODE_B", "from_agent": "HUMAN_A",
                        "kind": "text", "text": "question"}, self.r.members())

    def row(self, msg):
        return self.r.query("SELECT * FROM messages WHERE id=?", (msg,))[0]

    def test_recorded_turn_reaches_the_prompt_through_the_real_cli(self):
        self.intake("m1")
        self.r.step(self.row("m1"))
        self.assertEqual(self.row("m1")["state"], "DRAFTED")
        self.assertIn("TOKEN-7F3A", self.row("m1")["prompt"])
        # The control: with the memory DB emptied the token must not appear, or
        # the test was reading the thread record rather than the memory.
        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute("DELETE FROM turns")
            conn.commit()
        finally:
            conn.close()
        self.intake("m2")
        self.r.step(self.row("m2"))
        self.assertNotIn("TOKEN-7F3A", self.row("m2")["prompt"])
        # An empty thread is exit 0, not a failure: no alert for a new thread.
        self.assertEqual(self.r.last_error, "")

    def test_scan_through_the_real_cli(self):
        for text, expected in (("", 0), ("ok", 4), ("ok, port 7443 is open", 0),
                               ("sk-" + "x" * 24, 3), ("ACK", 4)):
            with self.subTest(text=text[:12]):
                rc, _ = self.io.mem("scan", "--text-file", "-", text=text)
                self.assertEqual(rc, expected)

    def test_missing_pattern_file_fails_closed_through_the_cli(self):
        broken = config(dict(self.env, A2A_L3_PATTERNS=str(self.root / "missing.json")))
        rc, _ = IO(broken).mem("scan", "--text-file", "-", text="hello")
        self.assertEqual(rc, 2)

    def test_missing_pattern_file_drops_history_end_to_end(self):
        broken = config(dict(self.env, A2A_L3_PATTERNS=str(self.root / "missing.json"),
                             A2A_RESPONDER_STATE=str(self.root / "responder-broken")))
        fake = FakeTransportRealMemory(IO(broken))
        responder = Responder(broken, fake)
        self.addCleanup(responder.close)
        responder.receive({"msg_id": "m1", "from": "NODE_B", "from_agent": "HUMAN_A",
                           "kind": "text", "text": "question"}, responder.members())
        # The inbound scan runs before any write; an unavailable scanner is a
        # refusal, so there is no journal row and no prompt to inspect.
        self.assertEqual(responder.query("SELECT * FROM messages WHERE id='m1'"), [])
        self.assertEqual(fake.completed.get("m1"), "rejected")
        self.assertEqual(responder.last_error, "scan_unevaluable")

    def test_secret_in_history_is_journaled_with_the_pattern_name(self):
        # The scanner prints `secret: <name>`; the journal must not depend on
        # that wording, and the fake must not decide what the real CLI says.
        token = "sk-" + "y" * 24
        rc, out = self.io.mem("record", "--msg-id", "m0", "--db", str(self.db),
                              "--data-dir", str(self.data), "--conclusion-file", "-",
                              text=token)
        self.assertEqual(rc, 0, out)
        self.intake("m1")
        self.r.step(self.row("m1"))
        self.assertNotIn(token, self.row("m1")["prompt"])
        self.assertEqual(self.r.last_error, "")
        audit = [json.loads(line) for line in
                 (self.c["state"] / "audit.jsonl").read_text().splitlines()]
        self.assertIn({"event": "history_dropped", "state": "openai_key"},
                      [{"event": entry["event"], "state": entry["state"]} for entry in audit])

    def test_multiline_shape_drops_the_history(self):
        # The history is scanned whole and used whole; a multi-line shape whose
        # opening marker is on the first line must still drop the history.
        broken = config(dict(self.env, A2A_RESPONDER_STATE=str(self.root / "responder-multiline")))
        fake = RealScanOnly(IO(broken))
        responder = Responder(broken, fake)
        self.addCleanup(responder.close)
        responder.receive({"msg_id": "m1", "from": "NODE_B", "from_agent": "HUMAN_A",
                           "kind": "text", "text": "question"}, responder.members())
        row = responder.query("SELECT * FROM messages WHERE id='m1'")[0]
        fake.context_lines = ["[turn 1] -----BEGIN RSA PRIVATE KEY-----",
                              "[turn 2] body-one", "[turn 3] body-two", "[turn 4] body-three"]
        self.assertEqual(responder.memory_history(row), "")
        self.assertEqual(responder.last_error, "")

    def test_record_is_idempotent_through_the_real_cli(self):
        for conclusion in ("first", "second"):
            rc, out = self.io.mem("record", "--msg-id", "m0", "--db", str(self.db),
                                  "--data-dir", str(self.data), "--conclusion-file", "-",
                                  text=conclusion)
            self.assertEqual(rc, 0, out)
        conn = sqlite3.connect(str(self.db))
        try:
            rows = conn.execute("SELECT count(*) FROM turns WHERE msg_id='m0'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(rows, 1)
        rc, _ = self.io.mem("has", "--msg-id", "m0", "--db", str(self.db))
        self.assertEqual(rc, 0)
        rc, _ = self.io.mem("has", "--msg-id", "absent", "--db", str(self.db))
        self.assertEqual(rc, 1)


MEM_STUB = '''\
"""G7's memory CLI: the production argv and stdin arrive here, not a fake.

Every invocation is appended to A2A_MEM_STUB_LOG as one JSON line (the
subcommand, the argv and the stdin it was handed). `record` also appends the
message id to A2A_MEM_STUB_STATE, so a second write for one message is visible
as a second log line even though the store is keyed by message.
"""
import json
import os
import sys
from pathlib import Path

command, args = sys.argv[1], sys.argv[2:]
stdin = sys.stdin.read()
with Path(os.environ["A2A_MEM_STUB_LOG"]).open("a", encoding="utf-8") as out:
    out.write(json.dumps({"command": command, "argv": [command] + args,
                          "stdin": stdin}) + "\\n")
if command == "has":
    msg = args[args.index("--msg-id") + 1]
    state = Path(os.environ["A2A_MEM_STUB_STATE"])
    known = state.read_text(encoding="utf-8").split() if state.exists() else []
    sys.exit(0 if msg in known else 1)
if command == "record":
    msg = args[args.index("--msg-id") + 1]
    with Path(os.environ["A2A_MEM_STUB_STATE"]).open("a", encoding="utf-8") as out:
        out.write(msg + "\\n")
elif command not in ("context", "scan", "guard"):
    sys.exit(2)
sys.exit(0)
'''


class RecordOnceTests(unittest.TestCase):
    """ARCH-341 S6 gap 7: one answered message becomes one turn, once.

    The memory CLI is the stub above, reached through A2A_MEM_CMD, so what is
    asserted is the production call and not a double of it: the argv `record()`
    builds, the stdin the draft arrives on, and the order of `has` and
    `record`. A second write for one message is counted as a second line in the
    stub's log, so "one turn" cannot be satisfied by a store that silently
    replaces.
    """

    DRAFT = "The data port is 7443; one turn, one write."

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.state_file = self.root / "mem-state.txt"
        self.log = self.root / "mem-log.jsonl"
        self.log.touch()
        self.stub = self.root / "mem_stub.py"
        self.stub.write_text(MEM_STUB, encoding="utf-8")
        roster = self.root / "roster.json"
        roster.write_text(json.dumps({"humans": ["HUMAN_A"], "nodes": {}}), encoding="utf-8")
        os.utime(roster, (1000, 1000))
        self.c = config({
            "A2A_DATA_DIR": str(self.data), "A2A_SCOPE": "agent:NODE_A/AGENT_A",
            "A2A_ROSTER_PATH": str(roster), "A2A_BRAIN_CMD": "BRAIN_CMD",
            "A2A_BRAIN_MODEL": "MODEL_A", "A2A_JOB_ID": "JOB_A",
            "A2A_JOB_HOME": str(self.root / "jobs"),
            "A2A_MEM_DB": str(self.root / "memory.sqlite3"),
            "A2A_MEM_CMD": "%s %s" % (sys.executable, self.stub),
            "A2A_MEM_STUB_LOG": str(self.log),
            "A2A_MEM_STUB_STATE": str(self.state_file)})
        self.fake = FakeTransportRealMemory(IO(self.c))
        self.fake.draft = self.DRAFT
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.addCleanup(self.r.close)

    def intake(self):
        self.r.receive({"msg_id": "m1", "from": "NODE_B", "from_agent": "HUMAN_A",
                        "kind": "text", "text": "question"}, self.r.members())

    def row(self):
        return self.r.query("SELECT * FROM messages WHERE id='m1'")[0]

    def advance(self, steps):
        # ACKED -> THINKING -> DRAFTED -> SENDING -> ANSWERED -> record -> done
        for _ in range(steps):
            self.r.step(self.row())
            self.fake.now += 11

    def entries(self):
        return [json.loads(line) for line in
                self.log.read_text(encoding="utf-8").splitlines() if line.strip()]

    def calls(self, command):
        return [entry for entry in self.entries() if entry["command"] == command]

    @staticmethod
    def flags(argv):
        return dict(zip(argv[1::2], argv[2::2]))

    def turns(self):
        return self.state_file.read_text(encoding="utf-8").split() if \
            self.state_file.exists() else []

    def test_one_answer_writes_one_turn_from_stdin(self):
        self.intake()
        self.advance(4)
        self.assertEqual(self.row()["state"], "COMPLETED")
        self.assertEqual(self.row()["reason"], "")
        records = self.calls("record")
        self.assertEqual(len(records), 1, self.entries())
        argv = records[0]["argv"]
        flags = self.flags(argv)
        self.assertEqual(flags.get("--conclusion-file"), "-")
        self.assertEqual(flags["--msg-id"], "answer-m1")
        self.assertEqual(flags["--data-dir"], str(self.data))
        # The text travels on stdin. In argv it would be in `ps` for every
        # process on the host, and a file argument would be a draft path.
        self.assertNotIn("--conclusion", flags)
        self.assertNotIn(self.DRAFT, argv)
        self.assertEqual([a for a in argv[1:] if Path(a).is_file()], [])
        self.assertEqual(records[0]["stdin"], self.DRAFT)
        # The argv production built is one the real memory CLI accepts.
        build_parser().parse_args(argv)
        self.assertEqual(self.turns(), ["answer-m1"])
        # `has` is asked first, about the same message.
        has = self.calls("has")
        self.assertEqual(len(has), 1, self.entries())
        self.assertEqual(self.flags(has[0]["argv"])["--msg-id"], "answer-m1")
        order = [entry["command"] for entry in self.entries()]
        self.assertLess(order.index("has"), order.index("record"))
        self.assertEqual(self.flags(has[0]["argv"])["--db"], str(self.root / "memory.sqlite3"))

    def test_second_record_call_writes_no_second_turn(self):
        self.intake()
        self.advance(3)
        self.assertEqual(self.row()["state"], "ANSWERED")
        finish = self.r.finish
        self.r.finish = lambda *args, **kwargs: None   # crash after the write
        try:
            self.r.step(self.row())    # ANSWERED -> RECORDING, the turn is written
            self.assertEqual(self.row()["state"], "RECORDING")
            self.r.step(self.row())    # RECORDING -> the second call must stop at `has`
        finally:
            self.r.finish = finish
        self.assertEqual(len(self.calls("record")), 1, self.entries())
        self.assertEqual(len(self.calls("has")), 2)
        self.assertEqual(self.turns(), ["answer-m1"])

    def test_restart_replay_of_the_completed_answer_writes_no_turn(self):
        self.intake()
        self.advance(4)
        self.assertEqual(self.row()["state"], "COMPLETED")
        self.assertEqual(len(self.calls("record")), 1)
        # What a crash between the write and the receipt leaves: the turn is
        # stored, the row is not finished. A restarted responder must find the
        # turn, not write it again.
        self.r.change(self.row(), "RECORDING")
        self.r.close()
        self.r = Responder(self.c, self.fake, lambda: self.fake.now)
        self.addCleanup(self.r.close)
        self.r.startup()
        self.r.step(self.row())
        self.assertEqual(self.row()["state"], "COMPLETED")
        self.assertEqual(len(self.calls("record")), 1, self.entries())
        self.assertEqual(self.turns(), ["answer-m1"])
        self.assertEqual(len(self.calls("has")), 2)


class FoundMatrixTests(unittest.TestCase):
    """ARCH-341 gap 5: `found()` decides whether an answer is already out.

    A send response without reply_to proves only that some row carries the
    idempotency key; the status endpoint has to say it answers *this* inbound
    message. A wrong row, a missing row, or a status the responder cannot read
    all mean "not found", because the alternative is a second answer.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.fake = Fake()
        data = Path(self.temp.name)
        roster = data / "roster.json"
        roster.write_text(json.dumps({"humans": ["HUMAN_A"], "nodes": {}}), encoding="utf-8")
        os.utime(roster, (1000, 1000))
        c = config({"A2A_DATA_DIR": str(data), "A2A_SCOPE": self.fake.scope,
                    "A2A_ROSTER_PATH": str(roster), "A2A_BRAIN_CMD": "BRAIN_CMD",
                    "A2A_BRAIN_MODEL": "MODEL_A", "A2A_JOB_ID": "JOB_A",
                    "A2A_JOB_HOME": "JOB_HOME", "A2A_MEM_DB": str(data / "memory.sqlite3")})
        self.r = Responder(c, self.fake, lambda: self.fake.now)
        self.addCleanup(self.r.close)

    def test_found_matrix(self):
        row = {"id": "in-1", "idem": "key-1"}
        send_ok = {"status": 200, "msg_id": "answer-1"}
        cases = [
            # name, send result, status result, expected, status consulted
            ("direct-match",
             dict(send_ok, reply_to="in-1"), None, True, False),
            ("direct-mismatch",
             dict(send_ok, reply_to="in-2"), None, False, False),
            ("status-match",
             send_ok, {"status": 200, "msg_id": "answer-1", "reply_to": "in-1"}, True, True),
            # Reachable negative shapes: the live 404 carries neither field,
            # and a 200 without reply_to is the send-without-binding shape.
            ("status-404-live-shape",
             send_ok, {"status": 404}, False, True),
            ("status-200-no-reply-to",
             send_ok, {"status": 200, "msg_id": "answer-1"}, False, True),
            ("status-200-empty-reply-to",
             send_ok, {"status": 200, "msg_id": "answer-1", "reply_to": ""}, False, True),
            # The binding is the row id, not the answer's own message id: an
            # answer whose msg_id differs is still the answer to this row.
            ("status-200-other-msg-id",
             send_ok, {"status": 200, "msg_id": "answer-9", "reply_to": "in-1"}, True, True),
            # The non-200 rows carry a reply_to that *would* match. Only the
            # status code can make these false, so deleting that check turns
            # the rows red instead of leaving them green on the binding alone.
            ("status-404",
             send_ok, {"status": 404, "msg_id": "answer-1", "reply_to": "in-1"}, False, True),
            ("status-mismatch",
             send_ok, {"status": 200, "msg_id": "answer-1", "reply_to": "in-2"}, False, True),
            ("status-500",
             send_ok, {"status": 500, "msg_id": "answer-1", "reply_to": "in-1"}, False, True),
            ("status-0",
             send_ok, {"status": 0, "msg_id": "answer-1", "reply_to": "in-1"}, False, True),
        ]
        for name, result, status, expected, consulted in cases:
            with self.subTest(name):
                self.fake.calls.clear()
                self.fake.status_override = status
                got = self.r.found(dict(result), row)
                self.assertEqual(got, expected, name)
                status_queries = [c for c in self.fake.calls if c[0] == "status"]
                self.assertEqual(bool(status_queries), consulted,
                                 "%s: status consulted=%s" % (name, bool(status_queries)))
                if consulted:
                    args = status_queries[0][1]
                    self.assertIn("--idem", args,
                                  "%s: status was not asked with the idem selector: %r" % (name, args))
                    self.assertEqual(args[args.index("--idem") + 1], "key-1",
                                     "%s: status was not asked for the row's idempotency key" % name)
        self.fake.status_override = None
