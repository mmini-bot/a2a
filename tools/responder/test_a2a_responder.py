import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from a2a_responder import Responder, config


class Fake:
    def __init__(self):
        self.claims, self.answers, self.completed = {}, {}, {}
        self.turns = set()
        self.calls = []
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
                return {"status": 404, "code": "NOT_TAKEN"}
            winner = self.claims.setdefault(msg, claim)
            if winner != claim:
                return {"status": 409, "code": "ALREADY_TAKEN", "taken_claim": winner}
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
            if self.claims.get(msg) != claim:
                return {"status": 409, "code": "CLAIM_MISMATCH"}
            if msg in self.completed:
                return {"status": 409, "code": "ALREADY_COMPLETED", "msg_id": msg}
            self.completed[msg] = outcome
            return {"status": 200}
        return {"status": 200}

    def mem(self, command, *args, text=None):
        if command == "history":
            return 0, "[]"
        if command == "guard":
            return self.guard
        if command == "has":
            return (0 if args[args.index("--msg-id") + 1] in self.turns else 1), ""
        if command == "record":
            self.record_calls += 1
            self.turns.add(args[args.index("--msg-id") + 1])
        if command == "check-text":
            return self.guard
        return 0, ""

    def brain(self, prompt):
        self.entered.set()
        if self.block:
            self.block.wait(90)
        return 0, self.draft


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
                         "A2A_JOB_HOME": "JOB_HOME", "A2A_HEARTBEAT_INTERVAL": "1"})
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
                return {"status": 409, "code": "NOT_TAKEN"}
            return api(command, *args, **kwargs)
        self.fake.api = released
        self.intake()
        self.drain()
        self.assertEqual(self.row()["state"], "QUARANTINED")
        self.assertEqual(len(self.fake.answers), 1)
