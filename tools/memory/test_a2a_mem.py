#!/usr/bin/env python3
"""Tests for the adapter-side A2A conversation memory tool."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import a2a_mem  # noqa: E402


CREATED = "2026-12-05T14:22:00+08:00"


class MemoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        self.db = Path(self.tmp.name) / "memory.db"
        self._saved_env = {
            key: os.environ.get(key)
            for key in ("A2A_MEM_DB", "A2A_DATA_DIR", "HOME")
        }
        os.environ["A2A_MEM_DB"] = str(self.db)
        os.environ["A2A_DATA_DIR"] = str(self.data)

    def tearDown(self):
        for key, value in self._saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # -- fixtures ---------------------------------------------------------

    def write_message(self, msg_id, peer="mmini2", parent=None, created=CREATED):
        envelope = {
            "msg_id": msg_id,
            "from": peer,
            "to": "responder",
            "kind": "request",
            "created_at": created,
        }
        if parent:
            envelope["in_reply_to"] = parent
        record = {
            "msg_id": msg_id,
            "from": peer,
            "kind": "request",
            "created_at": created,
            "envelope": envelope,
        }
        path = self.data / "state" / "inbox" / peer / (msg_id + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")
        return path

    def write_outbox(self, msg_id, peer="mmini2", parent=None, created=CREATED):
        envelope = {
            "msg_id": msg_id,
            "from": "responder",
            "to": peer,
            "kind": "request",
            "created_at": created,
        }
        if parent:
            envelope["in_reply_to"] = parent
        record = {
            "msg_id": msg_id,
            "from": "responder",
            "peer": peer,
            "kind": "request",
            "created_at": created,
            "envelope": envelope,
        }
        path = self.data / "state" / "outbox" / (msg_id + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record), encoding="utf-8")
        return path

    # -- helpers ----------------------------------------------------------

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2a_mem.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def record(self, msg_id, conclusion):
        code, out, err = self.run_main(
            "record",
            "--msg-id",
            msg_id,
            "--conclusion",
            conclusion,
            "--data-dir",
            str(self.data),
        )
        self.assertEqual(code, 0, err)
        return out

    def context(self, msg_id, *extra):
        code, out, err = self.run_main(
            "context", "--msg-id", msg_id, "--data-dir", str(self.data), *extra
        )
        self.assertEqual(code, 0, err)
        return out.splitlines()

    def row_count(self):
        conn = sqlite3.connect(str(self.db))
        try:
            return conn.execute("SELECT COUNT(*) FROM turns").fetchone()[0]
        finally:
            conn.close()

    # -- acceptance 1 -----------------------------------------------------

    def test_three_turns_cite_the_first_answer(self):
        self.write_message("m1")
        self.write_message("m2", parent="m1")
        self.write_message("m3", parent="m2")
        self.record("m1", "The data port is 7443.")
        self.record("m2", "Confirmed: 7443 is open.")

        lines = self.context("m3")
        self.assertEqual(len(lines), 2)
        self.assertEqual(
            lines[0], "[turn 1, peer mmini2, 26-12-05 14:22] The data port is 7443."
        )
        self.assertTrue(lines[1].startswith("[turn 2, peer mmini2, 26-12-05 14:22] "))
        self.assertIn("7443", lines[0])

    # -- acceptance 2 -----------------------------------------------------

    def test_memory_survives_a_module_restart(self):
        self.write_message("m1")
        self.write_message("m2", parent="m1")
        self.record("m1", "Deploy went to mmini2 at 14:00.")

        importlib.reload(a2a_mem)

        lines = self.context("m2")
        self.assertEqual(len(lines), 1)
        self.assertIn("Deploy went to mmini2 at 14:00.", lines[0])

    # -- acceptance 3 -----------------------------------------------------

    def test_two_peers_and_threads_do_not_cross_talk(self):
        self.write_message("a1", peer="mmini2")
        self.write_message("a2", peer="mmini2", parent="a1")
        self.write_message("b1", peer="mmini3")
        self.write_message("c1", peer="mmini2")
        self.record("a1", "thread a fact")
        self.record("b1", "thread b fact")
        self.record("c1", "thread c fact")

        a_lines = self.context("a2")
        self.assertEqual(len(a_lines), 1)
        self.assertIn("thread a fact", a_lines[0])

        b_lines = self.context("b1")
        self.assertEqual(len(b_lines), 1)
        self.assertIn("thread b fact", b_lines[0])
        self.assertNotIn("thread a fact", b_lines[0])
        self.assertNotIn("thread c fact", b_lines[0])

        c_lines = self.context("c1")
        self.assertEqual(len(c_lines), 1)
        self.assertIn("thread c fact", c_lines[0])
        self.assertNotIn("thread a fact", c_lines[0])

    # -- acceptance 4 -----------------------------------------------------

    def test_rootless_message_starts_its_own_thread(self):
        self.write_message("root")
        self.record("root", "A root with no parent.")

        lines = self.context("root")
        self.assertEqual(len(lines), 1)
        self.assertTrue(
            lines[0].startswith("[turn 1, peer mmini2, 26-12-05 14:22] ")
        )
        self.assertIn("A root with no parent.", lines[0])

        result = a2a_mem.stats(self.data)
        self.assertEqual(result["threads"], 1)
        self.assertEqual(result["per_thread"][0]["max_turn"], 1)

    # -- acceptance 5 -----------------------------------------------------

    def test_recording_twice_replaces_the_single_entry(self):
        self.write_message("m1")
        self.record("m1", "first draft")
        self.record("m1", "final answer")

        self.assertEqual(self.row_count(), 1)
        lines = self.context("m1")
        self.assertEqual(len(lines), 1)
        self.assertIn("final answer", lines[0])
        self.assertNotIn("first draft", lines[0])

    def test_has_and_conclusion_file(self):
        self.write_message("m1")
        path = Path(self.tmp.name) / "conclusion.txt"
        path.write_text("from a file", encoding="utf-8")
        code, out, err = self.run_main("record", "--msg-id", "m1",
                                       "--conclusion-file", str(path),
                                       "--data-dir", str(self.data))
        self.assertEqual(code, 0, err)
        self.assertIn("recorded", out)
        code, _, _ = self.run_main("has", "--msg-id", "m1")
        self.assertEqual(code, 0)
        code, _, _ = self.run_main("has", "--msg-id", "missing")
        self.assertEqual(code, 1)

    # -- acceptance 6 -----------------------------------------------------

    def test_210_turns_are_pruned_to_200(self):
        base = datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)
        parent = None
        for i in range(1, 211):
            created = (base + timedelta(minutes=i)).isoformat()
            self.write_message("t%03d" % i, parent=parent, created=created)
            self.record("t%03d" % i, "conclusion %d" % i)
            parent = "t%03d" % i

        self.assertEqual(self.row_count(), 200)
        result = a2a_mem.stats(self.data)
        self.assertEqual(result["entries"], 200)
        self.assertEqual(result["per_thread"][0]["max_turn"], 210)

        lines = self.context("t210", "--limit", "500")
        self.assertEqual(len(lines), 200)
        self.assertIn("turn 11,", lines[0])
        self.assertIn("turn 210,", lines[-1])
        self.assertNotIn("turn 10,", "\n".join(lines))

    # -- walk safety and error path --------------------------------------

    def test_cycle_in_in_reply_to_does_not_hang(self):
        self.write_message("cyc-a", parent="cyc-b")
        self.write_message("cyc-b", parent="cyc-a")

        self.record("cyc-a", "recorded from a")
        self.record("cyc-b", "recorded from b")

        self.assertEqual(self.row_count(), 2)
        self.assertEqual(len(self.context("cyc-a")), 1)
        self.assertEqual(len(self.context("cyc-b")), 1)

    def test_missing_parent_ends_walk_at_last_id_found(self):
        self.write_message("m2", parent="gone")

        walk = a2a_mem.walk_thread(self.data, "m2")
        self.assertIsNotNone(walk)
        self.assertEqual(walk[0], "m2")
        self.assertEqual(walk[1], 1)

    def test_record_unknown_message_exits_nonzero(self):
        code, out, err = self.run_main(
            "record",
            "--msg-id",
            "nope",
            "--conclusion",
            "nothing",
            "--data-dir",
            str(self.data),
        )
        self.assertEqual(code, 1)
        self.assertIn("not found", err)
        self.assertEqual(out, "")

    def test_context_unknown_thread_is_silent_and_succeeds(self):
        self.write_message("m1")
        code, out, err = self.run_main(
            "context", "--msg-id", "unknown", "--data-dir", str(self.data)
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    # -- retention, bounds, modes ----------------------------------------

    def test_conclusion_is_capped_at_500_characters(self):
        self.write_message("m1")
        self.record("m1", "x" * 800)

        conn = sqlite3.connect(str(self.db))
        try:
            text = conn.execute("SELECT conclusion FROM turns").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(len(text), 500)
        self.assertTrue(text.endswith("\u2026"))

    def test_prune_drops_entries_older_than_retention(self):
        old = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
        self.write_message("old", created=old)
        self.write_message("new")
        self.record("old", "stale conclusion")
        self.record("new", "current conclusion")

        code, out, err = self.run_main(
            "prune", "--days", "30", "--data-dir", str(self.data)
        )
        self.assertEqual(code, 0, err)
        self.assertIn("pruned 1 entry", out)
        self.assertEqual(self.row_count(), 1)
        self.assertEqual(len(self.context("new")), 1)

    def test_database_is_created_with_mode_0600(self):
        self.write_message("m1")
        self.record("m1", "hello")
        self.assertTrue(self.db.exists())
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

    def test_thread_can_root_in_the_outbox(self):
        self.write_outbox("q1")
        self.write_message("a1", parent="q1")
        self.record("q1", "I asked about the port.")
        self.record("a1", "The peer answered 7443.")

        lines = self.context("a1")
        self.assertEqual(len(lines), 2)
        self.assertIn("I asked about the port.", lines[0])
        self.assertIn("The peer answered 7443.", lines[1])
        self.assertTrue(lines[0].startswith("[turn 1, peer mmini2, "))

    @unittest.skipIf(os.geteuid() == 0, "root can read anything")
    def test_unreadable_store_file_is_not_reported_as_missing(self):
        # The daemon writes records 0600 as root. A responder running as its own
        # user gets a permission error, which used to be reported as "not found"
        # and sent the operator looking for a message that was right there.
        path = self.write_message("locked-1")
        path.chmod(0o000)
        self.addCleanup(path.chmod, 0o600)
        code, out, err = self.run_main(
            "record", "--msg-id", "locked-1", "--conclusion", "x",
            "--data-dir", str(self.data),
        )
        self.assertEqual(code, 2, (out, err))
        self.assertIn("sudo", err)
        self.assertNotIn("not found", err)

    def test_data_dir_flag_is_used_without_the_environment(self):
        # The first version read getattr(args, "data-dir") while argparse stores
        # data_dir, so the flag was ignored and the tool looked in the OS default
        # store. Every other test sets A2A_DATA_DIR, which hid it.
        os.environ.pop("A2A_DATA_DIR", None)
        self.write_message("root-1")
        code, out, err = self.run_main(
            "record", "--msg-id", "root-1", "--conclusion", "flag only",
            "--data-dir", str(self.data),
        )
        self.assertEqual(code, 0, err)
        code, out, err = self.run_main(
            "context", "--msg-id", "root-1", "--data-dir", str(self.data),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("flag only", out)

    def test_limit_returns_the_newest_turns_oldest_first(self):
        parent = None
        for i in range(1, 6):
            msg = "l%d" % i
            self.write_message(msg, parent=parent)
            self.record(msg, "answer %d" % i)
            parent = msg

        lines = self.context("l5", "--limit", "2")
        self.assertEqual(len(lines), 2)
        self.assertIn("answer 4", lines[0])
        self.assertIn("answer 5", lines[1])


if __name__ == "__main__":
    unittest.main()
