#!/usr/bin/env python3
"""Tests for the adapter-side A2A conversation memory tool."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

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

    def write_message(self, msg_id, peer="node-b", parent=None, created=CREATED):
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

    def write_outbox(self, msg_id, peer="node-b", parent=None, created=CREATED):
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

    def test_l3_record_is_stdin_only_and_pointer_only(self):
        # Design section 4.5: an L3 conclusion travels on stdin, never argv,
        # and the stored turn is exactly {ref, operation, outcome}.
        self.write_message("m1")
        pointer = {"ref": "vault://keeper/items/01J8Z3K4T9",
                   "operation": "read", "outcome": "done"}
        with mock.patch("sys.stdin", io.StringIO(json.dumps(pointer))):
            code, out, err = self.run_main(
                "record", "--msg-id", "m1", "--data-class", "L3",
                "--conclusion-file", "-", "--data-dir", str(self.data))
        self.assertEqual(code, 0, err)
        conn = sqlite3.connect(str(self.db))
        try:
            stored = json.loads(conn.execute(
                "SELECT conclusion FROM turns WHERE msg_id='m1'").fetchone()[0])
        finally:
            conn.close()
        self.assertEqual(set(stored), {"ref", "operation", "outcome"})
        self.assertEqual(stored, pointer)

        # argv is refused before anything is stored, with the L3 shape exit.
        code, _, err = self.run_main(
            "record", "--msg-id", "m1", "--data-class", "L3",
            "--conclusion", json.dumps(pointer), "--data-dir", str(self.data))
        self.assertEqual(code, a2a_mem.RECORD_EXIT_L3_SHAPE, err)
        # Free prose on stdin is refused as a shape error, not stored.
        with mock.patch("sys.stdin", io.StringIO("the value is 7443")):
            code, _, _ = self.run_main(
                "record", "--msg-id", "m1", "--data-class", "L3",
                "--conclusion-file", "-", "--data-dir", str(self.data))
        self.assertEqual(code, a2a_mem.RECORD_EXIT_L3_SHAPE)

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
            lines[0], "[turn 1, peer node-b, 26-12-05 14:22] The data port is 7443."
        )
        self.assertTrue(lines[1].startswith("[turn 2, peer node-b, 26-12-05 14:22] "))
        self.assertIn("7443", lines[0])

    # -- acceptance 2 -----------------------------------------------------

    def test_memory_survives_a_module_restart(self):
        self.write_message("m1")
        self.write_message("m2", parent="m1")
        self.record("m1", "Deploy went to node-b at 14:00.")

        importlib.reload(a2a_mem)

        lines = self.context("m2")
        self.assertEqual(len(lines), 1)
        self.assertIn("Deploy went to node-b at 14:00.", lines[0])

    # -- acceptance 3 -----------------------------------------------------

    def test_two_peers_and_threads_do_not_cross_talk(self):
        self.write_message("a1", peer="node-b")
        self.write_message("a2", peer="node-b", parent="a1")
        self.write_message("b1", peer="node-c")
        self.write_message("c1", peer="node-b")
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
            lines[0].startswith("[turn 1, peer node-b, 26-12-05 14:22] ")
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
        self.assertTrue(lines[0].startswith("[turn 1, peer node-b, "))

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

    def test_context_for_a_thread_without_turns_is_clean(self):
        # The responder alerts on a nonzero context exit, so a new thread (and a
        # memory DB that does not exist yet) must be exit 0 with no output.
        self.write_message("lonely")
        self.assertEqual(self.context("lonely"), [])


# A credential-shaped string built at run time: it must be caught by the shared
# pattern file, and no fixture in this tree should contain a literal token.
CANARY = "sk-" + "x" * 24
CORPUS = Path(__file__).resolve().parents[2] / "internal" / "l3scan" / "testdata" / "scanner-corpus.json"


class ScanTests(unittest.TestCase):
    """The `scan` subcommand: codes, precedence, and the shared pattern file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scan(self, text, *extra):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(text)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2a_mem.main(["scan", "--text-file", "-", *extra])
        return code, out.getvalue(), err.getvalue()

    def patterns_file(self, document):
        path = self.root / ("patterns-%d.json" % len(list(self.root.iterdir())))
        path.write_text(document if isinstance(document, str) else json.dumps(document),
                        encoding="utf-8")
        return str(path)

    def test_scan_is_the_real_subcommand_and_the_old_names_are_not(self):
        choices = real_choices(a2a_mem.build_parser())
        self.assertIn("scan", choices)
        self.assertIn("context", choices)
        self.assertNotIn("history", choices)
        self.assertNotIn("check-text", choices)

    def test_scanner_reads_the_shared_pattern_file(self):
        # One corpus, two scanners: a copy would drift, and a missing file must
        # fail closed rather than scan nothing.
        self.assertTrue(a2a_mem.PATTERNS_PATH.is_file())
        names = {name for name, _ in a2a_mem.load_secret_patterns()}
        self.assertIn("private_key_block", names)
        self.assertTrue(CORPUS.is_file())

    def test_shared_corpus_agrees_with_the_go_scanner(self):
        document = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.assertGreater(len(document["cases"]), 0)
        expected = {"secret": a2a_mem.SCAN_EXIT_SECRET,
                    "ack": a2a_mem.SCAN_EXIT_ACK,
                    "clean": a2a_mem.SCAN_EXIT_CLEAN}
        for case in document["cases"]:
            with self.subTest(case=case["name"]):
                self.assertIn(case["expect"], expected)
                code, out, err = self.scan(case["input"])
                self.assertEqual(code, expected[case["expect"]], (out, err))
                if case["expect"] == "secret":
                    self.assertIn(case["pattern"], out)

    def test_secret_outranks_acknowledgement(self):
        self.assertEqual(self.scan("ACK")[0], a2a_mem.SCAN_EXIT_ACK)
        self.assertEqual(self.scan("OK.")[0], a2a_mem.SCAN_EXIT_ACK)
        self.assertEqual(self.scan("ok, port 7443 is open")[0], a2a_mem.SCAN_EXIT_CLEAN)
        # A real body cannot be both: any token makes it more than an ack. The
        # ordering is still a contract, so it is pinned by making the ack test
        # claim the body is an ack and requiring the secret verdict to win.
        with mock.patch.object(a2a_mem, "is_acknowledgement", return_value=True):
            code, out, _ = self.scan(CANARY)
        self.assertEqual(code, a2a_mem.SCAN_EXIT_SECRET)
        self.assertIn("openai_key", out)

    def test_character_classes_are_ascii_like_re2(self):
        # Go's \d is ASCII-only; Python's is Unicode-aware. A pattern file that
        # assumes one and runs on the other is a silent divergence, so the loader
        # compiles with re.ASCII and this pins it.
        path = self.patterns_file({"patterns": [{"name": "digits_only", "regex": "^\\d+$"}]})
        code, _, _ = self.scan("20261206", "--patterns", path)
        self.assertEqual(code, a2a_mem.SCAN_EXIT_SECRET)
        code, _, _ = self.scan("\u0663\u0664", "--patterns", path)
        self.assertEqual(code, a2a_mem.SCAN_EXIT_CLEAN)

    def test_scan_does_not_depend_on_the_store(self):
        # scan is a text check: a missing or unreadable store must not change it.
        os.environ["A2A_DATA_DIR"] = str(self.root / "no-such-store")
        self.addCleanup(os.environ.pop, "A2A_DATA_DIR", None)
        code, _, err = self.scan("ordinary text")
        self.assertEqual(code, a2a_mem.SCAN_EXIT_CLEAN, err)

    def test_scan_never_echoes_the_text(self):
        code, out, err = self.scan(CANARY)
        self.assertEqual(code, a2a_mem.SCAN_EXIT_SECRET)
        self.assertNotIn(CANARY, out + err)
        self.assertNotIn("xxxx", out + err)

    def test_json_names_the_shape_and_nothing_else(self):
        code, out, _ = self.scan(CANARY, "--json")
        self.assertEqual(code, a2a_mem.SCAN_EXIT_SECRET)
        self.assertEqual(json.loads(out), {"pattern": "openai_key", "verdict": "secret"})

    def test_text_file_argument_and_missing_file(self):
        path = self.root / "body.txt"
        path.write_text("received", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2a_mem.main(["scan", "--text-file", str(path)])
        self.assertEqual(code, a2a_mem.SCAN_EXIT_CLEAN, err)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = a2a_mem.main(["scan", "--text-file", str(self.root / "absent.txt")])
        self.assertEqual(code, a2a_mem.SCAN_EXIT_UNEVALUABLE, err)

    def test_unloadable_pattern_set_fails_closed(self):
        cases = {
            "missing": str(self.root / "absent.json"),
            "not json": self.patterns_file("this is not json"),
            "no patterns key": self.patterns_file({"version": 1}),
            "empty set": self.patterns_file({"patterns": []}),
            "bad regex": self.patterns_file({"patterns": [{"name": "x", "regex": "("}]}),
            "overflowing repeat": self.patterns_file(
                {"patterns": [{"name": "x", "regex": "a{99999999999999999999}"}]}),
            "posix class": self.patterns_file(
                {"patterns": [{"name": "p", "regex": "[[:digit:]]+"}]}),
            "posix class in a wider set": self.patterns_file(
                {"patterns": [{"name": "p", "regex": "[a-z[:digit:]]+"}]}),
            "negated posix class": self.patterns_file(
                {"patterns": [{"name": "p", "regex": "[^[:space:]]"}]}),
            "negated posix name": self.patterns_file(
                {"patterns": [{"name": "p", "regex": "[[:^digit:]]"}]}),
            "posix class beside a literal": self.patterns_file(
                {"patterns": [{"name": "p", "regex": "[[:alpha:]_]"}]}),
            "backreference": self.patterns_file(
                {"patterns": [{"name": "b", "regex": "(a)\\1"}]}),
            "lookahead": self.patterns_file(
                {"patterns": [{"name": "l", "regex": "a(?=b)"}]}),
            "atomic group": self.patterns_file(
                {"patterns": [{"name": "g", "regex": "(?>a)"}]}),
            "possessive quantifier": self.patterns_file(
                {"patterns": [{"name": "q", "regex": "a++"}]}),
            "whitespace escape": self.patterns_file(
                {"patterns": [{"name": "s", "regex": "a\\sb"}]}),
            "end-of-text escape": self.patterns_file(
                {"patterns": [{"name": "z", "regex": "a\\Z"}]}),
            "verbose flag": self.patterns_file(
                {"patterns": [{"name": "x", "regex": "(?x)a"}]}),
            "case-insensitive flag": self.patterns_file(
                {"patterns": [{"name": "i", "regex": "(?i)abc"}]}),
            "conditional group": self.patterns_file(
                {"patterns": [{"name": "c", "regex": "(?(1)a|b)"}]}),
            "comment group": self.patterns_file(
                {"patterns": [{"name": "m", "regex": "(?#note)a"}]}),
            "brace literal": self.patterns_file(
                {"patterns": [{"name": "r", "regex": "a{,2}"}]}),
            "deeply nested json": self.patterns_file("[" * 100000),
            "empty name": self.patterns_file({"patterns": [{"name": "", "regex": "a"}]}),
            "duplicate": self.patterns_file({"patterns": [{"name": "a", "regex": "x"},
                                                          {"name": "a", "regex": "y"}]}),
            "empty path": "",
        }
        for label, path in cases.items():
            with self.subTest(case=label):
                code, out, err = self.scan("plain text", "--patterns", path)
                self.assertEqual(code, a2a_mem.SCAN_EXIT_UNEVALUABLE, (out, err))
                self.assertNotIn("clean", out)

    def test_empty_override_is_unevaluable_not_the_default(self):
        os.environ["A2A_L3_PATTERNS"] = ""
        self.addCleanup(os.environ.pop, "A2A_L3_PATTERNS", None)
        code, out, err = self.scan("plain text")
        self.assertEqual(code, a2a_mem.SCAN_EXIT_UNEVALUABLE, (out, err))

    def test_shipped_patterns_stay_linear_on_hostile_text(self):
        # Python's re backtracks where RE2 does not. The shipped patterns are
        # simple, and this bound is a tripwire for a future one that is not: the
        # responder's own timeout is the real limit for an override file.
        hostile = ("a" * 50000) + ("-=" * 25000) + ("A" * 50000)
        started = time.monotonic()
        code, _, _ = self.scan(hostile)
        elapsed = time.monotonic() - started
        self.assertEqual(code, a2a_mem.SCAN_EXIT_CLEAN)
        self.assertLess(elapsed, 2.0)

    def test_supported_subset_loads_and_scans(self):
        # The refusal must not be so wide that a legitimate shared file cannot
        # load: these are the constructs both engines spell the same way.
        path = self.patterns_file({"patterns": [
            {"name": "a", "regex": "(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9]{4,8}"},
            {"name": "b", "regex": "(?m)^token-[a-z]+$"},
            {"name": "c", "regex": "(?P<word>\\w{3})\\b"},
            {"name": "d", "regex": "[\\w-]{2,}"},
        ]})
        code, out, err = self.scan("", "--patterns", path)
        self.assertEqual(code, a2a_mem.SCAN_EXIT_CLEAN, (out, err))

    def test_shipped_patterns_stay_fast_at_the_responder_bound(self):
        # Each shipped pattern's literal prefix, repeated, at the 4000 characters
        # the responder scans. The JWT pattern is quadratic on a long run of
        # "eyJ" with no dot (about 7 seconds at 150000 characters), so a large
        # file scan is bounded by the responder's 10 second child timeout, not by
        # this test. A bound, not a proof.
        literals = ["-----BEGIN RSA PRIVATE KEY-----", "sk-", "ghp_", "AKIA",
                    "AIza", "eyJ", "hvs.", "xoxb-", "glpat-", "sk_live_"]
        for literal in literals:
            with self.subTest(prefix=literal[:6]):
                body = (literal * (4000 // len(literal) + 1))[:4000]
                started = time.monotonic()
                self.scan(body)
                self.assertLess(time.monotonic() - started, 0.5)

    def test_file_and_stdin_agree_on_line_endings(self):
        # Path.read_text() translates CRLF and lone CR to LF; stdin does not.
        # Both branches must see the same bytes or the verdict depends on how the
        # text arrived.
        path = self.patterns_file({"patterns": [{"name": "crlf", "regex": "a\\r\\nb"}]})
        payload = self.root / "payload"
        payload.write_bytes(b"a\r\nb")
        via_stdin, _, err = self.scan("a\r\nb", "--patterns", path)
        via_file, out, err2 = self.scan("", "--text-file", str(payload), "--patterns", path)
        self.assertEqual(via_stdin, a2a_mem.SCAN_EXIT_SECRET, err)
        self.assertEqual(via_file, a2a_mem.SCAN_EXIT_SECRET, (out, err2))

    def test_invalid_arguments_do_not_echo_the_value(self):
        # A canary that reaches argv by mistake must not be repeated into stderr,
        # which is where a service's log reads. A stray positional and a value
        # attached to a flag are the two shapes argparse might print.
        for argv in (["scan", "--text-file", "-", CANARY],
                     ["scan", "--text-file", "-", "--json=" + CANARY],
                     ["scan", "--text-file", "-", "expected one argument " + CANARY]):
            with self.subTest(argv=argv[-1][:6]):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdin", io.StringIO("")), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit) as raised:
                        a2a_mem.main(argv)
                self.assertEqual(raised.exception.code, 2)
                self.assertNotIn(CANARY, out.getvalue() + err.getvalue())
                self.assertIn("invalid arguments", err.getvalue())

    def test_scan_takes_no_text_on_argv(self):
        # A canary on a command line is visible to every process on the host, so
        # the text arrives on stdin or in a file and nowhere else. This checks the
        # option surface rather than passing a canary to prove it.
        parser = a2a_mem.build_parser()
        scan = next(action.choices["scan"] for action in parser._actions
                    if isinstance(action, argparse._SubParsersAction))
        options = {option for action in scan._actions for option in action.option_strings}
        self.assertEqual(options, {"-h", "--help", "--text-file", "--patterns", "--json"})
        for argv in (["scan"], ["scan", "--patterns", str(self.root / "absent.json")]):
            with self.subTest(argv=argv[1:]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    a2a_mem.main(argv)
                self.assertEqual(raised.exception.code, 2)

    def test_module_entry_point_exits_with_the_scan_code(self):
        # main() alone would hide a return code that __main__ forgets to exit on.
        script = str(Path(a2a_mem.__file__).resolve())
        result = subprocess.run([sys.executable, script, "scan", "--text-file", "-"],
                                input=CANARY, capture_output=True, text=True)
        self.assertEqual(result.returncode, a2a_mem.SCAN_EXIT_SECRET, result.stderr)


def real_choices(parser):
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return set(action.choices)
    raise AssertionError("no subcommands")


if __name__ == "__main__":
    unittest.main()
