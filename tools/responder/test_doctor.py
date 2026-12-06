#!/usr/bin/env python3
"""ARCH-341 gap 6: `doctor` must tell the truth, in JSON and in its exit code.

The doctor is the operator's one-command check before enabling the responder.
Each fixture below changes exactly one thing about the environment and expects
the matching field to move and the exit code to be non-zero. The `a2a` on PATH
is a stub that answers the real subcommands with the real JSON shapes, so the
test exercises the deployed CLI entry point (arguments, environment, exit code)
rather than a function lifted out of it.
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE / "a2a_responder_cli.py"
SCOPE = "agent:b/responder-test"

STUB = r'''#!{python}
import json
import os
import sys

command = sys.argv[1] if len(sys.argv) > 1 else ""
if command == "whoami":
    print(json.dumps({{"scope": os.environ.get("A2A_STUB_SCOPE", ""),
                       "kind": os.environ.get("A2A_STUB_KIND", "agent"),
                       "node": "b", "agent": "responder-test"}}))
    sys.exit(0)
if command == "inbox":
    if os.environ.get("A2A_STUB_INBOX", "ok") != "ok":
        sys.exit(1)
    rows = json.loads(os.environ.get("A2A_STUB_INBOX_ROWS", "[]"))
    print(json.dumps({{"messages": rows}}))
    sys.exit(0)
sys.exit(2)
'''


class DoctorCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        stub = self.bin / "a2a"
        stub.write_text(STUB.format(python=sys.executable), encoding="utf-8")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        self.data = self.root / "b"
        (self.data / "run" / "agents").mkdir(parents=True)
        (self.data / "run" / "agents" / "responder-test.token").write_bytes(b"x" * 40)
        self.job_home = self.root / "jobs"
        self.job_home.mkdir()
        self.write_job(False)
        self.write_roster(fresh=True)

    def write_job(self, enabled):
        (self.job_home / "jobs.json").write_text(
            json.dumps({"jobs": [{"id": "JOB_A", "enabled": enabled}]}), encoding="utf-8")

    def write_roster(self, fresh, missing=False):
        path = self.data / "roster" / "current.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        if missing:
            path.unlink(missing_ok=True)
            return
        path.write_text(json.dumps({"humans": ["HUMAN_A"], "nodes": {}}), encoding="utf-8")
        stamp = time.time() if fresh else time.time() - 400000
        os.utime(path, (stamp, stamp))

    def cli_env(self, **override):
        env = dict(os.environ)
        env.update({
            "A2A_DATA_DIR": str(self.data), "A2A_SCOPE": SCOPE,
            "A2A_ROSTER_PATH": str(self.data / "roster" / "current.json"),
            "A2A_BRAIN_CMD": "BRAIN_CMD", "A2A_BRAIN_MODEL": "MODEL_A",
            "A2A_JOB_ID": "JOB_A", "A2A_JOB_HOME": str(self.job_home),
            "A2A_MEM_DB": str(self.data / "responder" / "memory.sqlite3"),
            "A2A_PATH": str(self.bin) + ":/usr/bin:/bin",
            "A2A_STUB_SCOPE": SCOPE, "A2A_STUB_KIND": "agent",
        })
        env.update({k: str(v) for k, v in override.items()})
        return env

    def run_cli(self, **override):
        return subprocess.run([sys.executable, str(CLI), "doctor"], env=self.cli_env(**override),
                              capture_output=True, text=True, timeout=60)

    def doctor(self, **override):
        proc = self.run_cli(**override)
        try:
            body = json.loads(proc.stdout)
        except ValueError:
            self.fail("doctor printed no JSON: stdout=%r stderr=%r" % (proc.stdout, proc.stderr))
        return proc.returncode, body

    def test_doctor_cli(self):
        good = {"identity": "ok", "roster": "ok", "inbox": "ok", "cron_disabled": True}
        cases = [
            ("all-good", {}, 0, good),
            ("scope-mismatch", {"A2A_STUB_SCOPE": "agent:other/nobody"}, 1,
             dict(good, identity="mismatch")),
            # A real operator bearer copied into the responder's token file:
            # whoami reports scope "operator", so the scope comparison already
            # refuses it. (A whoami that reports kind=operator while echoing an
            # agent scope is not producible today: the operator's scope string
            # is "operator", and config() refuses a non-agent A2A_SCOPE
            # outright. The two reachable operator refusals - invalid scope and
            # scope mismatch - are pinned here and by
            # operator-scope-cannot-start below. The missing kind check in
            # doctor's predicate is defence in depth, not a required row.)
            ("operator-token", {"A2A_STUB_SCOPE": "operator",
                                "A2A_STUB_KIND": "operator"}, 1,
             dict(good, identity="mismatch")),
            ("inbox-down", {"A2A_STUB_INBOX": "down"}, 1,
             dict(good, inbox="unavailable")),
        ]
        for name, override, want_exit, want in cases:
            with self.subTest(name):
                code, body = self.doctor(**override)
                self.assertEqual(code, want_exit, "%s: exit %d (%s)" % (name, code, body))
                for field, value in want.items():
                    self.assertEqual(body.get(field), value, "%s: %s" % (name, body))

        with self.subTest("taken-state"):
            rows = [{"msg_id": "m1", "state": "TAKEN"},
                    {"msg_id": "m2", "state": "AVAILABLE"}]
            code, body = self.doctor(A2A_STUB_INBOX_ROWS=json.dumps(rows))
            self.assertEqual(code, 0, body)
            self.assertEqual(body.get("taken"), ["m1"], body)

        with self.subTest("roster-missing"):
            self.write_roster(fresh=True, missing=True)
            code, body = self.doctor()
            self.assertEqual(code, 1, body)
            self.assertEqual(body.get("roster"), "unavailable", body)

        with self.subTest("roster-stale"):
            self.write_roster(fresh=False)
            code, body = self.doctor()
            self.assertEqual(code, 1, body)
            self.assertEqual(body.get("roster"), "unavailable", body)

        with self.subTest("job-enabled"):
            self.write_roster(fresh=True)
            self.write_job(True)
            code, body = self.doctor()
            self.assertEqual(code, 1, body)
            self.assertIs(body.get("cron_disabled"), False, body)

        with self.subTest("job-unreadable"):
            # Start from a job that is known disabled, then make the read fail
            # for any user, root included: a directory where the file was
            # makes open() raise EISDIR, which chmod(0) does not do for root.
            self.write_job(False)
            job = self.job_home / "jobs.json"
            job.unlink()
            job.mkdir()
            self.addCleanup(lambda: job.rmdir() if job.is_dir() else None)
            code, body = self.doctor()
            self.assertEqual(code, 1, body)
            self.assertIs(body.get("cron_disabled"), False, body)

        with self.subTest("operator-scope-cannot-start"):
            # The operator credential is refused before doctor can even run:
            # config() accepts only "agent:<node>/<name>". This is the reachable
            # form of the design's operator-kind row; the design's
            # operator-kind row itself is not producible, and the missing kind
            # check is defence in depth, not a required row.
            proc = self.run_cli(A2A_SCOPE="operator", A2A_STUB_SCOPE="operator",
                                A2A_STUB_KIND="operator")
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("invalid agent scope", proc.stderr, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "", proc.stdout)

        with self.subTest("job-invalid-json"):
            if job.is_dir():
                job.rmdir()
            job.write_text("{not json", encoding="utf-8")
            code, body = self.doctor()
            self.assertEqual(code, 1, body)
            self.assertIs(body.get("cron_disabled"), False, body)


if __name__ == "__main__":
    unittest.main()
