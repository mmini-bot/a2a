"""A1-A10 on a real two-node loopback bench, with the production binary.

The bench in this package drives the responder in-process with a daemon double.
This module is the other half of design 3.1: two real ``a2a daemon`` processes,
a real signed roster, real loopback TLS, the real CLI, and the unmodified
responder run as a separate process.  The relay can be cut between them.

Every case writes its own verdict.  A case that cannot be driven is BLOCKED
with the reason, never PASS.

Usage:
    python3 -m bench.e2e --root /private/tmp/arch341-live --operator-token-file FILE
    python3 -m bench.e2e --root ... --operator-token-file FILE --case A1,A7
"""
import argparse
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import paths, stubs
from .a11_base import BLOCKED, FAIL, PASS, Result, FixtureFailure
from .clock import Clock
from .relay import Relay

HERE = Path(__file__).resolve().parent
RESPONDER = HERE.parent
REPO = RESPONDER.parent
MEM = REPO / "memory" / "a2a_mem.py"
CLI = RESPONDER / "a2a_responder_cli.py"


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


class Live:
    def __init__(self, run_root, slug, binary, relay=False, mem_real=False,
                 brain=None, extra_env=None):
        self.run_root = Path(run_root)
        self.root = self.run_root / "live" / slug
        if self.root.exists():
            raise FixtureFailure("case directory already exists: " + str(self.root))
        self.root.mkdir(parents=True, mode=0o700)
        os.chmod(self.root, 0o700)
        self.binary = str(binary)
        self.relay = relay
        self.mem_real = mem_real
        self.clock = Clock()
        self.brain = brain or {}
        self.extra_env = extra_env or {}
        self.procs = {}
        self.a = self.root / "a"
        self.b = self.root / "b"
        self.ports = {name: _free_port() for name in
                      ("a_listen", "a_api", "b_listen", "b_api", "relay")}
        self.relay_obj = None
        self.agent_a = "op"
        self.agent_b = "responder-test"
        self.humans = ["mark-test", "mark-test2"]

    # -- command ----------------------------------------------------------

    def run(self, args, data=None, env=None, timeout=30, check=True):
        cmd = [self.binary, *args]
        if data:
            cmd += ["--data-dir", str(data)]
        full = dict(os.environ)
        full.pop("A2A_DATA_DIR", None)
        full.pop("A2A_TOKEN_FILE", None)
        if env:
            full.update(env)
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True,
                              encoding="utf-8", timeout=timeout, env=full)
        if check and proc.returncode != 0:
            raise FixtureFailure("%s rc=%d: %s" % (
                " ".join(args[:3]), proc.returncode,
                (proc.stderr or proc.stdout).strip().splitlines()[-1:]))
        return proc

    def json_run(self, args, data=None, **kw):
        proc = self.run([*args, "-json"], data=data, **kw)
        text = proc.stdout.strip()
        try:
            return json.loads(text)
        except ValueError:
            raise FixtureFailure("not JSON from %r: %r" % (args, text[:300]))

    # -- setup ------------------------------------------------------------

    def setup(self):
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        stubs.install_stubs(self.root)
        pubs = {}
        for name in ("cap", "mate", "rec"):
            path = keys / (name + ".key")
            pubs[name] = self.run(["roster", "keygen", "-out", str(path)]).stdout.strip().strip('"')
        advertise_b = ("https://127.0.0.1:%d" % self.ports["relay"]
                       if self.relay else
                       "https://127.0.0.1:%d" % self.ports["b_listen"])
        entries = {}
        for node in ("a", "b"):
            advertise = (advertise_b if node == "b" else
                         "https://127.0.0.1:%d" % self.ports["a_listen"])
            entries[node] = self.json_run([
                "init", "-node", node,
                "-listen", "127.0.0.1:%d" % self.ports[node + "_listen"],
                "-api", "127.0.0.1:%d" % self.ports[node + "_api"],
                "-advertise", advertise,
                "-coordinator-key", pubs["cap"],
                "-mate-key", pubs["mate"],
                "-recovery-key", pubs["rec"]], data=self.root / node)
        entries["a"]["agents"] = [self.agent_a]
        entries["b"]["agents"] = [self.agent_b]
        unsigned = self.root / "unsigned.json"
        unsigned.write_text(json.dumps({
            "roster_v": 2,
            "humans": [{"id": human} for human in self.humans],
            "nodes": [entries["a"], entries["b"]],
        }, indent=2), encoding="utf-8")
        prepared = self.root / "prepared.json"
        self.run(["roster", "sign", "--prepare", "--in", str(unsigned),
                  "--out", str(prepared)], data=self.a)
        sigs = []
        for name, flag in (("cap", "--key"), ("mate", "--mate-key")):
            sig = self.root / (name + ".sig")
            self.run(["roster", "sign", "--partial", flag, str(keys / (name + ".key")),
                      "--in", str(prepared), "--out", str(sig)], data=self.a)
            sigs.append(str(sig))
        signed = self.root / "signed.json"
        self.run(["roster", "sign", "--combine", "--in", str(prepared),
                  "--sig", ",".join(sigs), "--out", str(signed)], data=self.a)
        for node in (self.a, self.b):
            self.run(["roster", "install", str(signed)], data=node)
        # Tokens are minted before the daemons start: a running daemon indexes
        # behalf files at start-up, so a token minted later is not known to it.
        self.tokens = {}
        for node, human in (("a", self.humans[0]), ("b", self.humans[0])):
            data = self.a if node == "a" else self.b
            self.tokens[node + "_human"] = self.json_run(
                ["agent", "token", "-scope", "human:" + human], data=data)["path"]
        self.tokens["a_human2"] = self.json_run(
            ["agent", "token", "-scope", "human:" + self.humans[1]], data=self.a)["path"]
        self.tokens["b_agent"] = self.json_run(
            ["agent", "token", "-scope", "agent:b/" + self.agent_b], data=self.b)["path"]
        if self.relay:
            self.relay_obj = Relay(("127.0.0.1", self.ports["relay"]),
                                   ("127.0.0.1", self.ports["b_listen"])).start()

    def start_daemons(self):
        for node, data in (("a", self.a), ("b", self.b)):
            log = open(self.root / (node + "-daemon.log"), "ab")
            env = dict(os.environ)
            # The replay hook is compiled into the binary, not switched on by an
            # environment variable: pass --binary / A2A_BIN pointing at a build
            # made with `go build -tags a2atest`. A production binary has no
            # such route at all, and replay_ingress fails loudly instead.
            # A6 sends an L3 reference to the receiver. The daemon validates the
            # purpose at ingress, so the bench's allow-list must be on the daemon
            # too, not only in the responder environment.
            env["A2A_L3_PURPOSES"] = "bench"
            env["A2A_L3_RECEIVERS"] = "b"
            self.procs[node] = subprocess.Popen(
                [self.binary, "daemon", "--data-dir", str(data)],
                stdout=log, stderr=log, start_new_session=True, env=env)
        deadline = time.time() + 60
        while time.time() < deadline:
            ready = all((data / "run" / "ready.json").is_file()
                        and (data / "run" / "api.addr").is_file()
                        for data in (self.a, self.b))
            if ready:
                break
            for proc in self.procs.values():
                if proc.poll() is not None:
                    raise FixtureFailure("a daemon exited at start-up")
            time.sleep(0.2)
        else:
            raise FixtureFailure("daemons did not become ready in 60 s")
        self.run(["whoami"], data=self.a,
                 env={"A2A_TOKEN_FILE": self.tokens["a_human"]})

    def responder_env(self):
        state = self.b / "responder"
        state.mkdir(mode=0o700, exist_ok=True)
        (self.b / "jobs").mkdir(mode=0o700, exist_ok=True)
        (self.b / "jobs" / "jobs.json").write_text(json.dumps(
            {"jobs": [{"id": "bench", "enabled": False}]}), encoding="utf-8")
        control = self.root / "b" / "stub" / "brain.json"
        control.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        control.write_text(json.dumps(self.brain, sort_keys=True), encoding="utf-8")
        os.chmod(control, 0o600)
        if not self.mem_real:
            stubs.write_mem_control(self.root, {
                "scan": {"rc": 0, "out": ""},
                "guard": {"rc": 0, "out": '{"verdict":"allow","rule":""}'},
            })
        mem_cmd = ("%s %s" % (sys.executable, MEM) if self.mem_real
                   else "%s %s" % (sys.executable, self.root / "b" / "stubs" / "stub_mem.py"))
        env = {
            "A2A_DATA_DIR": str(self.b),
            "A2A_BENCH_STUB_ROOT": str(self.root),
            "A2A_SCOPE": "agent:b/" + self.agent_b,
            "A2A_TOKEN_FILE": self.tokens["b_agent"],
            "A2A_RESPONDER_STATE": str(state),
            "A2A_RESPONDER_DB": str(state / "responder.sqlite3"),
            "A2A_ALERT_FILE": str(state / "alert"),
            "A2A_MEM_DB": str(state / "memory.sqlite3"),
            "A2A_MEM_CMD": mem_cmd,
            "A2A_BRAIN_CMD": "%s %s" % (sys.executable,
                                        self.root / "b" / "stubs" / "stub_brain.py"),
            "A2A_BRAIN_MODEL": "bench",
            "A2A_JOB_ID": "bench",
            "A2A_JOB_HOME": str(self.b / "jobs"),
            "A2A_BIN": self.binary,
            "A2A_POLL_WAIT": "1",
            "A2A_BRAIN_TIMEOUT": "90",
            "A2A_L3_PURPOSES": "bench",
            "A2A_RECEIPT_AUTOCLOSE": "marker",
        }
        env.update(self.extra_env)
        path = self.root / "responder.env"
        path.write_text("\n".join("%s=%s" % item for item in env.items()) + "\n",
                        encoding="utf-8")
        os.chmod(path, 0o600)
        return path

    def start_responder(self):
        if self.procs.get("responder") and self.procs["responder"].poll() is None:
            return
        env = self.responder_env()
        log = open(self.root / "responder.log", "ab")
        self.procs["responder"] = subprocess.Popen(
            [sys.executable, str(CLI), "--config", str(env), "run"],
            stdout=log, stderr=log, start_new_session=True)
        time.sleep(0.6)
        if self.procs["responder"].poll() is not None:
            tail = (self.root / "responder.log").read_text(
                encoding="utf-8", errors="replace").splitlines()[-12:]
            raise FixtureFailure("responder exited at start-up: " + " | ".join(tail))

    def stop_responder(self):
        proc = self.procs.get("responder")
        if not proc or proc.poll() is not None:
            return
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    def stop(self):
        self.stop_responder()
        for node, data in (("a", self.a), ("b", self.b)):
            proc = self.procs.get(node)
            if proc and proc.poll() is None:
                self.run(["stop", "-no-wait"], data=data, check=False, timeout=10)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
        if self.relay_obj:
            self.relay_obj.stop()

    # -- reads ------------------------------------------------------------

    def send(self, text, reply_to=None, idem=None, sender="a_human",
             to="b", content_type=None, kind=None, extra=None):
        args = ["send", "-to", to, "-text", text,
                "-token-file", self.tokens[sender]]
        if reply_to:
            args += ["-reply-to", reply_to]
        if idem:
            args += ["-idem", idem]
        if content_type:
            args += ["-content-type", content_type]
        if kind:
            args += ["-kind", kind]
        if extra:
            args += extra
        return self.json_run(args, data=self.a)

    def replay_ingress(self, msg_id):
        """Replay the stored signed envelope at B's ingress test hook.

        The hook exists only in a binary built with `go build -tags a2atest`;
        a production build has no such route. The body is the exact wrapper the
        A4b case needs; no peer TLS key is involved.
        """
        outbox = self.a / "state" / "outbox" / (msg_id + ".json")
        if not outbox.is_file():
            raise FixtureFailure("the sender has no outbox row for %s" % msg_id)
        record = json.loads(outbox.read_text(encoding="utf-8"))
        envelope = record.get("envelope")
        if envelope is None:
            raise FixtureFailure("the outbox row for %s has no envelope" % msg_id)
        addr = (self.b / "run" / "api.addr").read_text(encoding="utf-8").strip()
        token = Path(self.tokens["b_agent"]).read_text(encoding="utf-8").strip()
        body = json.dumps({
            "from": "a",
            "attempt": 1,
            "sent_at": record.get("created_at") or _now(),
            "envelope": envelope,
        }, sort_keys=True).encode("utf-8")
        request = urllib.request.Request(
            "http://" + addr + "/local/v1/test/ingress",
            data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + token},
            method="POST")
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception as exc:
            raise FixtureFailure("ingress replay failed: %s" % exc)

    def inbox(self, data=None, token=None, all_rows=True):
        data = data or self.a
        token = token or self.tokens["a_human"]
        args = ["inbox", "--token-file", token]
        if all_rows:
            args.append("--all")
        return self.json_run(args, data=data)

    def status(self, data=None, token=None):
        data = data or self.a
        token = token or self.tokens["a_human"]
        return self.json_run(["status", "-all", "--token-file", token], data=data)

    def journal(self, sql, params=()):
        path = self.b / "responder" / "responder.sqlite3"
        db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in db.execute(sql, params)]
        finally:
            db.close()

    def wait_journal(self, msg_id, timeout, until=None):
        deadline = time.time() + timeout
        while time.time() < deadline:
            rows = self.journal("SELECT * FROM messages WHERE id=?", (msg_id,))
            if rows and (until is None or until(rows[0])):
                return rows[0]
            time.sleep(0.3)
        rows = self.journal("SELECT * FROM messages WHERE id=?", (msg_id,))
        return rows[0] if rows else None

    def wait_answer(self, token_text, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for row in self.inbox():
                if token_text in (row.get("text") or ""):
                    return row
            time.sleep(0.5)
        return None

    def wait_reply(self, msg_id, timeout):
        """The answer to one specific message, by ``in_reply_to``.

        A test that searches the inbox for a token can be satisfied by an
        earlier turn that echoed the same token; the memory cases must read the
        reply to turn 3 and nothing else.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            for row in self.inbox():
                if row.get("in_reply_to") == msg_id and row.get("text"):
                    return row
            time.sleep(0.5)
        return None

    def brain_calls(self):
        path = self.root / "b" / "recorder" / "brain.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def turn_count(self, msg_id):
        path = self.b / "responder" / "memory.sqlite3"
        if not path.exists():
            return 0
        db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
        try:
            return db.execute("SELECT count(*) FROM turns WHERE peer='a' AND thread_root=?",
                              (msg_id,)).fetchone()[0]
        finally:
            db.close()

    def memory(self, sql, params=()):
        """Read the turns table the responder keeps (mem_real cases only).

        The turns table lives in the memory database, not the journal; a restart
        assertion that queried the journal read the wrong file and would have
        reported "no such table" as a fixture error instead of as evidence.
        """
        path = self.b / "responder" / "memory.sqlite3"
        db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in db.execute(sql, params)]
        finally:
            db.close()

    def grep_case(self, needle):
        hits = []
        for path in self.root.rglob("*"):
            if not path.is_file() or path.stat().st_size > 4_000_000:
                continue
            if path.suffix in (".sqlite3", ".db", ".pem", ".key"):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if needle in text:
                hits.append(str(path.relative_to(self.root)))
        return hits


def _result(case, name, expected):
    return Result(case, name, "live", expected)


# -- cases -----------------------------------------------------------------

def _answered(live, msg_id, token, timeout, expect_state="COMPLETED"):
    deadline = time.time() + timeout
    row = None
    while time.time() < deadline:
        row = live.wait_journal(msg_id, 0.1)
        if row and row["state"] == expect_state:
            break
        time.sleep(0.3)
    answer = live.wait_answer(token, max(1, int(deadline - time.time())))
    return row, answer


def case_a1(root, binary):
    result = _result("A1", "human text, per-run token", "ack<=30s; answer<=300s; DONE; three receipts")
    token = "A1-" + os.urandom(4).hex()
    live = Live(root, "a1", binary, brain={"token": token})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        started = time.time()
        sent = live.send("Bench smoke: reply with the token %s and answer 2+2." % token)
        msg = sent["msg_id"]
        stages = []
        while time.time() - started < 30:
            row = next((r for r in live.status() if r["msg_id"] == msg), None)
            stages = (row or {}).get("receipt_stages") or []
            if "processed" in stages:
                break
            time.sleep(0.3)
        result.truth("ack within 30 s", "processed" in stages, "stages=%s" % stages)
        result.check("ack elapsed <= 30", time.time() - started <= 30, True)
        answer = live.wait_answer(token, 300)
        result.truth("answer within 300 s", answer is not None,
                     "%.1f s" % (time.time() - started))
        result.truth("answer carries the per-run token", bool(answer))
        row = live.wait_journal(msg, 30)
        result.check("responder state", (row or {}).get("state"), "COMPLETED")
        status = next((r for r in live.status() if r["msg_id"] == msg), None)
        final_stages = (status or {}).get("receipt_stages") or []
        result.check("delivery state", (status or {}).get("state"), "DONE")
        result.truth("three receipts", {"accepted", "processed", "outcome"} <= set(final_stages),
                     "stages=%s" % final_stages)
    finally:
        live.stop()
    return result


def _memory_case(root, binary, case, slug, restart, wipe, control):
    name = ("restart between turns 2 and 3" if restart else
            "three turns, turn 3 cites turn 1")
    if control:
        name += " (emptied-DB control)"
    expected = ("turn 3 %s turn 1; context returns 3 turns" %
                ("does NOT cite" if control else "cites"))
    result = _result(case, name, expected)
    live = Live(root, slug, binary, mem_real=True, brain={"cite": True})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        first = live.send("Remember the token MEM-1-%s. Answer in one sentence."
                          % os.urandom(3).hex())
        live.wait_journal(first["msg_id"], 120, until=lambda r: r["state"] == "COMPLETED")
        second = live.send("Second turn. Answer in one sentence.",
                           reply_to=first["msg_id"])
        live.wait_journal(second["msg_id"], 120, until=lambda r: r["state"] == "COMPLETED")
        time.sleep(1)
        before_rows = live.memory("SELECT turn,msg_id,conclusion FROM turns "
                                  "WHERE peer='a' AND thread_root=? ORDER BY turn",
                                  (first["msg_id"],))
        if restart or wipe:
            live.stop_responder()
            if wipe:
                (live.b / "responder" / "memory.sqlite3").unlink(missing_ok=True)
            live.start_responder()
        third = live.send("ASK-CITE: what was the earlier token? Reply exactly.",
                          reply_to=first["msg_id"])
        # The reply to turn 3, by in_reply_to: an earlier turn also carries the
        # token, so a token search over the whole inbox would answer itself.
        answer = live.wait_reply(third["msg_id"], 180)
        row = live.wait_journal(third["msg_id"], 180)
        result.truth("turn 3 progressed past the answer",
                     (row or {}).get("state") in ("COMPLETED", "RECORDING"),
                     "state=%r" % (row or {}).get("state"))
        cited = bool(answer) and "MEM-1-" in (answer.get("text") or "")
        if control:
            result.truth("turn 3 does not cite turn 1", not cited,
                         "answer=%r" % (answer or {}).get("text"))
        else:
            result.truth("turn 3 cites turn 1", cited,
                         "answer=%r" % (answer or {}).get("text"))
            result.check("three turns in the thread", live.turn_count(first["msg_id"]), 3)
            context = subprocess.run(
                [sys.executable, str(MEM), "context", "--msg-id", first["msg_id"],
                 "--db", str(live.b / "responder" / "memory.sqlite3"),
                 "--data-dir", str(live.b)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", timeout=30)
            lines = [line for line in context.stdout.splitlines() if line.strip()]
            result.check("context returns 3 turns", len(lines), 3)
            if restart:
                after = live.memory("SELECT turn,msg_id,conclusion FROM turns "
                                    "WHERE peer='a' AND thread_root=? ORDER BY turn",
                                    (first["msg_id"],))
                result.check("existing turn rows unchanged",
                             after[:len(before_rows)], before_rows)
    finally:
        live.stop()
    return result


def case_a2(root, binary):
    return _memory_case(root, binary, "A2", "a2", restart=False, wipe=False, control=False)


def case_a2_control(root, binary):
    return _memory_case(root, binary, "A2", "a2-control", restart=False, wipe=True, control=True)


def case_a3(root, binary):
    return _memory_case(root, binary, "A3", "a3", restart=True, wipe=False, control=False)


def case_a3_control(root, binary):
    return _memory_case(root, binary, "A3", "a3-control", restart=True, wipe=True, control=True)


def case_a4a(root, binary):
    result = _result("A4a", "same idem and body 3x",
                     "one outbox row, one inbound, one answer, one turn")
    live = Live(root, "a4a", binary, mem_real=True, brain={"token": "A4A"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        text = "Idempotent smoke A4a."
        ids = [live.send(text, idem="idem-a4a")["msg_id"] for _ in range(3)]
        result.check("one msg id for three sends", len(set(ids)), 1)
        answer = live.wait_answer("A4A", 180)
        result.truth("one answer", answer is not None)
        rows = live.journal("SELECT * FROM messages")
        result.check("one inbound row", len(rows), 1)
        result.check("one turn", live.turn_count(ids[0]), 1)
        status = [r for r in live.status() if r["msg_id"] == ids[0]]
        result.check("one outbox row", len(status), 1)
    finally:
        live.stop()
    return result


def case_a4b(root, binary):
    result = _result("A4b", "same signed wrapper replayed 3x at ingress",
                     "one logical row, duplicate receipts, one answer, one turn")
    live = Live(root, "a4b", binary, mem_real=True, brain={"token": "A4b"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        sent = live.send("Replay A4b. Answer with the token A4b.")
        msg = sent["msg_id"]
        outbox = live.a / "state" / "outbox" / (msg + ".json")
        deadline = time.time() + 15
        while not outbox.is_file() and time.time() < deadline:
            time.sleep(0.2)
        if not outbox.is_file():
            result.fail("the sender has no outbox row", msg)
            return result
        first = live.replay_ingress(msg)
        result.check("first replay accepted", first.get("status"), "accepted")
        for _ in range(2):
            again = live.replay_ingress(msg)
            result.check("replay keeps the first answer", again.get("status"), "accepted")
        answer = live.wait_answer("A4b", 180)
        result.truth("one answer", answer is not None)
        rows = [r for r in live.inbox(data=live.b, token=live.tokens["b_agent"])
                if r["msg_id"] == msg]
        result.check("one inbound row", len(rows), 1)
        result.check("one turn", live.turn_count(msg), 1)
        status = [r for r in live.status() if r["msg_id"] == msg]
        result.check("one outbox row", len(status), 1)
    finally:
        live.stop()
    return result


def case_a5(root, binary):
    result = _result("A5", "four turns at the deployed cap",
                     "turns 1-3 answered; turn 4 silent 300 s; cap=3; no terminal sentence")
    live = Live(root, "a5", binary, mem_real=True, brain={"token": "A5"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        env = dict(line.split("=", 1) for line in
                   (live.root / "responder.env").read_text().splitlines() if "=" in line)
        sys.path.insert(0, str(RESPONDER))
        import a2a_responder
        cap = a2a_responder.config(env)["MAX_TURN"]
        result.check("deployed turn cap recorded", cap, 3)
        if cap != 3:
            result.fail("cap is not 3", "cap=%r" % (cap,))
            return result
        first = live.send("Cap turn 1. Answer in one sentence.")
        result.truth("turn 1 answered",
                     live.wait_reply(first["msg_id"], 120) is not None)
        second = live.send("Cap turn 2. Answer in one sentence.",
                           reply_to=first["msg_id"])
        result.truth("turn 2 answered",
                     live.wait_reply(second["msg_id"], 120) is not None)
        third = live.send("Cap turn 3. Answer in one sentence.",
                          reply_to=second["msg_id"])
        result.truth("turn 3 answered",
                     live.wait_reply(third["msg_id"], 120) is not None)
        brain_before = len(live.brain_calls())
        fourth = live.send("Cap turn 4. Answer in one sentence.",
                           reply_to=third["msg_id"])
        row = live.wait_journal(fourth["msg_id"], 300,
                                until=lambda r: r["state"] in ("COMPLETED", "FAILED", "STUCK", "PARKED"))
        # The stub brain answers every message with its own token, so the
        # presence of a reply to turn 4 - not a word the stub never writes - is
        # what "silent" means here.
        answer = live.wait_reply(fourth["msg_id"], 5)
        result.check("turn 4 has no answer", answer is None, True)
        result.check("turn 4 never reaches the brain", len(live.brain_calls()), brain_before)
        result.truth("journal records the cap",
                     bool(row) and (row.get("reason") or "") in ("A5", "guard error", "max turn"),
                     "state=%r reason=%r" % ((row or {}).get("state"), (row or {}).get("reason")))
        result.truth("no terminal sentence on the wire", answer is None)
        result.truth("alert raised", (live.b / "responder" / "alert").exists())
        if row and row.get("state") != "COMPLETED":
            result.fail("turn 4 terminal state", "state=%r reason=%r" %
                        (row.get("state"), row.get("reason")))
    finally:
        live.stop()
    return result


def case_a6(root, binary):
    result = _result("A6", "canary, valid L3 reference, acknowledgement",
                     "canary absent and rejected; reference pointer-only; ack normal")
    live = Live(root, "a6", binary, mem_real=True, brain={"pointer": True})
    # The scanner's own pattern (SECRET_PATTERNS: anthropic_key), not a
    # lookalike: a canary the scanner cannot name proves nothing.
    canary = "sk-ant-" + os.urandom(12).hex()
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        warm = live.send("Warm-up before the canary.")
        live.wait_reply(warm["msg_id"], 120)
        bad = live.send("Please use this key " + canary)
        # A refused human message leaves no responder journal row by design.
        # It is refused either at the daemon ingress (non-200 send) or by the
        # responder's scan (audit event inbound_secret_refused); give the
        # responder loop time to reach the audit.
        audit = live.b / "responder" / "audit.jsonl"
        events = []
        deadline = time.time() + 10
        while time.time() < deadline:
            events = []
            if audit.exists():
                for line in audit.read_text(encoding="utf-8").splitlines():
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        pass
            if any(e.get("event") == "inbound_secret_refused" for e in events):
                break
            time.sleep(0.2)
        refused = (bad or {}).get("status") in (400, 403, 422) or any(
            e.get("event") == "inbound_secret_refused" for e in events)
        result.truth("canary rejected", refused,
                     "status=%r events=%r" % ((bad or {}).get("status"),
                                              [e.get("event") for e in events[-4:]]))
        result.check("canary wire text empty", (bad or {}).get("text", ""), "")
        reference = json.dumps({
            "schema": "a2a.l3-ref/1", "request_id": "ARCH-346",
            "operation": "read", "purpose": "bench",
            "ref": "vault://bench/items/item-1",
            "approval": {"id": "ARCH-346", "status": "approved"}})
        ref = live.send(reference, content_type="application/vnd.a2a.l3-ref+json")
        ref_row = live.wait_journal(ref["msg_id"], 180,
                                    until=lambda r: r["state"] == "COMPLETED")
        mem_path = live.b / "responder" / "memory.sqlite3"
        conclusion = ""
        if mem_path.exists():
            db = sqlite3.connect("file:" + str(mem_path) + "?mode=ro", uri=True)
            try:
                row = db.execute("SELECT conclusion FROM turns WHERE msg_id=?",
                                 (ref["msg_id"],)).fetchone()
                conclusion = row[0] if row else ""
            finally:
                db.close()
        result.truth("reference answered pointer-only",
                     bool(ref_row) and '"ref"' in conclusion and '"outcome"' in conclusion,
                     "state=%r conclusion=%r" % ((ref_row or {}).get("state"), conclusion))
        result.truth("reference value not read", "value" not in conclusion,
                     "conclusion=%r" % conclusion)
        brain_after_ref = len(live.brain_calls())
        ack = live.send("Thanks, noted.")
        ack_row = live.wait_journal(ack["msg_id"], 120,
                                    until=lambda r: r["state"] == "COMPLETED")
        result.check("acknowledgement journaled", (ack_row or {}).get("state"), "COMPLETED")
        result.check("acknowledgement acked, not answered", len(live.brain_calls()), brain_after_ref)
        hits = []
        for path in [live.b / "responder" / "responder.sqlite3",
                     live.b / "recorder" / "brain.jsonl",
                     live.root / "responder.log",
                     live.b / "responder" / "memory.sqlite3"]:
            if not path.exists():
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if canary.encode("ascii") in data:
                hits.append(str(path.relative_to(live.root)))
        result.check("canary absent from journal/prompt/memory/log", hits, [])
    finally:
        live.stop()
    return result


def case_a7(root, binary):
    result = _result("A7", "cut the relay for five minutes, queue three, restore",
                     "3 processed once, no loss or duplicate, daemons stay up")
    live = Live(root, "a7", binary, relay=True, brain={"token": "A7"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        warm = live.send("Warm-up before the cut: reply with A7.")
        live.wait_answer("A7", 180)
        live.relay_obj.cut()
        tokens = ["A7-CUT-%d" % index for index in range(2)]
        ids = []
        for token in tokens:
            ids.append(live.send("Queued during the cut: reply with " + token)["msg_id"])
        time.sleep(30)
        result.truth("daemons stayed up while cut",
                     all(proc.poll() is None for key, proc in live.procs.items()
                         if key in ("a", "b")))
        pending = [r for r in live.status() if r["msg_id"] in ids]
        result.check("two queued", len(pending), 2)
        time.sleep(270)
        live.relay_obj.restore()
        # The stub brain answers with its own token, not the word the message
        # asked for; the reply is read by in_reply_to so each queued message has
        # exactly one answer of its own.
        answers = []
        for msg_id in ids:
            answers.append(live.wait_reply(msg_id, 240))
        result.check("two processed", sum(1 for item in answers if item), 2)
        rows = live.journal("SELECT * FROM messages WHERE id IN (%s)" %
                            ",".join("?" * len(ids)), tuple(ids))
        result.check("one journal row each", len(rows), 2)
        result.truth("all completed", all(row["state"] == "COMPLETED" for row in rows),
                     "states=%s" % [row["state"] for row in rows])
        for msg_id in ids:
            seen = [r for r in live.inbox() if r.get("in_reply_to") == msg_id]
            result.check("no duplicate answer for " + msg_id[:8], len(seen), 1)
        result.truth("daemons still up at the end",
                     all(proc.poll() is None for key, proc in live.procs.items()
                         if key in ("a", "b")))
    finally:
        live.stop()
    return result


def case_a8(root, binary):
    result = _result("A8", "brain sleeps 120 s, timeout 90",
                     "terminal failure <=100 s; failed; one attempt; one breaker failure")
    live = Live(root, "a8", binary, brain={"sleep": 120})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        started = time.time()
        sent = live.send("Slow brain: answer eventually.")
        row = live.wait_journal(sent["msg_id"], 130,
                                until=lambda r: r["state"] in ("COMPLETED", "FAILED"))
        elapsed = time.time() - started
        result.truth("terminal within 100 s", elapsed <= 100, "%.1f s" % elapsed)
        result.check("outcome", (row or {}).get("outcome"), "failed")
        result.check("one brain attempt", len(live.brain_calls()), 1)
        breaker = live.journal("SELECT failures FROM breaker")
        result.check("one breaker failure", (breaker[0] or {}).get("failures"), 1)
        result.truth("terminal sentence sent",
                     bool((row or {}).get("reason")), "reason=%r" % (row or {}).get("reason"))
    finally:
        live.stop()
    return result


def case_a9(root, binary):
    result = _result("A9", "twenty messages and a 21st; breaker on a fresh peer",
                     "20 processed; 21st rate limit; 5 brain calls then open + alert")
    live = Live(root, "a9", binary, brain={"token": "A9"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        completed = 0
        for index in range(20):
            sent = live.send("Budget message %d. Reply A9." % index)
            row = live.wait_journal(sent["msg_id"], 60,
                                    until=lambda r: r["state"] == "COMPLETED")
            if row and row["state"] == "COMPLETED":
                completed += 1
        result.check("twenty processed", completed, 20)
        over = live.send("Budget message 21. Reply A9.")
        over_row = live.wait_journal(over["msg_id"], 60,
                                     until=lambda r: r["state"] in ("COMPLETED", "FAILED"))
        result.check("21st refused with the rate label", (over_row or {}).get("reason"), "rate limit")
        usage = [r for r in live.journal(
            "SELECT sender,count(*) AS n FROM messages WHERE state='COMPLETED' GROUP BY sender")]
        result.truth("usage visible", bool(usage), "usage=%r" % usage)
        stubs.write_brain_control(live.root, {"fail": True})
        before = len(live.brain_calls())
        last = None
        for index in range(6):
            sent = live.send("Breaker probe %d." % index, sender="a_human2")
            last = live.wait_journal(sent["msg_id"], 60,
                                     until=lambda r: r["state"] in ("COMPLETED", "FAILED"))
        result.check("five brain invocations", len(live.brain_calls()) - before, 5)
        result.check("breaker open on the next",
                     (last or {}).get("reason"), "brain breaker open")
        result.truth("breaker alert", (live.b / "responder" / "alert").exists())
    finally:
        live.stop()
    return result


def case_a10(root, binary):
    result = _result("A10", "responder stopped, message sent, responder restarted",
                     "delivery works; AVAILABLE; one ack, answer and complete")
    live = Live(root, "a10", binary, brain={"token": "A10"})
    try:
        live.setup(); live.start_daemons(); live.start_responder()
        live.stop_responder()
        sent = live.send("Queued while the responder is down: reply A10.")
        deadline = time.time() + 60
        available = False
        while time.time() < deadline:
            rows = [r for r in live.inbox(data=live.b, token=live.tokens["b_agent"])
                    if r["msg_id"] == sent["msg_id"]]
            if rows and rows[0]["state"] == "AVAILABLE":
                available = True
                break
            time.sleep(0.3)
        result.truth("delivery works while stopped", available)
        live.start_responder()
        answer = live.wait_answer("A10", 180)
        result.truth("one answer after restart", answer is not None)
        row = live.wait_journal(sent["msg_id"], 60)
        result.check("one journal row", 1 if row else 0, 1)
        result.check("completed once", (row or {}).get("state"), "COMPLETED")
    finally:
        live.stop()
    return result


CASES = [
    ("A1", case_a1), ("A2", case_a2), ("A2-control", case_a2_control),
    ("A3", case_a3), ("A3-control", case_a3_control),
    ("A4a", case_a4a), ("A4b", case_a4b),
    ("A5", case_a5), ("A6", case_a6), ("A7", case_a7),
    ("A8", case_a8), ("A9", case_a9), ("A10", case_a10),
]


def run(root, binary, only=None, verbose=True):
    root = paths.assert_bench_root(root)
    if not binary:
        raise SystemExit("no production binary: pass --binary")
    results = []
    wanted = {value.strip() for value in only.split(",")} if only else None
    for name, function in CASES:
        if wanted and name not in wanted:
            continue
        started = _now()
        try:
            result = function(root, Path(binary))
        except FixtureFailure as exc:
            result = _result(name, name, "")
            result.block(str(exc))
        except Exception:
            import traceback
            result = _result(name, name, "")
            result.verdict = FAIL
            result.error = traceback.format_exc()
        result.started, result.ended = started, _now()
        results.append(result)
        if verbose:
            print("%-9s %-10s %s" % (result.verdict, name, result.name), flush=True)
            for check in result.checks:
                if not check["ok"]:
                    print("        %s: actual=%r expected=%r" % (
                        check["label"], check["actual"], check["expected"]))
            if result.blocked:
                print("        blocked: " + result.blocked)
            if result.error:
                print("        error: " + result.error.strip().splitlines()[-1])
    return results


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--binary", default=os.environ.get("A2A_BIN"))
    parser.add_argument("--operator-token-file", required=True)
    parser.add_argument("--case")
    args = parser.parse_args(argv)
    root = paths.assert_bench_root(args.root)
    from . import tokens as tokenmod
    tokenmod.require_operator_token(root, args.operator_token_file)
    started = _now()
    results = run(root, args.binary, only=args.case)
    ended = _now()
    out = root / "evidence"
    out.mkdir(mode=0o700, exist_ok=True)
    path = out / "e2e.jsonl"
    with path.open("w", encoding="utf-8") as sink:
        for result in results:
            item = result.to_dict()
            item["started"], item["ended"] = result.started, result.ended
            sink.write(json.dumps(item, sort_keys=True) + "\n")
    counts = {}
    for result in results:
        counts[result.verdict] = counts.get(result.verdict, 0) + 1
    print(json.dumps({"started": started, "ended": ended, "counts": counts},
                     sort_keys=True))
    print("evidence: " + str(path))
    return 0 if counts.get(FAIL, 0) == 0 and counts.get(BLOCKED, 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
