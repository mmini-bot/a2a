"""Test 19: the L3 outcome reply round trip through MCP.

Design section 4.7 test 19: guard the canonical outcome bytes, ALLOW, send the
same document through `a2a mcp`, and have the receiver validate it as an outcome
receipt, render the pointer sentence and audit `l3_answer_received`.

The test drives the real MCP server as a subprocess over JSON-RPC. Its daemon is
a small HTTP transport on loopback because the receiver under test is the Python
responder, not a second Go daemon; the send it records is the exact bytes the
MCP server handed the transport. The receiver is the real Responder with the
real scanner and L3 validator.

What each half proves:
  * guard canonicalises the outcome document and binds the ALLOW to those bytes;
  * a changed document is refused before it is sent;
  * a completion with a code other than the authorised outcome is refused, and
    the authorised code completes;
  * the same bytes received from a roster agent are validated, audited as
    `l3_answer_received`, journalled as only {request_id, outcome} with no body,
    and parked for D2 to close; an invalid outcome is parked `scan_refused`;
  * the pointer sentence is rendered by the operator's production status path,
    with no handle, digest or prose;
  * the human receipt path still closes, as the control.

The sending daemon's `l3_answer_sent` audit is asserted in
internal/daemon/l3_send_test.go (test 8's positive half) on a real daemon; this
test asserts the receiver's half and the bytes the sender produced. The
direct-daemon bypass half of test 19 is
TestS7DirectDaemonL3SendIsValidated in the same package, which posts an outcome
document and prose to apiSend without MCP and is refused at both.
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(HERE.parent / "memory") not in sys.path:
    sys.path.insert(0, str(HERE.parent / "memory"))

import l3doc  # noqa: E402
from a2a_responder import Responder, config  # noqa: E402
from a2a_responder_cli import status_rows  # noqa: E402
from test_a2a_responder import DaemonFaithful, completion_accepted  # noqa: E402

OUTCOME = {"schema": "a2a.l3-outcome/1", "request_id": "ARCH-342", "outcome": "done"}
OUTCOME_RAW = json.dumps(OUTCOME)
OUTCOME_CANON = l3doc.canonical(OUTCOME)
REF = {
    "schema": "a2a.l3-ref/1", "request_id": "ARCH-342", "operation": "read",
    "purpose": "retention_check", "ref": "vault://keeper/items/01J8Z3K4T9",
    "approval": {"id": "APR-77", "status": "pending"},
}

BINARY = None


def binary():
    """Build the a2a binary once; A2A_BIN lets the gate supply its own."""
    global BINARY
    if BINARY:
        return BINARY
    supplied = os.environ.get("A2A_BIN")
    if supplied:
        BINARY = supplied
        return BINARY
    go = os.environ.get("GO")
    if not go:
        local = Path.home() / ".local" / "go" / "bin" / "go"
        go = str(local) if local.exists() else (shutil.which("go") or "/usr/local/go/bin/go")
    if not os.path.exists(go):
        raise AssertionError("go is not available to build the MCP server")
    out = Path(tempfile.mkdtemp(prefix="a2a-s7-bin-")) / "a2a"
    result = subprocess.run([go, "build", "-o", str(out), "./cmd/a2a"],
                            cwd=str(REPO), capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError("go build failed: %s" % result.stderr[-2000:])
    BINARY = str(out)
    return BINARY


class FakeDaemon:
    """The transport the MCP server talks to: whoami, inbox and send."""

    def __init__(self):
        self.sends = []
        self.completes = []
        # The reference row the MCP server answers. A completion on it is
        # checked with the daemon's L3 vocabulary, not accepted blindly.
        self.l3_rows = {"m-1"}
        daemon = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _json(self, value, status=200):
                body = json.dumps(value).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.startswith("/local/v1/whoami"):
                    return self._json({"scope": "agent:node-a/agent-a",
                                       "kind": "agent", "node": "node-a",
                                       "agent": "agent-a"})
                if self.path.startswith("/local/v1/inbox"):
                    return self._json([{
                        "msg_id": "m-1", "from": "node-b", "from_agent": "HUMAN_A",
                        "kind": "text", "state": "AVAILABLE",
                        "content_type": l3doc.MEDIA_REF,
                        "text": json.dumps(REF),
                    }])
                return self._json({"code": "NOT_FOUND"}, 404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path.startswith("/local/v1/send"):
                    daemon.sends.append(body)
                    return self._json({"msg_id": "m-out", "state": "QUEUED"})
                if self.path.startswith("/local/v1/complete"):
                    msg_id = body.get("msg_id", "m-1")
                    if msg_id in daemon.l3_rows and not completion_accepted(
                            body.get("outcome"), body.get("text", "")):
                        return self._json({"error": "L3_PAYLOAD_FORBIDDEN",
                                           "message": "completion of an L3 message carries an outcome code"}, 422)
                    daemon.completes.append(body)
                    return self._json({"msg_id": msg_id})
                return self._json({"code": "BAD_REQUEST"}, 400)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class MCPSession:
    """One `a2a mcp` subprocess, one JSON-RPC frame per request."""

    def __init__(self, data_dir, token_file, principal, env):
        self.proc = subprocess.Popen(
            [binary(), "mcp", "--data-dir", str(data_dir), "--token-file", str(token_file),
             "--principal", principal],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env)
        self.frames = queue.Queue()
        self.next_id = 1
        reader = threading.Thread(target=self._read, daemon=True)
        reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.frames.put(line)
        self.frames.put(None)

    def call(self, name, arguments):
        frame = {"jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
                 "params": {"name": name, "arguments": arguments}}
        self.next_id += 1
        self.proc.stdin.write(json.dumps(frame) + "\n")
        self.proc.stdin.flush()
        try:
            line = self.frames.get(timeout=20)
        except queue.Empty:
            raise AssertionError("the MCP server did not answer %s" % name) from None
        if line is None:
            raise AssertionError("the MCP server exited: %s" %
                                 (self.proc.stderr.read()[-2000:]))
        response = json.loads(line)
        result = response.get("result") or {}
        content = result.get("content") or [{}]
        return bool(result.get("isError")), content[0].get("text", "")

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except (OSError, AttributeError):
                pass


class OutcomeRoundTripTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.daemon = FakeDaemon()
        self.addCleanup(self.daemon.close)
        self.data = self.root / "node"
        (self.data / "run").mkdir(parents=True)
        (self.data / "run" / "api.addr").write_text(
            "127.0.0.1:%d" % self.daemon.port, encoding="utf-8")
        # The operator bearer is deliberately absent: the MCP server refuses to
        # start in an account that can open one, and the fake daemon needs none.
        self.token = self.data / "run" / "agents" / "agent-a.token"
        self.token.parent.mkdir(parents=True)
        self.token.write_text("test-bearer\n", encoding="utf-8")
        os.chmod(self.token, 0o400)

        self.guard_stdin = self.root / "guard.stdin"
        helper = self.root / "guard.sh"
        helper.write_text("#!/bin/sh\ncat > \"$GUARD_STDIN\"\necho ALLOW\n",
                          encoding="utf-8")
        os.chmod(helper, 0o700)
        self.env = dict(os.environ, A2A_GUARD_CMD=str(helper),
                        GUARD_STDIN=str(self.guard_stdin))
        self.session = MCPSession(self.data, self.token, "agent:node-a/agent-a", self.env)
        self.addCleanup(self.session.close)

    def test_l3_outcome_reply_round_trip(self):
        # Guard the canonical bytes, then send a different document: the
        # ALLOW is bound to what was checked and cannot authorise this one.
        is_err, text = self.session.call("a2a_guard", {"msg_id": "m-1",
                                                       "check_text": OUTCOME_RAW})
        self.assertFalse(is_err, text)
        self.assertEqual(self.guard_stdin.read_bytes(), OUTCOME_CANON)
        changed = dict(OUTCOME, outcome="ref_unavailable")
        is_err, text = self.session.call("a2a_send", {
            "to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": changed})
        self.assertTrue(is_err, "a changed outcome was sent")
        self.assertIn("GUARD_DENIED", text)
        self.assertEqual(self.daemon.sends, [])

        # The authorised document goes through and the transport sees exactly
        # the canonical bytes the guard saw.
        is_err, text = self.session.call("a2a_guard", {"msg_id": "m-1",
                                                       "check_text": OUTCOME_RAW})
        self.assertFalse(is_err, text)
        is_err, sent = self.session.call("a2a_send", {
            "to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": OUTCOME})
        self.assertFalse(is_err, sent)
        self.assertEqual(len(self.daemon.sends), 1)
        request = self.daemon.sends[0]
        self.assertEqual(request.get("data_class"), "L3")
        self.assertEqual(request.get("in_reply_to"), "m-1")
        self.assertEqual(request.get("text").encode("utf-8"), OUTCOME_CANON)

        # Completion on the L3 thread carries the authorised outcome code.
        is_err, text = self.session.call("a2a_complete", {
            "msg_id": "m-1", "outcome": "done", "text": "ref_unavailable"})
        self.assertTrue(is_err, "a different outcome code completed")
        self.assertIn("GUARD_DENIED", text)
        is_err, text = self.session.call("a2a_complete", {
            "msg_id": "m-1", "outcome": "done", "text": "done"})
        self.assertFalse(is_err, text)
        self.assertEqual(self.daemon.completes[0].get("text"), "done")

        # Receiver side: an agent sender, not a person. The same bytes are
        # validated as an outcome receipt; the journal keeps only the request
        # id and the code, the audit names the receipt, and the row stays
        # parked because D2, not S7, closes a non-human receipt.
        responder, fake = self.responder()
        fake.mark_l3("m-out")
        responder.receive({"msg_id": "m-out", "from": "NODE_B", "from_agent": "AGENT_B",
                           "kind": "text", "content_type": l3doc.MEDIA_OUTCOME,
                           "text": request["text"]}, responder.members())
        row = responder.query("SELECT * FROM messages WHERE id='m-out'")[0]
        self.assertEqual(row["l3"], 1)
        self.assertEqual(row["l3_kind"], "outcome")
        self.assertEqual(row["request_id"], "ARCH-342")
        self.assertEqual(row["l3_outcome"], "done")
        self.assertEqual(row["body"], "")
        self.assertIsNone(row["prompt"])
        self.assertEqual(row["state"], "PARKED")
        self.assertEqual(row["reason"], "non-human sender")
        self.assertNotIn("m-out", fake.claims)
        self.assertNotIn("m-out", fake.completed)
        audit = [json.loads(line) for line in
                 (responder.c["state"] / "audit.jsonl").read_text().splitlines()]
        self.assertIn("l3_answer_received", [event["event"] for event in audit])
        self.assertIn("l3_answer_received", [event["event"] for event in audit
                                            if event.get("outcome") == "done"])
        # The pointer sentence is rendered by the production read path (the
        # operator's `status` view), never stored.
        rows = [item for item in status_rows(responder.c) if item["id"] == "m-out"]
        sentence = rows[0]["pointer"]
        self.assertIn("ARCH-342", sentence)
        self.assertIn("completed", sentence)
        self.assertNotIn("vault://", sentence)
        self.assertNotIn("sha256", sentence)
        self.assertNotIn("schema", row["body"])
        self.assertEqual(fake.prompts, [])

        # An invalid outcome document is not a receipt: it parks with the fixed
        # refusal reason, an empty body, no ack and no completion.
        responder.receive({"msg_id": "m-bad", "from": "NODE_B", "from_agent": "AGENT_B",
                           "kind": "text", "content_type": l3doc.MEDIA_OUTCOME,
                           "text": json.dumps(dict(OUTCOME, outcome="maybe"))},
                          responder.members())
        bad = responder.query("SELECT * FROM messages WHERE id='m-bad'")[0]
        self.assertEqual(bad["state"], "PARKED")
        self.assertEqual(bad["reason"], "scan_refused")
        self.assertEqual(bad["body"], "")
        self.assertNotIn("m-bad", fake.claims)
        self.assertNotIn("m-bad", fake.completed)
        audit = [json.loads(line) for line in
                 (responder.c["state"] / "audit.jsonl").read_text().splitlines()]
        refused = [event for event in audit
                   if event["event"] == "l3_payload_forbidden" and event.get("id") == "m-bad"]
        self.assertEqual(len(refused), 1, audit)
        self.assertEqual(refused[0]["reason"], "bad_field")

        # The human path is unchanged: a person's outcome receipt still closes
        # with the code. This is the control for the non-human park above.
        fake.mark_l3("m-human")
        responder.receive({"msg_id": "m-human", "from": "NODE_B", "from_agent": "HUMAN_A",
                           "kind": "text", "content_type": l3doc.MEDIA_OUTCOME,
                           "text": request["text"]}, responder.members())
        human = responder.query("SELECT * FROM messages WHERE id='m-human'")[0]
        self.assertEqual(human["state"], "COMPLETED")
        self.assertEqual(fake.completed.get("m-human"), "done")
        self.assertEqual(fake.completed_texts.get("m-human"), "done")

    def responder(self):
        data = self.root / "responder"
        data.mkdir()
        roster = data / "roster.json"
        roster.write_text(json.dumps({
            "humans": ["HUMAN_A"], "nodes": {"NODE_B": {"agents": ["AGENT_B"]}}}),
            encoding="utf-8")
        os.utime(roster, (1000, 1000))
        fake = DaemonFaithful()
        c = config({"A2A_DATA_DIR": str(data), "A2A_SCOPE": fake.scope,
                    "A2A_ROSTER_PATH": str(roster), "A2A_BRAIN_CMD": "BRAIN_CMD",
                    "A2A_BRAIN_MODEL": "MODEL_A", "A2A_JOB_ID": "JOB_A",
                    "A2A_JOB_HOME": str(self.root / "jobs"),
                    "A2A_L3_PURPOSES": "retention_check",
                    "A2A_MEM_DB": str(data / "memory.sqlite3")})
        responder = Responder(c, fake, lambda: fake.now)
        self.addCleanup(responder.close)
        return responder, fake


if __name__ == "__main__":
    unittest.main()
