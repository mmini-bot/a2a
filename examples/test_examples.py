#!/usr/bin/env python3
"""Conformance tests for the reference local-API adapter examples.

The fake server speaks the public /local/v1 contract used by the examples;
the real daemon test suite exercises the same endpoints against real nodes.
"""

import http.server
import json
import os
import subprocess
import sys
import threading
import unittest
import urllib.parse


HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from localapi_agent import (  # noqa: E402
    ApiError, LocalApi, reply_address, verify_agent,
)
from reference_worker import process_once  # noqa: E402
import scheduled_job  # noqa: E402


class State:
    def __init__(self):
        self.token = "agent:node-b/worker"
        self.calls = []
        self.sends = {}
        self.next_id = 1
        self.messages = [{
            "msg_id": "01900000-0000-7000-8000-000000000001",
            "from": "node-a",
            "from_agent": "a-worker",
            "kind": "msg.task",
            "text": "hello",
            "state": "AVAILABLE",
        }]


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth(self):
            if self.headers.get("Authorization") != "Bearer " + state.token:
                self._send(401, {"error": "UNAUTHORIZED", "message": "bad bearer"})
                return False
            return True

        def do_GET(self):
            if not self._auth():
                return
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/local/v1/whoami":
                self._send(200, {"scope": state.token, "kind": "agent",
                                 "node": "node-b", "agent": "worker"})
                return
            if parsed.path == "/local/v1/inbox":
                query = urllib.parse.parse_qs(parsed.query)
                rows = [m for m in state.messages if m["state"] == "AVAILABLE"]
                if "wait" in query:
                    self._send(200, {"messages": rows, "timed_out": not rows})
                else:
                    self._send(200, rows)
                return
            self._send(404, {"error": "NOT_FOUND", "message": "no route"})

        def do_POST(self):
            if not self._auth():
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/local/v1/ack":
                msg = next((m for m in state.messages
                            if m["msg_id"] == body["msg_id"]), None)
                if msg is None:
                    self._send(404, {"error": "NOT_FOUND", "message": "no row"})
                    return
                if msg["state"] != "AVAILABLE":
                    self._send(409, {"error": "CONFLICT", "message": "not available"})
                    return
                msg["state"] = "TAKEN"
                state.calls.append(("ack", msg["msg_id"]))
                self._send(200, msg)
                return
            if self.path == "/local/v1/complete":
                msg = next((m for m in state.messages
                            if m["msg_id"] == body["msg_id"]), None)
                if msg is None or msg["state"] not in ("AVAILABLE", "TAKEN"):
                    self._send(409, {"error": "CONFLICT", "message": "not open"})
                    return
                msg["state"] = "COMPLETED"
                msg["outcome"] = body.get("outcome")
                state.calls.append(("complete", msg["msg_id"], body.get("outcome")))
                self._send(200, msg)
                return
            if self.path == "/local/v1/send":
                state.calls.append(("send", body))
                key = body.get("idempotency_key")
                if key and key in state.sends:
                    self._send(200, state.sends[key])
                    return
                out = {"msg_id": "reply-%d" % state.next_id, "state": "QUEUED"}
                state.next_id += 1
                if key:
                    state.sends[key] = out
                self._send(200, out)
                return
            self._send(404, {"error": "NOT_FOUND", "message": "no route"})

    return Handler


class ExampleTests(unittest.TestCase):
    def setUp(self):
        self.state = State()
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.state)
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.api = LocalApi("%s:%d" % (host, port), self.state.token)

    def tearDown(self):
        self.api.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_worker_completes_reference_exchange(self):
        who = verify_agent(self.api)
        self.assertEqual(who["agent"], "worker")
        result = process_once(self.api)
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["errors"], [])
        self.assertEqual([c[0] for c in self.state.calls], ["ack", "send", "complete"])
        send_body = self.state.calls[1][1]
        self.assertEqual(send_body["kind"], "msg.reply")
        self.assertEqual(send_body["to"], "node-a/a-worker")
        self.assertEqual(send_body["in_reply_to"],
                         "01900000-0000-7000-8000-000000000001")
        self.assertEqual(send_body["idempotency_key"],
                         "reply:01900000-0000-7000-8000-000000000001")
        self.assertEqual(self.state.messages[0]["state"], "COMPLETED")

    def test_scheduled_job_runs_one_bounded_pass(self):
        result = scheduled_job.run_scheduled(self.api)
        self.assertEqual(result["processed"], 1)
        self.assertEqual(result["errors"], [])

    def test_second_pass_is_idle(self):
        result = process_once(self.api, wait=1)
        self.assertEqual(result["processed"], 1)
        result = process_once(self.api, wait=1)
        self.assertEqual(result["processed"], 0)
        self.assertTrue(result["timed_out"])

    def test_bad_bearer_is_reported_as_api_error(self):
        api = LocalApi(self.api.host + ":" + str(self.api.port), "agent:other/worker")
        try:
            with self.assertRaises(ApiError) as ctx:
                api.whoami()
            self.assertEqual(ctx.exception.code, "UNAUTHORIZED")
        finally:
            api.close()

    def test_cli_script_syntax(self):
        script = os.path.join(HERE, "cli_request_reply.sh")
        self.assertTrue(os.access(script, os.X_OK))
        proc = subprocess.run(["sh", "-n", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_reply_address_prefers_agent(self):
        self.assertEqual(reply_address({"from": "node-a", "from_agent": "worker"}),
                         "node-a/worker")
        self.assertEqual(reply_address({"from": "node-a"}), "node-a")


if __name__ == "__main__":
    unittest.main()
