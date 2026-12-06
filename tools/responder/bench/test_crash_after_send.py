"""G5's bench case: a crash after send uses the status path, not a second send.

The window is real: the outbox has the answer, the journal does not yet say so.
On restart the responder must ask the daemon's idempotency status endpoint and
adopt the answer it already sent.  A second send would be the duplicate the
whole design forbids.

Run: python3 -m bench.test_crash_after_send
"""
import os
import unittest

from . import paths, stubs
from .a11_base import Context, Result
from .clock import Clock
from .killpoints import Crash
from .node import HUMAN


class CrashAfterSend(unittest.TestCase):
    def setUp(self):
        self.root = paths.new_root(run_id="crashsend-" + os.urandom(4).hex())
        self.result = Result("G5", "TestCrashAfterSendUsesStatusPath", "marker",
                             "one send, then the status path, one COMPLETED")
        self.ctx = Context(self.root, self.result, mode="marker")
        stubs.write_mem_control(self.ctx.root, {
            "scan": {"rc": 0, "out": ""},
            "guard": {"rc": 0, "out": '{"verdict":"allow","rule":""}'},
        })

    def tearDown(self):
        self.ctx.node.close()
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def _run_to_sending(self):
        ctx = self.ctx
        ctx.parent("parent-0001")
        ctx.io.arrive("c1", "parent-0001", sender=HUMAN,
                      content_type="text/plain", text="What is the token?")
        ctx.node.r.receive(ctx.io.inbox_item("c1"), ctx.node.r.members())
        for _ in range(6):
            row = ctx.node.row("c1")
            if row and row["state"] == "SENDING":
                return row
            ctx.node.r.step(row)
        self.fail("did not reach SENDING: %r" % (ctx.node.row("c1"),))

    def test_crash_after_send_uses_status_path(self):
        ctx = self.ctx
        row = self._run_to_sending()
        original = ctx.io.api

        def api(command, *args, **kwargs):
            result = original(command, *args, **kwargs)
            if command == "send":
                raise Crash("after-send")
            return result

        ctx.io.api = api
        try:
            ctx.node.r.step(row)
        except Crash:
            pass
        finally:
            ctx.io.api = original
        row = ctx.node.row("c1")
        self.assertEqual(row["state"], "SENDING")
        self.assertEqual(len(ctx.io.send_calls), 1)

        # The process dies and restarts with the same outbox.
        ctx.node.close()
        ctx.clock.advance(100)
        ctx.node.open()
        ctx.node.startup()

        # Drive the state machine; send() sees attempts>0 and asks status.
        for _ in range(6):
            row = ctx.node.row("c1")
            if not row or row["state"] == "COMPLETED":
                break
            ctx.node.r.step(row)

        self.assertEqual(ctx.node.state("c1"), "COMPLETED")
        self.assertEqual(len(ctx.io.send_calls), 1,
                         "the responder must not send the answer twice")
        self.assertTrue(any(record.get("command") == "status" and
                            record.get("args", [None])[0] == "--idem"
                            for record in ctx.io.api_records()),
                        "the restart must use the status path")
        completed = [r for r in ctx.node.peer_records()
                     if r.get("op") == "completed" and r.get("msg_id") == "c1"]
        self.assertEqual(len(completed), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
