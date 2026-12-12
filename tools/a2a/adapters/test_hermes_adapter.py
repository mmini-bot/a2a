"""Unit tests for the loop guards in the Hermes A2A adapter.

These cover the decision helpers only: they never call the a2a CLI or a model,
so they run in CI on any platform.
"""

import argparse
import unittest

import hermes_adapter as adapter_mod


def make_args(**overrides):
    parser = adapter_mod.build_parser()
    args = parser.parse_args(["monitor"])
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def row(**fields):
    base = {
        "msg_id": "m-1",
        "from": "peer",
        "from_agent": "peer",
        "kind": "msg.text",
        "content_type": "text/plain; charset=utf-8",
        "text": "hello",
    }
    base.update(fields)
    return base


class AckOnlyTests(unittest.TestCase):
    def setUp(self):
        self.adapter = adapter_mod.Adapter(make_args())

    def test_plain_text_is_answerable(self):
        self.assertFalse(self.adapter.ack_only(row()))

    def test_reply_kind_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(kind="msg.reply")))

    def test_receipt_kind_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(kind="receipt")))

    def test_non_text_content_type_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(content_type="application/json")))

    def test_attachment_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(attachment="blob-1")))

    def test_blob_list_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(blobs=["blob-1"])))

    def test_privileged_is_not_answerable(self):
        self.assertTrue(self.adapter.ack_only(row(privileged=True)))


class DepthTests(unittest.TestCase):
    def setUp(self):
        self.adapter = adapter_mod.Adapter(make_args(max_depth=3))

    def test_root_message_has_depth_one(self):
        self.adapter.seen = {}
        self.assertEqual(self.adapter.depth(row()), 1)

    def test_chain_depth_is_counted(self):
        self.adapter.seen = {"m-0": ""}
        self.assertEqual(self.adapter.depth(row(in_reply_to="m-0")), 2)

    def test_cycle_is_treated_as_unsafe(self):
        self.adapter.seen = {"m-2": "m-1", "m-1": "m-2"}
        self.assertGreater(self.adapter.depth(row(in_reply_to="m-2")), 3)


class DepthCapBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.adapter = adapter_mod.Adapter(make_args(max_depth=3))

    def test_at_the_cap_is_allowed(self):
        # root (m-2) -> m-1 -> m-0 is depth 3, which the cap of 3 allows.
        self.adapter.seen = {"m-2": "m-1", "m-1": "m-0", "m-0": ""}
        self.assertEqual(self.adapter.depth(row(msg_id="m-0")), 1)
        self.adapter.seen = {"m-1": "m-0", "m-0": ""}
        self.assertEqual(self.adapter.depth(row(msg_id="m-2", in_reply_to="m-1")), 3)

    def test_over_the_cap_is_refused(self):
        self.adapter.seen = {"m-1": "m-0", "m-0": "m-r", "m-r": ""}
        self.assertGreater(self.adapter.depth(row(msg_id="m-3", in_reply_to="m-1")), 3)


class PeerCapTests(unittest.TestCase):
    def setUp(self):
        self.adapter = adapter_mod.Adapter(make_args(peer_cap=2))

    def test_cap_not_reached(self):
        self.assertFalse(self.adapter.peer_over_cap("peer"))

    def test_cap_reached(self):
        import time

        for _ in range(2):
            self.adapter.sent.setdefault("peer", adapter_mod.deque()).append(time.monotonic())
        self.assertTrue(self.adapter.peer_over_cap("peer"))

    def test_old_sends_fall_out_of_the_window(self):
        import time

        window = self.adapter.sent.setdefault("peer", adapter_mod.deque())
        window.append(time.monotonic() - adapter_mod.PEER_WINDOW_SECONDS - 5)
        self.assertFalse(self.adapter.peer_over_cap("peer"))


class TakeableTests(unittest.TestCase):
    def test_available_row_is_takeable(self):
        self.assertTrue(adapter_mod.Adapter.takeable({"state": "AVAILABLE"}))

    def test_completed_row_is_not_takeable(self):
        self.assertFalse(adapter_mod.Adapter.takeable({"state": "COMPLETED"}))

    def test_taken_row_is_not_takeable(self):
        self.assertFalse(adapter_mod.Adapter.takeable({"state": "TAKEN"}))


if __name__ == "__main__":
    unittest.main()
