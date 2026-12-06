"""Self-tests for the bench itself (design 3.1).

These are not A cases.  They prove the harness's own refusals work before any
fixture relies on them: a root without the marker, a symlink root, a missing or
wrong operator token, a relay that does not cut, and a run token that crosses
sinks.  A harness that cannot fail closed is not evidence about the candidate.
"""
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from . import paths, tokens as tokenmod
from .clock import Clock
from .relay import Relay


def _free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class PathTests(unittest.TestCase):
    def setUp(self):
        self.root = paths.new_root(run_id="selftest-" + os.urandom(4).hex())

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def test_a_root_without_the_marker_is_refused(self):
        plain = Path(tempfile.mkdtemp(prefix="arch341-nomarker-"))
        try:
            with self.assertRaises(paths.BenchPathError):
                paths.assert_bench_root(plain)
        finally:
            import shutil
            shutil.rmtree(plain, ignore_errors=True)

    def test_a_symlinked_root_is_refused(self):
        link = self.root / "link"
        link.symlink_to(self.root / "logs", target_is_directory=True)
        with self.assertRaises(paths.BenchPathError):
            paths.assert_bench_root(link)

    def test_a_root_that_is_not_named_arch341_is_refused(self):
        other = Path(tempfile.mkdtemp(prefix="notarch341-"))
        try:
            marker = other / paths.MARKER_NAME
            marker.write_bytes(b"x" * 32)
            os.chmod(marker, 0o600)
            with self.assertRaises(paths.BenchPathError):
                paths.assert_bench_root(other)
        finally:
            import shutil
            shutil.rmtree(other, ignore_errors=True)

    def test_a_path_cannot_escape_the_root(self):
        self.assertTrue(paths.under(self.root, self.root / "b" / "x"))
        self.assertFalse(paths.under(self.root, self.root / ".." / "elsewhere"))
        with self.assertRaises(paths.BenchPathError):
            paths.assert_under(self.root, self.root / ".." / "escape")

    def test_the_marker_is_thirty_two_bytes_mode_0600(self):
        marker = self.root / paths.MARKER_NAME
        self.assertEqual(len(marker.read_bytes()), paths.MARKER_BYTES)
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.root = paths.new_root(run_id="gate-" + os.urandom(4).hex())
        self.tokens = tokenmod.RunTokens(self.root)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def test_a_missing_operator_token_is_refused(self):
        with self.assertRaises(tokenmod.OperatorGateError):
            tokenmod.require_operator_token(self.root, None)

    def test_a_wrong_operator_token_is_refused(self):
        with self.assertRaises(tokenmod.OperatorGateError):
            tokenmod.require_operator_token(self.root, b"wrong")

    def test_the_run_token_is_accepted(self):
        tokenmod.require_operator_token(self.root,
                                        self.tokens.path("operator"))

    def test_the_node_token_is_not_the_operator_token(self):
        with self.assertRaises(tokenmod.OperatorGateError):
            tokenmod.require_operator_token(self.root, self.tokens.path("api_a"))


class SealTests(unittest.TestCase):
    def setUp(self):
        self.root = paths.new_root(run_id="seal-" + os.urandom(4).hex())
        self.tokens = tokenmod.RunTokens(self.root)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def test_a_sink_token_does_not_cross_sinks(self):
        tokenmod.seed_sinks(self.root, self.tokens)
        self.assertEqual(tokenmod.verify_sink_seeds(self.root, self.tokens), [])
        # Plant the audit token in the log: the check must catch it.
        log = self.root / "logs" / "b.log"
        with log.open("a", encoding="utf-8") as out:
            out.write(self.tokens.sink["audit"] + "\n")
        violations = tokenmod.verify_sink_seeds(self.root, self.tokens)
        self.assertTrue(any("audit token" in value for value in violations))

    def test_redaction_hides_a_bearer_and_its_file(self):
        redacted = tokenmod.redact(["inbox", "--token-file", "/run/api.token",
                                    "Bearer abcdef"])
        self.assertEqual(redacted,
                         ["inbox", "--token-file", "<redacted>", "<redacted>"])


class ClockTests(unittest.TestCase):
    def test_the_clock_does_not_run_backwards(self):
        clock = Clock(1000)
        clock.advance(10)
        self.assertEqual(clock.now(), 1010)
        with self.assertRaises(ValueError):
            clock.advance(-1)
        clock.sleep(5)
        self.assertEqual(clock.now(), 1015)
        self.assertEqual(clock.sleeps, [5])


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.port = _free_port()
        self.target_port = _free_port()
        self.received = []
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", self.target_port))
        self.server.listen(8)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._echo, daemon=True)
        self.thread.start()
        self.relay = Relay(("127.0.0.1", self.port),
                           ("127.0.0.1", self.target_port)).start()

    def tearDown(self):
        self.relay.stop()
        self.stop.set()
        try:
            self.server.close()
        except OSError:
            pass
        self.thread.join(timeout=2)

    def _echo(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            while True:
                data = conn.recv(1024)
                if not data:
                    return
                conn.sendall(b"echo:" + data)
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _round_trip(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        try:
            sock.sendall(b"ping")
            return sock.recv(1024)
        finally:
            sock.close()

    def test_relay_forwards(self):
        self.assertEqual(self._round_trip(), b"echo:ping")

    def test_cut_closes_the_listener_and_restore_rebinds(self):
        self.assertEqual(self._round_trip(), b"echo:ping")
        self.relay.cut()
        with self.assertRaises(OSError):
            self._round_trip()
        self.relay.restore()
        self.assertEqual(self._round_trip(), b"echo:ping")


if __name__ == "__main__":
    unittest.main(verbosity=2)
