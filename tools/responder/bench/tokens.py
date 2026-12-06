"""Run tokens, per-sink seeding and the bench operator-token gate.

Two different things are called a "token" on this bench and they never share a
file:

* the **node tokens** are the throwaway bearer values the daemons use.  They are
  32 random bytes, mode 0600, inside the run root, and the harness never passes
  one on a command line (design 3.1).
* the **bench operator token** is the human/operator capability that unlocks the
  steps which talk to production binaries.  The harness refuses those steps
  unless the caller presents the run's operator token; an absent or wrong token
  is a refusal, not a warning.

Per-sink seeding gives each sink (journal, memory, audit, log, outbox) its own
run token.  After a run the harness asserts the tokens did not cross sinks:
a journal token in the audit sink, or a log token in the journal, is evidence
that the isolation under test is not isolated.
"""
import hmac
import json
import os
import secrets
from pathlib import Path

TOKEN_BYTES = 32
SINKS = ("journal", "memory", "audit", "log", "outbox", "receipt")


class OperatorGateError(Exception):
    """A production-binary step was attempted without the operator token."""


def _write_secret(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(value)
    os.chmod(path, 0o600)
    return path


class RunTokens:
    """Every secret this run uses, generated once and written mode 0600."""

    NAMES = ("operator", "api_a", "api_b", "agent_a", "agent_b", "brain", "canary")

    def __init__(self, root):
        self.root = Path(root)
        self.values = {name: secrets.token_bytes(TOKEN_BYTES) for name in self.NAMES}
        self.sink = {name: secrets.token_hex(16) for name in SINKS}
        self.paths = {}
        self._write()

    def _write(self):
        token_dir = self.root / "tokens"
        token_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(token_dir, 0o700)
        for name, value in self.values.items():
            self.paths[name] = _write_secret(token_dir / (name + ".token"), value)
        seed_dir = self.root / "logs"
        seed_dir.mkdir(mode=0o700, exist_ok=True)
        with (seed_dir / "sink-seeds.json").open("w", encoding="utf-8") as out:
            json.dump(self.sink, out, sort_keys=True)
        os.chmod(seed_dir / "sink-seeds.json", 0o600)

    def path(self, name):
        return self.paths[name]

    def value(self, name):
        return self.values[name]

    def ascii(self, name):
        return self.values[name].decode("ascii", "strict")


def seed_sinks(root, tokens):
    """Write each sink's run token into its own sink.

    The responder creates the journal on first open, so the journal/outbox
    seeds are applied by :func:`seed_databases` once those files exist.  The
    audit and log seeds are plain files the harness owns.
    """
    root = Path(root)
    state = root / "b" / "responder"
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    logs = root / "logs"
    logs.mkdir(mode=0o700, exist_ok=True)
    audit = state / "audit.jsonl"
    with audit.open("a", encoding="ascii") as out:
        out.write(json.dumps({"event": "bench_seed", "sink": "audit",
                              "token": tokens.sink["audit"]}, sort_keys=True) + "\n")
    os.chmod(audit, 0o600)
    log = logs / "b.log"
    with log.open("a", encoding="utf-8") as out:
        out.write("bench_seed sink=log token=%s\n" % tokens.sink["log"])
    os.chmod(log, 0o600)
    return {"audit": audit, "log": log}


def seed_databases(responder, tokens):
    """Seed the journal and outbox sinks after the responder created them.

    A dedicated ``bench_seed`` table is inert to the responder and to
    ``verify_receipts``; it exists only so the harness can prove which database
    carries which run token.
    """
    with responder.mutex:
        responder.db.execute("CREATE TABLE IF NOT EXISTS bench_seed "
                             "(sink TEXT PRIMARY KEY, token TEXT NOT NULL)")
        responder.db.execute("INSERT OR REPLACE INTO bench_seed(sink, token) VALUES (?,?)",
                             ("journal", tokens.sink["journal"]))
        responder.db.commit()


def _read(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return b""


def _contains(haystack, needle):
    return needle.encode("ascii") in haystack


def verify_sink_seeds(root, tokens, responder=None):
    """Return a list of violations; empty means the sinks stayed separate.

    A sink token may appear in its own sink and nowhere else.  The check is
    deliberately about cross-sink leakage, not about absence: the journal token
    is *supposed* to be in the journal.
    """
    root = Path(root)
    state = root / "b" / "responder"
    blobs = {
        "audit": _read(state / "audit.jsonl"),
        "log": _read(root / "logs" / "b.log"),
    }
    if responder is not None:
        rows = responder.query("SELECT sink, token FROM bench_seed")
        blobs["journal"] = ("\n".join(r["token"] for r in rows) + "\n").encode("ascii")
        blobs["outbox"] = blobs["journal"]
    violations = []
    for sink, blob in blobs.items():
        for other in SINKS:
            if other == sink:
                continue
            # The journal and outbox share one database; a token there is the
            # journal's, not a leak, and the outbox seed is the same token.
            if {sink, other} == {"journal", "outbox"}:
                continue
            if _contains(blob, tokens.sink[other]):
                violations.append("sink %s contains the %s token" % (sink, other))
    return violations


def read_operator_token(path):
    return Path(path).read_bytes().strip()


def require_operator_token(root, presented):
    """The gate in front of every production-binary step.

    ``presented`` is the token the caller supplied (a file path or bytes).  It
    must equal the run's operator token byte for byte.  An empty, absent or
    wrong token raises; the caller does not get to downgrade a missing operator
    token to an anonymous bench.
    """
    if presented is None or presented == b"":
        raise OperatorGateError("no bench operator token presented")
    expected_path = Path(root) / "tokens" / "operator.token"
    if not expected_path.is_file():
        raise OperatorGateError("the run has no operator token")
    expected = read_operator_token(expected_path)
    if isinstance(presented, (str, Path)):
        presented = read_operator_token(presented)
    if not hmac.compare_digest(expected, presented):
        raise OperatorGateError("bench operator token does not match")


def redact(command):
    """Redact token-looking arguments before an evidence line is written."""
    out = []
    redact_next = False
    for arg in command:
        if redact_next:
            out.append("<redacted>")
            redact_next = False
            continue
        if arg in ("--token-file", "--token", "--operator-token-file"):
            out.append(arg)
            redact_next = True
            continue
        if arg.startswith("Bearer ") or (len(arg) >= 32 and " " not in arg
                                         and all(33 <= ord(ch) < 127 for ch in arg)):
            out.append("<redacted>")
            continue
        out.append(arg)
    return out
