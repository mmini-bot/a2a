"""Node B: the responder under test, on disk, with the bench's clock and IO.

Everything node B owns lives under ``<run>/b``: its data directory, its
journal, its memory database, its audit log, its roster and its throwaway token.
The responder is the real class from ``tools/responder/a2a_responder.py``; the
bench does not subclass it, so a fixture cannot accidentally test a copy.
"""
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve()
RESPONDER_DIR = HERE.parents[1]
for extra in (str(RESPONDER_DIR), str(RESPONDER_DIR.parent / "memory")):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from a2a_responder import Responder, config  # noqa: E402
from . import stubs  # noqa: E402

PEER_NODE = "a"
PEER_AGENT = "op"
HUMAN = "mark-test"
SELF_AGENT = "responder-test"


class NodeB:
    def __init__(self, root, clock, tokens):
        self.root = Path(root)
        self.clock = clock
        self.tokens = tokens
        self.data = self.root / "b"
        self.state_dir = self.data / "responder"
        self.roster_path = self.data / "roster" / "current.json"
        self.nodes_path = self.data / "roster" / "agent-nodes.json"
        self.mem_db = self.data / "memory.sqlite3"
        self.job_home = self.data / "job"
        self.io = None
        self.r = None
        self._prepare()

    # -- environment ------------------------------------------------------

    def _prepare(self):
        for path in (self.data, self.state_dir, self.roster_path.parent, self.job_home,
                     self.data / "run" / "agents", self.data / "recorder"):
            path.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(path, 0o700)
        # The responder checks its own bearer at startup.  The token is a
        # throwaway run token, mode 0600, and never appears on a command line.
        token = self.data / "run" / "agents" / (SELF_AGENT + ".token")
        fd = os.open(str(token), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(self.tokens.value("agent_b"))
        os.chmod(token, 0o600)
        (self.job_home / "jobs.json").write_text(json.dumps({"jobs": []}),
                                                 encoding="utf-8")
        self.write_roster()
        self.write_nodes({"a": {"agents": [PEER_AGENT], "literal": [PEER_AGENT]}})

    def write_roster(self, humans=(HUMAN,), agents=(PEER_AGENT, SELF_AGENT),
                     nodes=None, raw=None):
        if raw is not None:
            self.roster_path.write_bytes(raw)
        else:
            value = {"humans": list(humans),
                     "nodes": nodes if nodes is not None else {
                         "a": {"agents": [PEER_AGENT]},
                         "b": {"agents": [SELF_AGENT]}}}
            self.roster_path.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(self.roster_path, 0o600)
        # The responder rejects a stale roster; the bench clock is not the
        # host clock, so keep the file's mtime at the clock's origin.
        stamp = max(1.0, self.clock.now() - 10)
        os.utime(self.roster_path, (stamp, stamp))

    def write_nodes(self, value):
        self.nodes_path.write_text(json.dumps(value), encoding="utf-8")
        os.chmod(self.nodes_path, 0o600)

    def env(self, **overrides):
        env = {
            "A2A_DATA_DIR": str(self.data),
            "A2A_SCOPE": "agent:b/" + SELF_AGENT,
            "A2A_ROSTER_PATH": str(self.roster_path),
            "A2A_AGENT_NODES": str(self.nodes_path),
            "A2A_BRAIN_CMD": "%s %s" % (sys.executable, self.data / "stubs" / "stub_brain.py"),
            "A2A_BRAIN_MODEL": "bench-model",
            "A2A_JOB_ID": "bench-job",
            "A2A_JOB_HOME": str(self.job_home),
            "A2A_MEM_DB": str(self.mem_db),
            "A2A_MEM_CMD": stubs.mem_command(self.root),
            "A2A_TOKEN_FILE": str(self.data / "run" / "agents" / (SELF_AGENT + ".token")),
            "A2A_ROSTER_MAX_AGE": "100000000",
            "A2A_RECEIPT_AUTOCLOSE": "marker",
        }
        # "unset" is a real fixture (1c), not a default: remove the key.
        for key, value in overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = str(value)
        return env

    # -- lifecycle --------------------------------------------------------

    def open(self, io=None, **overrides):
        env = self.env(**overrides)
        self.c = config(env)
        self.base_env = env
        self.io = io or self.io or _new_io(self.root, self.clock)
        self.r = Responder(self.c, self.io, self.clock.now, self.clock.sleep)
        return self.r

    def startup(self):
        self.r.startup()
        return self

    def restart(self, advance=100, io=None, **overrides):
        self.close()
        self.clock.advance(advance)
        self.open(io=io, **overrides)
        self.startup()
        self.r.maintenance()
        return self.r

    def close(self):
        if self.r is not None:
            try:
                self.r.close()
            except Exception:
                pass
            self.r = None

    # -- steps ------------------------------------------------------------

    def deliver(self, msg, parent, **kw):
        """Accept one receipt row and give it to receive(), as poll does."""
        self.io.arrive(msg, parent, **kw)
        return self.r.receive(self.io.inbox_item(msg), self.r.members())

    def poll_once(self):
        """One poll iteration, in the order poll() runs it.

        A roster the bench made unreadable raises here before the inbox is
        read, which is exactly case 8: no poll, no decision, no park.
        """
        self.r.check_job()
        members = self.r.members()
        self.r.reload_nodes()
        self.r.maintenance()
        result = self.io.api("inbox", "--wait", "1ms")
        if result["status"] != 200:
            return None
        for item in result["rows"]:
            self.r.receive(item, members)
        return result

    # -- inspection -------------------------------------------------------

    def row(self, msg):
        rows = self.r.query("SELECT * FROM messages WHERE id=?", (msg,))
        return dict(rows[0]) if rows else None

    def state(self, msg):
        row = self.row(msg)
        return row["state"] if row else None

    def events(self):
        return self.r.receipt_events()

    def verify(self, since=None):
        return self.r.verify_receipts(since)

    def alerts(self):
        out = []
        path = self.c["state"] / "audit.jsonl"
        if not path.exists():
            return out
        for line in path.read_text(encoding="ascii").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("event") == "critical":
                out.append(entry)
        return out

    def audit_lines(self):
        path = self.c["state"] / "audit.jsonl"
        if not path.exists():
            return []
        out = []
        for line in path.read_text(encoding="ascii").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def peer_records(self):
        return _read_jsonl(self.data / "recorder" / "peer.jsonl")

    def api_records(self):
        return _read_jsonl(self.data / "recorder" / "api.jsonl")

    def mem_records(self):
        return _read_jsonl(self.data / "recorder" / "mem.jsonl")

    def brain_records(self):
        return _read_jsonl(self.data / "recorder" / "brain.jsonl")


def _new_io(root, clock):
    from .io import BenchIO
    return BenchIO(root, clock)


def _read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def node_dir(root):
    return Path(root) / "b"


def now_stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")
