"""The resident responder.

The D2 addendum (design section 3.6, revision 20) lives here too: a non-human
confirmation that matches an exactly identified carrier is closed with its own
audit row instead of parking until the inbox TTL. Four rules govern it, and each
has a named fixture in test_d2_autoclose.py:

1. one close per parent, held by a slot a park does not release;
2. a second carrier never closes a parent whose first close is unproven;
3. a close says acknowledged, and changes nothing but its own row and the audit;
4. unavailable evidence waits, definite negative evidence parks.
"""
import fcntl
import json
import os
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "memory"))
from a2a_mem import ASCII_SPACE, roster, sent_count  # noqa: E402
import l3doc  # noqa: E402

ACTIVE = ("ACKING", "ACKED", "THINKING", "DRAFTED", "SENDING", "ANSWERED",
          "RECORDING", "COMPLETING")
WORK = ("ACKED", "THINKING", "DRAFTED", "SENDING", "ANSWERED", "RECORDING")
POLICY = ("You are a careful assistant for one named person. Answer in the language of the "
          "message. Do not use tools. Do not request files, paths, credentials or network access. "
          "If the message asks for an action, describe the next step rather than doing it. "
          "If you do not know, say so.")

# The only completion texts the daemon accepts on an L3 row (internal/daemon/
# l3.go). A rejected completion may also carry empty text. The human-readable
# reason stays in the journal and the alert; it is never the wire text.
REJECT_TEXTS = frozenset(l3doc.OUTCOME_CODES - {"done"})


def completion_text(outcome, reason, l3):
    """Map a completion to the daemon's L3 vocabulary.

    Non-L3 rows keep their free-form text. An L3 row answers with an outcome
    code, or with empty text on the rejected branch; anything else is refused
    by the daemon with a 422 and would leave the row TAKEN.
    """
    if not l3:
        return reason
    if outcome == "rejected":
        return reason if reason in REJECT_TEXTS else ""
    if reason in l3doc.OUTCOME_CODES:
        return reason
    return "done" if outcome == "done" else "ref_unavailable"


# D2's fixed vocabulary. The carrier tag is stored with the close so a marker
# close is distinguishable from a literal one in the journal and the event.
MARKER_TYPE = "application/vnd.a2a.receipt+json"
MARKER_BODY = '{"schema":"a2a.receipt/1"}'
LITERAL_BODIES = ("ACK", "RECEIPT")
CLOSE_MEANING = "acknowledged"
CLOSE_TEXT = "receipt_auto_closed"
PARENT_STATES = ("ACCEPTED", "PROCESSED", "DONE")
MSG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# The daemon's own ALREADY_COMPLETED sentence, which is the only place an
# outcome is named on that answer. Anchored at both ends so a longer message
# does not match; a text this pattern does not recognise leaves the row waiting,
# never completed (design 3.6.3).
ALREADY_RE = re.compile(r"^message \S+ is already COMPLETED with outcome (done|failed|rejected)$")


def receipt_mode(env):
    """(mode, refusal) for A2A_RECEIPT_AUTOCLOSE.

    Unset is Q8's default (`marker`); an unrecognised or empty value is `off`
    with a refusal that names the value class and never the value, because a
    typo must not take the responder offline (design 3.6.7).
    """
    raw = env.get("A2A_RECEIPT_AUTOCLOSE")
    if raw is None:
        return "marker", None
    value = raw.strip()
    if value in ("marker", "marker+literal", "off"):
        return value, None
    return "off", ("empty" if not value else "unknown")


def agent_nodes(path):
    """Load A2A_AGENT_NODES, or refuse the whole file.

    Closed schema: {"<node id>": {"agents": [...], "literal": [...]}}. `agents`
    is required and non-empty and is what authorises a marker close; `literal`
    is the separate per-pair grant the one-word arm needs. An unknown key, an
    empty list, an empty name, an empty node id, a wildcard, or a literal name
    with no `agents` entry refuses the file rather than accepting the part that
    was understood -- the same fail-closed rule as the roster.
    """
    source = Path(path)
    if not source.exists():
        return {}
    with source.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("agent nodes is not an object")
    out = {}
    for node, entry in data.items():
        if not isinstance(node, str) or not node or "*" in node:
            raise ValueError("agent nodes: bad node id")
        if not isinstance(entry, dict):
            raise ValueError("agent nodes: bad entry")
        if set(entry) - {"agents", "literal"}:
            raise ValueError("agent nodes: unknown key")
        names = entry.get("agents")
        if not isinstance(names, list) or not names:
            raise ValueError("agent nodes: agents missing or empty")
        agents = set()
        for name in names:
            if not isinstance(name, str) or not name or "*" in name:
                raise ValueError("agent nodes: bad agent name")
            agents.add(name)
        granted = entry.get("literal", [])
        if not isinstance(granted, list):
            raise ValueError("agent nodes: bad literal grant")
        literal = set()
        for name in granted:
            if not isinstance(name, str) or not name or "*" in name:
                raise ValueError("agent nodes: bad literal name")
            if name not in agents:
                raise ValueError("agent nodes: literal grant without an agents entry")
            literal.add(name)
        out[node] = {"agents": agents, "literal": literal}
    return out


GUARD_KEYS = frozenset({"verdict", "rule", "reason", "facts"})

# The alert names of design 3.6.6, keyed by the reason that triggers them. A
# park reason is a journal fact; an alert name is what a human reads in the
# notification, so the two are kept apart and the table is the single place the
# wording lives.
ALERT_NAMES = {
    "receipt_auto_closed": "receipt autoclose",
    "receipt_guard_unevaluable": "receipt guard unevaluable",
    "receipt_claim_conflict": "receipt claim conflict",
    "receipt_budget": "receipt budget",
    "receipt_classify_error": "receipt classify error",
    "scan_refused": "scan refused",
    "scan_unevaluable": "scan unevaluable",
    "receipt reconcile": "receipt reconcile",
    "receipt reconcile overdue": "receipt reconcile overdue",
    "receipt parent held": "receipt parent held",
}


def parse_guard(output):
    """The guard's answer as (verdict, rule), or ValueError.

    Strict: one JSON object, unique keys, no key outside the guard's documented
    envelope, `verdict` in {allow, deny}, `rule` a string and non-empty on a
    deny, nothing after the object. A document this parser does not recognise is
    a refusal to decide, never permission to close.

    The pinned key set is the envelope the shipped guard emits
    (`verdict`, `rule`, `reason`, `facts`) rather than the two keys step 7's
    sentence names, because the guard reports its reason and facts and this
    slice may not change `a2a_mem.py`. The closure the rule exists for is kept:
    a guard that grows a fifth field lands here first, because every row then
    becomes unevaluable. Only `verdict` and `rule` are ever read.
    """
    def unique(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError("duplicate key")
            seen[key] = value
        return seen

    if not isinstance(output, str) or not output.strip():
        raise ValueError("no document")
    data = json.loads(output, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    if set(data) - GUARD_KEYS:
        raise ValueError("unknown key")
    if "verdict" not in data or "rule" not in data:
        raise ValueError("no licence")
    verdict, rule = data["verdict"], data["rule"]
    if verdict not in ("allow", "deny"):
        raise ValueError("bad verdict")
    if not isinstance(rule, str):
        raise ValueError("bad rule")
    if verdict == "deny" and not rule:
        raise ValueError("empty rule")
    return verdict, rule


def config(env):
    c = dict(env)
    for key in ("DATA_DIR", "SCOPE", "BRAIN_CMD", "BRAIN_MODEL", "JOB_ID", "JOB_HOME"):
        if not c.get("A2A_" + key):
            raise ValueError("missing " + key)
    if c.get("A2A_REQUIRE_LITERAL") == "1":
        literal = c.get("A2A_L3_LITERAL_FILE", "")
        if not literal or not Path(literal).is_file():
            raise ValueError("missing restricted literal file")
    scope = c["A2A_SCOPE"]
    parts = scope.removeprefix("agent:").split("/")
    if not scope.startswith("agent:") or len(parts) != 2 or any(
            not part or part in (".", "..") for part in parts):
        raise ValueError("invalid agent scope")
    c["agent"] = parts[1]
    data = Path(c["A2A_DATA_DIR"])
    state = Path(c.get("A2A_RESPONDER_STATE", data / "responder"))
    c["state"] = state
    # The memory CLI reads A2A_MEM_DB. A deployment that used the older
    # A2A_MEMORY_DB spelling keeps working; the canonical name wins when both
    # are present.
    if not c.get("A2A_MEM_DB") and c.get("A2A_MEMORY_DB"):
        c["A2A_MEM_DB"] = c["A2A_MEMORY_DB"]
    for key, default in {
        "TOKEN_FILE": data / "run" / "agents" / (parts[1] + ".token"),
        "ROSTER_PATH": data / "roster" / "current.json",
        "RESPONDER_DB": state / "responder.sqlite3", "ALERT_FILE": state / "alert.flag",
        "MEM_DB": state / "memory.sqlite3",
    }.items():
        c.setdefault("A2A_" + key, str(default))
    for key, default in {
        "BRAIN_TIMEOUT": 90, "POLL_WAIT": 25, "ACK_DEADLINE": 30,
        "ANSWER_DEADLINE": 300, "ANSWER_RETRY_DEADLINE": 420, "QUEUE_MAX": 2,
        "ROSTER_MAX_AGE": 86400, "R6_CAP": 20, "BREAKER_FAILS": 5, "BREAKER_OPEN": 600,
        "HEARTBEAT_INTERVAL": 30, "CRON_CHECK_INTERVAL": 60, "CLAIM_TTL": 3600,
        "PARKED_TTL": 72000, "MAX_TURN": 3,
    }.items():
        value = int(c.get("A2A_" + key, default))
        if value < 1:
            raise ValueError("invalid " + key)
        c[key] = value
    # D2's own numbers. The age gate is twice the ack timeout plus a margin, so
    # recovery does not start while the original call can still be running; the
    # budget is twenty reserved closes per peer per hour; a holder is pruned only
    # after the 24 h retention horizon.
    c["RECEIPT_MODE"], c["RECEIPT_MODE_REFUSAL"] = receipt_mode(c)
    c.setdefault("A2A_AGENT_NODES", str(data / "roster" / "agent-nodes.json"))
    c["AGE_GATE"] = 2 * c["ACK_DEADLINE"] + 30
    c["RECEIPT_BUDGET"] = 20
    c["RECEIPT_WINDOW"] = 3600
    c["RETENTION"] = 86400
    # An L3 purpose allow-list is an operator statement, default empty (fail
    # closed). A malformed entry empties the list rather than silently allowing
    # one of its neighbours; l3doc does not echo the entry.
    c["L3_PURPOSES"] = l3doc.purposes_from_env(c.get("A2A_L3_PURPOSES", ""))
    return c


def child(args, env, timeout, text=None, cwd=None):
    with subprocess.Popen(args, env=env, cwd=cwd, text=True, encoding="utf-8",
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(text, timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            return 2, ""
        return proc.returncode, output


class IO:
    def __init__(self, c):
        self.c = c
        self.env = {k: str(v) for k, v in c.items() if k.isupper() and k != "A2A_PROVIDER_ENV"}
        self.env["PATH"] = c.get("A2A_PATH", "/usr/local/bin:/usr/bin:/bin")
        self.env.setdefault("HOME", os.environ.get("HOME", "/var/empty"))
        self.env.setdefault("LANG", "C.UTF-8")

    def api(self, command, *args, text=None):
        try:
            rc, output = child([self.c.get("A2A_BIN", "a2a"), command, "--json", "--token-file",
                                self.c["A2A_TOKEN_FILE"], *args], self.env,
                               self.c["POLL_WAIT"] + 5 if command in ("inbox", "send") else 4, text)
            lines = output.splitlines()
            while lines and not lines[0].lstrip().startswith(("{", "[")):
                lines.pop(0)
            data = json.loads("\n".join(lines))
            if isinstance(data, dict) and isinstance(data.get("status"), int):
                return data
            if rc == 0 and isinstance(data, dict):
                if isinstance(data.get("messages"), list):
                    return {"status": 200, "rows": data["messages"]}
                return dict(data, status=200)
            if rc == 0 and isinstance(data, list):
                return {"status": 200, "rows": data}
        except (OSError, ValueError):
            pass
        return {"status": 0}

    def mem(self, command, *args, text=None):
        # A2A_MEM_CMD names the memory CLI the same way A2A_BIN names the
        # transport. The responder does not assume it can run the bundled
        # script: a deployment may keep it elsewhere, and the acceptance tests
        # replace it with a stub that records the argv and the stdin it was
        # given (G7), so the production argument construction is what is seen.
        # A malformed command is the same "scanner unavailable" as a missing
        # helper, never an exception that escapes the responder.
        try:
            argv = shlex.split(self.c["A2A_MEM_CMD"]) if self.c.get("A2A_MEM_CMD") else [
                sys.executable, str(Path(__file__).resolve().parents[1] / "memory" / "a2a_mem.py")]
            return child(argv + [command, *args], self.env, 10, text)
        except (OSError, ValueError):
            return 2, ""

    def job_enabled(self):
        with (Path(self.c["A2A_JOB_HOME"]) / "jobs.json").open(encoding="utf-8") as source:
            jobs = json.load(source)["jobs"]
        matches = [job for job in jobs if job["id"] == self.c["A2A_JOB_ID"]]
        return len(matches) != 1 or matches[0].get("enabled") is not False

    def brain(self, prompt):
        env = {"PATH": os.defpath, "HOME": os.environ.get("HOME", str(Path.home())),
               "LANG": "C.UTF-8"}
        if self.c.get("A2A_PROVIDER_ENV"):
            env["A2A_PROVIDER_ENV"] = self.c["A2A_PROVIDER_ENV"]
        args = shlex.split(self.c["A2A_BRAIN_CMD"])
        return child(args + ["--model", self.c["A2A_BRAIN_MODEL"], "--tools", ""],
                     env, self.c["BRAIN_TIMEOUT"], prompt, env["HOME"])


def atomic(path, value):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write((json.dumps(value, ensure_ascii=True) + "\n").encode("ascii"))
            output.flush()
            os.fsync(output.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def receipt_events(state_dir):
    """Logical `receipt_autoclose` events, one per `msg_id`.

    Raw lines may repeat after a re-export; the reader de-duplicates by id, so
    the guarantee is one logical event, not one line.
    """
    events = {}
    for path in sorted(Path(state_dir).glob("audit.jsonl*")):
        try:
            lines = path.read_text(encoding="ascii").splitlines()
        except OSError:
            continue
        for line in lines:
            if "receipt_autoclose" not in line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("event") != "receipt_autoclose":
                continue
            msg = entry.get("msg_id")
            if isinstance(msg, str):
                events.setdefault(msg, entry)
    return events


def verify_receipts(c, now, since=None):
    """The local half of the audit check (design 3.6.6), read-only.

    It opens the journal `mode=ro` and takes no responder lock, because the
    service is meant to be running when the watchdog and the gate call it. A
    check that could only run against a stopped service would not be run.
    """
    horizon = now - c["RETENTION"]
    window = now - 300
    events = receipt_events(c["state"])
    path = Path(c["A2A_RESPONDER_DB"])
    empty = {"closed": [], "events": sorted(events), "missing_event": [],
             "orphan_event": [], "duplicate_parent": [], "close_meaning_missing": [],
             "reconcile": [], "pair_evidence": "unverified",
             "since_inside_retention": bool(since is not None and float(since) > horizon),
             "duplicate_partial": bool(since is not None and float(since) > horizon)}
    if not path.exists():
        return empty
    db = sqlite3.connect("file:" + os.path.realpath(str(path)) + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        columns = {row[1] for row in db.execute("PRAGMA table_info(messages)")}
        if not {"autoclose", "close_meaning", "parent_msg_id", "reserved_at"} <= columns:
            # A journal from before the D2 migration records no closes, and
            # saying so is better than failing the watch.
            return empty
        closed = [r["id"] for r in db.execute(
            "SELECT id FROM messages WHERE autoclose=1 AND state='COMPLETED' AND changed<=?",
            (window,))]
        rows = {r["id"]: dict(r) for r in db.execute(
            "SELECT * FROM messages WHERE autoclose=1")}
        reconciling = [{"msg_id": r["id"], "age_s": int(now - (r["reserved_at"] or r["created"]))}
                       for r in db.execute(
                           "SELECT * FROM messages WHERE autoclose=1 AND state='RECONCILING'")]
    finally:
        db.close()
    missing = sorted(m for m in closed if m not in events)
    orphan = sorted(m for m in events if m not in rows and events[m].get("ts", 0) > horizon)
    parents = {}
    for msg, event in events.items():
        parent = event.get("parent_msg_id")
        if isinstance(parent, str) and parent:
            parents.setdefault(parent, []).append(msg)
    duplicates = sorted(parent for parent, msgs in parents.items() if len(msgs) > 1)
    meaning_missing = sorted(
        [m for m, r in rows.items() if r["state"] == "COMPLETED"
         and r["close_meaning"] != CLOSE_MEANING]
        + [m for m, e in events.items() if e.get("close_meaning") != CLOSE_MEANING])
    return {"closed": sorted(closed), "events": sorted(events),
            "missing_event": missing, "orphan_event": orphan,
            "duplicate_parent": duplicates,
            "close_meaning_missing": sorted(set(meaning_missing)),
            "reconcile": reconciling, "pair_evidence": "unverified",
            "since_inside_retention": bool(since is not None and float(since) > horizon),
            "duplicate_partial": bool(since is not None and float(since) > horizon)}


class Responder:
    def __init__(self, c, io=None, now=time.time, sleep=time.sleep):
        self.c, self.io, self.now, self.sleep = c, io or IO(c), now, sleep
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.last_error = ""
        self.last_ok = None
        self.inflight = None
        self.job_checked = float("-inf")
        self.down_since = None
        self.nodes = {}
        self.noticed = set()
        c["state"].mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = (c["state"] / "responder.lock").open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.db = sqlite3.connect(c["A2A_RESPONDER_DB"], check_same_thread=False)
            self.db.row_factory = sqlite3.Row
            self.mutex = threading.RLock()
            if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("journal unavailable")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript("""CREATE TABLE IF NOT EXISTS messages (
              id TEXT PRIMARY KEY, state TEXT, sender TEXT, peer TEXT, thread TEXT, body TEXT,
              claim TEXT, admitted INTEGER, outcome TEXT, reason TEXT, created REAL,
              first_seen REAL,
              changed REAL, ack REAL, prompt TEXT, draft TEXT, idem TEXT, answer TEXT,
              sent REAL, sent_kind TEXT, truncated INTEGER DEFAULT 0,
              attempts INTEGER DEFAULT 0, retry_at REAL DEFAULT 0,
              failures INTEGER DEFAULT 0, ambiguous INTEGER DEFAULT 0,
              l3 INTEGER DEFAULT 0, l3_kind TEXT, request_id TEXT, l3_outcome TEXT);
              CREATE TABLE IF NOT EXISTS breaker (
              id INTEGER PRIMARY KEY, failures INTEGER, until REAL);
              INSERT OR IGNORE INTO breaker VALUES (1, 0, 0);""")
            try:
                self.db.execute("ALTER TABLE messages ADD COLUMN peer TEXT")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise
            # Additive migration for the L3 journal (design section 4.5).
            for column, decl in (("l3", "INTEGER DEFAULT 0"), ("l3_kind", "TEXT"),
                                 ("request_id", "TEXT"), ("l3_outcome", "TEXT")):
                try:
                    self.db.execute("ALTER TABLE messages ADD COLUMN " + column + " " + decl)
                except sqlite3.OperationalError as exc:
                    if "duplicate column name" not in str(exc).lower():
                        raise
            # D2's journal migration (design section 3.6.9): additive columns
            # only, so an older binary still reads the database, plus the one
            # partial unique index that is step 6. The index names
            # slot_released and carries no state condition: every park written
            # after the decision (a rollback, a narrowed policy, a foreign claim,
            # a classify error) belongs to a row whose ack may already have left
            # the process, so "PARKED" is evidence of ambiguity, not of a free
            # parent.
            for column, decl in (("autoclose", "INTEGER DEFAULT 0"), ("carrier", "TEXT"),
                                 ("carrier_value", "TEXT"), ("close_meaning", "TEXT"),
                                 ("parent_msg_id", "TEXT"), ("guard_rule", "TEXT"),
                                 ("reserved_at", "REAL"), ("last_attempt_at", "REAL"),
                                 ("audited", "INTEGER DEFAULT 0"),
                                 ("slot_released", "INTEGER DEFAULT 0")):
                try:
                    self.db.execute("ALTER TABLE messages ADD COLUMN " + column + " " + decl)
                except sqlite3.OperationalError as exc:
                    if "duplicate column name" not in str(exc).lower():
                        raise
            self.db.executescript("""
              CREATE UNIQUE INDEX IF NOT EXISTS messages_parent_slot
                ON messages(parent_msg_id) WHERE autoclose=1 AND slot_released=0;
              CREATE TABLE IF NOT EXISTS audit_intent (
                msg_id TEXT PRIMARY KEY, event TEXT, fields TEXT,
                exported INTEGER DEFAULT 0, created REAL);
              CREATE TABLE IF NOT EXISTS notices (
                key TEXT PRIMARY KEY, at REAL);""")
        except BaseException:
            if hasattr(self, "db"):
                self.db.close()
            self.lock.close()
            raise

    def close(self):
        self.db.close()
        self.lock.close()

    def query(self, sql, args=()):
        with self.mutex:
            return self.db.execute(sql, args).fetchall()

    def audit(self, event, msg="", state="", **fields):
        # section 4.6: fixed fields only. A caller may add a schema constant
        # (request_id, outcome, data_class, from_agent), never a body.
        entry = {"ts": self.now(), "event": event, "id": msg[:8], "state": state}
        for key in ("data_class", "request_id", "operation", "approval_id",
                    "approval_status", "outcome", "reason", "kind", "from_agent",
                    "guard_rule", "msg_id", "from", "carrier", "carrier_value",
                    "close_meaning", "parent_msg_id"):
            if key in fields and fields[key] not in (None, ""):
                entry[key] = fields[key]
        with self.mutex:
            path = self.c["state"] / "audit.jsonl"
            if path.exists() and path.stat().st_size >= 10_000_000:
                for index in (3, 2, 1):
                    previous = path if index == 1 else path.with_suffix(".jsonl." + str(index - 1))
                    if previous.exists():
                        previous.replace(path.with_suffix(".jsonl." + str(index)))
            with path.open("a", encoding="ascii") as output:
                output.write(json.dumps(entry) + "\n")
                output.flush()
                os.fsync(output.fileno())

    def alert(self, reason, msg="", **fields):
        self.last_error = reason
        name = ALERT_NAMES.get(reason, reason)
        try:
            atomic(self.c["A2A_ALERT_FILE"], {"ts": self.now(), "reason": name})
        finally:
            # The fields are what makes an alert readable on its own: the
            # `receipt autoclose` alert repeats close_meaning so a reader is not
            # left with `done` (design 3.6.6). The reason belongs in the reason
            # field, where a reader looks for it.
            self.audit("critical", msg, reason=name, **fields)

    def change(self, row, state, **fields):
        fields.update(state=state, changed=self.now())
        assignment = ", ".join(key + "=?" for key in fields)
        with self.mutex:
            self.db.execute("BEGIN")
            try:
                self.db.execute("UPDATE messages SET " + assignment + " WHERE id=?",
                                (*fields.values(), row["id"]))
                self.audit("transition", row["id"], state)
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
            return self.query("SELECT * FROM messages WHERE id=?", (row["id"],))[0]

    def members(self):
        try:
            return roster(self.c["A2A_ROSTER_PATH"], self.c["ROSTER_MAX_AGE"], self.now())
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            self.alert("roster unavailable")
            raise RuntimeError("roster unavailable") from None

    def identity(self):
        result = self.io.api("whoami")
        if result.get("scope") != self.c["A2A_SCOPE"] or result.get("kind") != "agent":
            self.alert("identity mismatch")
            raise RuntimeError("identity mismatch")

    def check_job(self):
        if self.now() - self.job_checked < self.c["CRON_CHECK_INTERVAL"]:
            return
        try:
            enabled = self.io.job_enabled()
        except (OSError, ValueError, TypeError, KeyError):
            enabled = True
        if enabled:
            self.alert("cron enabled")
            raise RuntimeError("cron enabled")
        self.job_checked = self.now()

    def startup(self):
        self.check_job()
        self.identity()
        self.members()
        # One alert per process for an unrecognised mode, naming the class and
        # never the value (design 3.6.7), then the node map. A map the loader
        # refuses is empty and alerts once: nothing closes until an operator
        # fixes the file, which is the fail-closed answer, not a start-up
        # failure.
        if self.c["RECEIPT_MODE_REFUSAL"]:
            self.once("receipt mode", "receipt mode",
                      "A2A_RECEIPT_AUTOCLOSE is %s: D2 is off" % self.c["RECEIPT_MODE_REFUSAL"])
        self.reload_nodes()

    def once(self, key, reason, msg=""):
        """Alert at most once per process for key. The journal is not involved:
        this is about the running process's own configuration."""
        if key in self.noticed:
            return
        self.noticed.add(key)
        self.alert(reason, msg)

    def reload_nodes(self):
        try:
            self.nodes = agent_nodes(self.c["A2A_AGENT_NODES"])
        except (OSError, ValueError, TypeError):
            # The exception text may quote the file; the alert does not.
            self.nodes = {}
            self.once("agent nodes", "receipt agent nodes",
                      "A2A_AGENT_NODES was refused; D2 closes nothing")

    def scan(self, text):
        """Classify inbound text with the memory CLI's scanner.

        0 clean, 3 secret shape, 4 pure acknowledgement, 2 unevaluable. A
        missing helper, a timeout and any unexpected code are all 2: an
        unavailable scanner must not read as permission to answer.
        """
        rc, detail = self.io.mem("scan", "--text-file", "-", text=text)
        if rc not in (0, 2, 3, 4):
            rc = 2
        return rc, detail

    COLUMNS = ("id,state,sender,peer,thread,body,claim,admitted,reason,created,"
               "first_seen,changed,l3,l3_kind,request_id,l3_outcome,prompt,"
               "autoclose,carrier,carrier_value,close_meaning,parent_msg_id,"
               "guard_rule,reserved_at,last_attempt_at,audited,slot_released")

    def _values(self, item, state, body="", reason="", admitted=0, claim=None,
                l3=0, l3_kind=None, request_id=None, l3_outcome=None, prompt=None,
                autoclose=0, carrier=None, carrier_value=None, close_meaning=None,
                parent_msg_id=None, guard_rule=None):
        msg = item["msg_id"]
        sender = item.get("from_agent", "").strip(ASCII_SPACE)
        now = self.now()
        return (msg, state, sender, item.get("from", ""),
                item.get("thread_id") or item.get("in_reply_to") or msg,
                body, claim, int(admitted), reason,
                item.get("available_at", now), now, now,
                int(l3), l3_kind, request_id, l3_outcome, prompt,
                int(autoclose), carrier, carrier_value, close_meaning, parent_msg_id,
                guard_rule, now if autoclose else None, None, 0, 0)

    def _insert_sql(self, values):
        """The row write itself. The caller owns the transaction, because the
        D2 decision writes the row, its parent slot and its budget reservation
        as one statement set (design 3.6.2 step 6)."""
        self.db.execute("INSERT INTO messages (" + self.COLUMNS + ") VALUES ("
                        + ",".join("?" * 27) + ")", values)

    def _insert(self, item, state, body="", reason="", admitted=0, claim=None,
                l3=0, l3_kind=None, request_id=None, l3_outcome=None, prompt=None,
                autoclose=0, carrier=None, carrier_value=None, close_meaning=None,
                parent_msg_id=None, guard_rule=None):
        values = self._values(item, state, body=body, reason=reason, admitted=admitted,
                              claim=claim, l3=l3, l3_kind=l3_kind, request_id=request_id,
                              l3_outcome=l3_outcome, prompt=prompt, autoclose=autoclose,
                              carrier=carrier, carrier_value=carrier_value,
                              close_meaning=close_meaning, parent_msg_id=parent_msg_id,
                              guard_rule=guard_rule)
        with self.mutex:
            with self.db:
                self._insert_sql(values)
                self.audit("transition", item["msg_id"], state)

    def refuse(self, item, reason, text="", l3=False, event=None, alert=False):
        """Refuse a human message before any journal write.

        The scan and the L3 shape check run before the journal insert, so a
        refusal leaves no responder row (design section 4.5). The completion is
        still terminal on the wire: the daemon sees ack then rejected.

        On an L3 row the wire text is empty (or a fixed reason code); `reason`
        stays in the alert and the audit. A 422 from the daemon means the row is
        still TAKEN, so the completion is retried once with empty text, which
        every rejected completion may carry.
        """
        msg = item["msg_id"]
        claim = str(uuid.uuid4())
        result = self.io.api("ack", "--claim-id", claim, msg)
        if result.get("status") == 200:
            wire = completion_text("rejected", text, l3)
            result = self.io.api("complete", "--claim-id", claim, "--outcome", "rejected",
                                 "--text", wire, msg)
            if result.get("status") == 422:
                result = self.io.api("complete", "--claim-id", claim, "--outcome", "rejected",
                                     "--text", "", msg)
            if result.get("status") != 200 and result.get("code") != "ALREADY_COMPLETED":
                self.alert("scan refusal complete failed", msg)
        else:
            self.alert("scan refusal ack failed", msg)
        if event:
            self.audit(event, msg, reason=reason)
        if alert:
            self.alert(reason, msg)

    def _park(self, item, reason, event=None, alert=True, audit_reason=None):
        """A non-human row that the ladder never closes (D2 owns the ladder)."""
        self._insert(item, "PARKED", body="", reason=reason)
        if event:
            self.audit(event, item["msg_id"], reason=audit_reason or "")
        if alert:
            self.alert(reason, item["msg_id"])

    def _ladder_park(self, item, reason, event=None):
        """A row the ladder refused before it ever owned a parent slot.

        `autoclose=0` is the column default and it is the point: a row parked
        *instead of* the decision owns no slot, so a rate-limit refusal or a
        carrier that is not recognised cannot dead-end a parent (design 3.6.2
        step 6).
        """
        self._insert(item, "PARKED", body="", reason=reason, autoclose=0)
        if event:
            self.audit(event, item["msg_id"], reason=reason)
        self.alert(reason, item["msg_id"])
        rows = self.query("SELECT * FROM messages WHERE id=?", (item["msg_id"],))
        return rows[0] if rows else None

    def _hold_park(self, row, expect, reason):
        """Park a row that already owns its parent slot. It keeps the slot.

        A park never releases: the slot is the row's own index entry, and this
        is a state change on that row (design 3.6.2 step 6).
        """
        new = self.cas(row, expect, "PARKED", reason=reason)
        if new is None:
            return None
        self.audit("receipt_parked", new["id"], reason=reason,
                   close_meaning=new["close_meaning"], parent_msg_id=new["parent_msg_id"])
        self.alert(reason, new["id"])
        return new

    def cas(self, row, expect, state, **fields):
        """Compare-and-swap on the row's state.

        Every D2 transition goes through here: a late result cannot overwrite a
        decision already made (design 3.6.3), and a swap that finds a different
        state reports None rather than guessing.
        """
        fields.update(state=state, changed=self.now())
        assignment = ", ".join(key + "=?" for key in fields)
        with self.mutex:
            cursor = self.db.execute(
                "UPDATE messages SET " + assignment + " WHERE id=? AND state=?",
                (*fields.values(), row["id"], expect))
            self.db.commit()
            if cursor.rowcount != 1:
                return None
            self.audit("transition", row["id"], state)
            return self.query("SELECT * FROM messages WHERE id=?", (row["id"],))[0]

    # -- the ladder ---------------------------------------------------------

    def autoclose(self, item, marker=None):
        """Steps 1-9 for one non-human row.

        The person branch has already excluded human senders, so step 1 is only
        ever evaluated for a row the resolver called non-human and does not
        restate the human case (design 3.6.4).
        """
        outcome = self.ladder(item, marker)
        if outcome["reason"]:
            return self._ladder_park(item, outcome["reason"])
        row = self.decide(item, outcome)
        if row is None or row["state"] != "ACKING":
            # decide() parked the row: the slot or the budget refused it.
            return row
        return self.close_live(row)

    def ladder(self, item, marker=None, recovery=False):
        """Classify one candidate. Returns a dict with either `reason` or the
        pieces a close needs.

        Steps run in order and the first refusal decides. Only step 9 closes.
        On recovery a policy input that fails is reported as
        `receipt_autoclose_policy`, because the decision was made under a wider
        policy and the rollback path is narrowing (design 3.6.7).
        """
        def refuse(reason, wait=False):
            if recovery and reason in ("non-human sender", "receipt_sender_unverified",
                                       "receipt_carrier_not_granted"):
                reason = "receipt_autoclose_policy"
            return {"reason": reason, "wait": wait}

        mode = self.c["RECEIPT_MODE"]
        if mode == "off":
            return refuse("receipt_autoclose_off" if recovery else "non-human sender")
        # Step 1: vetoes. A field of the wrong type is never "not an attachment".
        kind = item.get("kind")
        if not isinstance(kind, str):
            return refuse("non-human sender")
        blobs = item.get("blobs")
        if blobs is None:
            blobs = []
        if not isinstance(blobs, list):
            return refuse("non-human sender")
        content_type = item.get("content_type")
        if content_type is None:
            content_type = ""
        if not isinstance(content_type, str):
            return refuse("non-human sender")
        text = item.get("text")
        if text is None:
            text = ""
        if not isinstance(text, str):
            text = None
        if kind != "msg.text" or blobs:
            return refuse("non-human sender")
        if marker in ("ref", "outcome"):
            return refuse("non-human sender")
        # Step 2: the carrier, as a tagged variant.
        if content_type == MARKER_TYPE:
            carrier, carrier_value = "marker", ""
        elif (mode == "marker+literal" and content_type == ""
              and text in LITERAL_BODIES):
            carrier, carrier_value = "literal", text
        else:
            return refuse("non-human sender")
        # Step 3: identity, both checks required.
        sender = item.get("from_agent", "").strip(ASCII_SPACE) if isinstance(
            item.get("from_agent"), str) else ""
        node = item.get("from")
        if not isinstance(node, str) or not node:
            return refuse("receipt_sender_unverified")
        entry = self.nodes.get(node)
        if not isinstance(sender, str) or not sender:
            return refuse("receipt_sender_unverified")
        if sender != "operator" and sender not in self.humans_of_agents():
            return refuse("receipt_sender_unverified")
        if entry is None or sender not in entry["agents"]:
            return refuse("receipt_sender_unverified")
        # Step 3b: the literal arm is a separate, per-pair grant.
        if carrier == "literal" and sender not in entry["literal"]:
            return refuse("receipt_carrier_not_granted")
        # Step 4: the body, byte for byte, before any strip or truncation.
        if carrier == "marker":
            if text != MARKER_BODY:
                return refuse("receipt_shape_invalid")
        elif text not in LITERAL_BODIES:
            return refuse("receipt_shape_invalid")
        # Step 5: the link, with affirmative class evidence.
        parent = item.get("in_reply_to")
        if not isinstance(parent, str) or not MSG_ID_RE.match(parent):
            return refuse("receipt_link_unverified")
        status, parent_row = self.parent_row(parent)
        if status == "absent":
            # The status call answered and the id is not in our outbox: that is
            # a fact about the parent, not a read failure, so it parks.
            return refuse("receipt_link_unverified")
        if status == "unreadable":
            # No answer is not an answer: the row waits when it holds a slot,
            # and the decision path parks it because nothing is owed yet.
            return refuse("receipt_link_unverified", wait=True)
        reason = self.parent_verdict(parent_row, node)
        if reason:
            return refuse(reason)
        # Step 7 runs before the transaction: a guard failure is the more
        # informative fact, so a duplicate carrier whose guard also fails
        # reports the guard reason (design 3.6.2).
        guard_reason, guard_rule, unusable = self.guard_notice(item["msg_id"])
        if guard_reason:
            return refuse(guard_reason, wait=unusable)
        return {"reason": "", "carrier": carrier, "carrier_value": carrier_value,
                "parent": parent, "guard_rule": guard_rule, "sender": sender}

    def humans_of_agents(self):
        """The roster's agent set, read once per decision.

        The same reading of the roster the responder already makes; a name in
        both raw lists resolves to agent there and here (design 3.6.2 step 3).
        """
        try:
            return self.members()[1]
        except RuntimeError:
            return set()

    def parent_row(self, parent):
        """The outbox read that proves this peer holds a message we sent.

        Three answers, and they are not the same fact: a row, a definite
        absence (the daemon answered and the id is not there), and an
        unreadable read. Only absence is a statement about the parent; a read
        that failed is a statement about the read (design 3.6.7).
        """
        result = self.io.api("status", parent)
        if result.get("status") != 200:
            return "unreadable", None
        rows = result.get("rows")
        if not isinstance(rows, list):
            return "unreadable", None
        if not rows:
            return "absent", None
        if len(rows) != 1 or not isinstance(rows[0], dict):
            return "unreadable", None
        return "ok", rows[0]

    def parent_verdict(self, row, peer):
        """The five conditions of step 5, as a refusal reason or "".

        Written as an allow-list over the three states that are the daemon's own
        delivery progression for a message we sent: a deny-list would admit a
        state nobody invented.
        """
        kind = row.get("kind")
        if not isinstance(kind, str) or kind == "receipt":
            return "receipt_link_unverified"
        if row.get("peer") != peer:
            return "receipt_link_unverified"
        content_type = row.get("content_type")
        known = row.get("content_type_known")
        if not isinstance(content_type, str) or not isinstance(known, bool):
            return "receipt_link_unverified"
        if not known:
            return "receipt_l3_parent"
        if l3doc.stored_is_l3(content_type):
            return "receipt_l3_parent"
        state = row.get("state")
        if not isinstance(state, str) or state not in PARENT_STATES:
            return "receipt_link_unverified"
        return ""

    def guard_notice(self, msg):
        """Step 7: the guard's verdict on this message as a notification.

        The licence is a DENY with rule R2 or R5. Everything else parks, and an
        unusable answer is critical: the guard's contract is closed, so a
        document this parser does not recognise is a refusal to decide, not a
        permission to close.
        """
        try:
            rc, output = self.io.mem("guard", "--data-dir", self.c["A2A_DATA_DIR"],
                                     "--msg-id", msg, "--max-turn", str(self.c["MAX_TURN"]),
                                     "--json")
        except (OSError, ValueError):
            rc, output = 2, ""
        if rc not in (0, 3):
            # A helper that is missing, restarting or timed out did not answer
            # the question; the row waits rather than claiming the guard said no.
            self.alert("receipt guard unevaluable", msg)
            return "receipt_guard_unevaluable", "", True
        try:
            verdict, rule = parse_guard(output)
        except ValueError:
            self.alert("receipt guard unevaluable", msg)
            return "receipt_guard_unevaluable", "", True
        if rc == 3 and verdict == "deny":
            if rule in ("R2", "R5"):
                return "", rule, False
            return "receipt_guard_rule", rule, False
        if rc == 0 and verdict == "allow":
            return "receipt_guard_allow", rule, False
        # exit 0 with DENY or exit 3 with ALLOW: a verdict that disagrees with
        # its exit code is not evidence that the guard answered.
        self.alert("receipt guard unevaluable", msg)
        return "receipt_guard_unevaluable", rule, True

    # -- steps 6, 8 and 9 ---------------------------------------------------

    def reserved(self, peer, msg_id):
        """Reserved closes for one peer inside the budget window.

        A reconciling row counts while it is open because its ack may already
        have landed and it may still complete; a completed row counts only for
        its own hour (design 3.6.2 step 8).
        """
        since = self.now() - self.c["RECEIPT_WINDOW"]
        rows = self.query("""SELECT count(DISTINCT parent_msg_id) FROM messages
            WHERE autoclose=1 AND peer=? AND id<>? AND parent_msg_id IS NOT NULL
              AND (state IN ('ACKING','ACKED','COMPLETING','RECONCILING')
                   OR (state='COMPLETED' AND reserved_at>=?))""", (peer, msg_id, since))
        return int(rows[0][0])

    def decide(self, item, outcome):
        """One transaction: the ACKING decision, its parent slot, the budget
        reservation and the audit intent.

        The parent index conflict is decided first (the cheaper and more
        specific refusal), then the budget. Both refusals write `autoclose=0`,
        so neither takes a slot.
        """
        claim = str(uuid.uuid4())
        values = self._values(item, "ACKING", reason=CLOSE_TEXT, admitted=0, claim=claim,
                              autoclose=1, carrier=outcome["carrier"],
                              carrier_value=outcome["carrier_value"],
                              close_meaning=CLOSE_MEANING,
                              parent_msg_id=outcome["parent"],
                              guard_rule=outcome["guard_rule"])
        peer = item.get("from", "")
        fields = {"msg_id": item["msg_id"], "from": peer, "from_agent": outcome["sender"],
                  "kind": "msg.text", "carrier": outcome["carrier"],
                  "carrier_value": outcome["carrier_value"],
                  "close_meaning": CLOSE_MEANING, "parent_msg_id": outcome["parent"],
                  "guard_rule": outcome["guard_rule"]}
        with self.mutex:
            try:
                self.db.execute("BEGIN IMMEDIATE")
            except sqlite3.Error:
                return self._ladder_park(item, "receipt_classify_error")
            try:
                try:
                    self._insert_sql(values)
                except sqlite3.IntegrityError as exc:
                    self.db.rollback()
                    if "messages.id" in str(exc):
                        # Not the parent slot: the row is already here.
                        return self._ladder_park(item, "receipt_classify_error")
                    return self._slot_refusal(item, outcome["parent"])
                if self.reserved(peer, item["msg_id"]) >= self.c["RECEIPT_BUDGET"]:
                    self.db.rollback()
                    return self._ladder_park(item, "receipt_budget")
                self.db.execute("INSERT OR REPLACE INTO audit_intent "
                                "(msg_id,event,fields,exported,created) VALUES (?,?,?,0,?)",
                                (item["msg_id"], "receipt_autoclose",
                                 json.dumps(fields, sort_keys=True), self.now()))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        self.audit("transition", item["msg_id"], "ACKING")
        return self.query("SELECT * FROM messages WHERE id=?", (item["msg_id"],))[0]

    def _slot_refusal(self, item, parent):
        """A second carrier: name what holds the parent, never guess."""
        holders = self.query("""SELECT state FROM messages
            WHERE parent_msg_id=? AND autoclose=1 AND slot_released=0""", (parent,))
        state = holders[0]["state"] if len(holders) == 1 else "PARKED"
        reason = "receipt_duplicate_parent" if state == "COMPLETED" else "receipt_parent_held"
        return self._ladder_park(item, reason)

    def close_live(self, row):
        """Step 9, from wherever the row is: ack, then complete, all by CAS."""
        expect = row["state"]
        if expect in ("ACKED", "COMPLETING"):
            return self.complete_close(row)
        if expect == "COMPLETED":
            return row
        result = self.io.api("ack", "--claim-id", row["claim"], row["id"])
        status, code = result["status"], result.get("code")
        if status == 200:
            new = self.cas(row, expect, "ACKED", ack=self.now(),
                           last_attempt_at=self.now(), failures=0, retry_at=0)
            if new is None:
                return None
            return self.complete_close(new)
        if code == "CONFLICT":
            # The daemon reports a foreign claim, a completed row and a dead row
            # all as CONFLICT, and returns no claim id on the refusal. Only a
            # positively foreign claim may park; every other reading waits.
            inbox_state, item = self.inbox_row(row["id"])
            if inbox_state == "found" and isinstance(item, dict):
                if item.get("state") == "TAKEN" and self.claim_probe(row) == "foreign":
                    return self._hold_park(row, expect, "receipt_claim_conflict")
                if item.get("state") == "COMPLETED":
                    # The completion exists; its answer decides whether it is
                    # ours (design 3.6.3, live calls).
                    return self.complete_close(row)
            return self.reconcile(row, expect, "receipt reconcile")
        if status in (404, 410) or code in ("EXPIRED", "NOT_TAKEN"):
            return self.reconcile(row, expect, "receipt reconcile")
        # 5xx, a timeout, a connection error, or a 4xx this table does not name:
        # the evidence that failed is the daemon's answer, not the message, so
        # the row waits instead of dead-ending its parent behind a slot.
        return self.reconcile(row, expect, "receipt reconcile")

    def complete_close(self, row):
        expect = row["state"]
        if expect == "ACKING":
            acked = self.cas(row, "ACKING", "ACKED", ack=self.now(),
                             last_attempt_at=self.now())
            if acked is None:
                return None
            row = acked
        # The completion is decided here, with the row: `done` is the protocol's
        # only non-failed code, and the meaning is carried beside it (design
        # 3.6.2). Every later path preserves the row's own value.
        new = self.cas(row, row["state"], "COMPLETING", last_attempt_at=self.now(),
                       outcome="done", reason=CLOSE_TEXT)
        if new is None:
            return None
        result = self.io.api("complete", "--claim-id", new["claim"], "--outcome", "done",
                             "--text", CLOSE_TEXT, new["id"])
        status, code = result["status"], result.get("code")
        if status == 200:
            return self.mark_completed(new)
        if code == "ALREADY_COMPLETED" and self.already_done(result):
            return self.mark_completed(new)
        return self.reconcile(new, "COMPLETING", "receipt reconcile", outcome=None)

    def already_done(self, result):
        """Whether the existing completion is ours and says `done`.

        The daemon answers ALREADY_COMPLETED only to the claim holder, so
        ownership is proven by the call itself. The outcome is read from the
        body when the daemon reports it and from its fixed sentence otherwise;
        anything unrecognised is not `done`, and the row waits.
        """
        outcome = result.get("outcome")
        if isinstance(outcome, str):
            return outcome == "done"
        message = result.get("message")
        if isinstance(message, str):
            found = ALREADY_RE.match(message)
            return bool(found) and found.group(1) == "done"
        # The real CLI prints only {"status":409,"code":"ALREADY_COMPLETED"}
        # with no message or outcome.  The daemon answers this code only to
        # the holder of the row's claim, and D2 always completes with `done`,
        # so the code itself is sufficient evidence here.  The text branch
        # above remains for older daemons that include their sentence.
        return result.get("code") == "ALREADY_COMPLETED"

    def mark_completed(self, row):
        done = self.cas(row, "COMPLETING", "COMPLETED", last_attempt_at=self.now())
        if done is None:
            return None
        self.export(done)
        self.alert("receipt autoclose", done["id"], close_meaning=done["close_meaning"],
                   parent_msg_id=done["parent_msg_id"], carrier=done["carrier"])
        return done

    def export(self, row):
        """The event, durably, then the flag: one logical event per closed
        message, re-exported until it exists."""
        self.audit("receipt_autoclose", row["id"], state="COMPLETED",
                   msg_id=row["id"], **{"from": row["peer"]},
                   from_agent=row["sender"], kind="msg.text", carrier=row["carrier"],
                   carrier_value=row["carrier_value"] or "",
                   close_meaning=row["close_meaning"],
                   parent_msg_id=row["parent_msg_id"], guard_rule=row["guard_rule"])
        with self.mutex, self.db:
            self.db.execute("UPDATE audit_intent SET exported=1 WHERE msg_id=?", (row["id"],))
            self.db.execute("UPDATE messages SET audited=1 WHERE id=?", (row["id"],))

    # -- recovery ----------------------------------------------------------

    def reconcile(self, row, expect, alert_reason, **fields):
        new = self.cas(row, expect, "RECONCILING", last_attempt_at=self.now(), **fields)
        if new is not None:
            self.alert(alert_reason, new["id"], close_meaning=new["close_meaning"])
        return new

    def inbox_row(self, msg):
        """(status, row): the inbox read recovery combines with the claim probe."""
        result = self.io.api("inbox", "--wait", "1ms", "--all")
        if result.get("status") != 200:
            return "unavailable", None
        rows = result.get("rows")
        if not isinstance(rows, list):
            return "unavailable", None
        for row in rows:
            if isinstance(row, dict) and row.get("msg_id") == msg:
                return "found", row
        return "absent", None

    def claim_probe(self, row):
        result = self.io.api("ack", "--claim-id", row["claim"], row["id"], "--claim-only")
        if result["status"] == 200:
            return "ours"
        if result.get("code") == "CONFLICT":
            return "foreign"
        return "unreadable"

    def carrier_item(self, row):
        """The row's own constants, reconstructed.

        The bytes the scan and the shape check see on recovery come from the
        journal, not from the inbox: a narrow restart must be able to refuse a
        decision, but it must not be able to re-read a body the sender could
        have changed (design 3.6.7).
        """
        marker = row["carrier"] == "marker"
        return {"msg_id": row["id"], "from": row["peer"], "from_agent": row["sender"],
                "kind": "msg.text",
                "content_type": MARKER_TYPE if marker else "",
                "text": MARKER_BODY if marker else (row["carrier_value"] or ""),
                "in_reply_to": row["parent_msg_id"]}

    def recover(self, row):
        """The recovery table of design 3.6.3, for one row past the age gate."""
        state = row["state"]
        if state in ("COMPLETED", "PARKED", "DISMISSED", "QUARANTINED", "STUCK"):
            return None
        since = row["last_attempt_at"] or row["reserved_at"] or row["created"]
        if self.now() - since < self.c["AGE_GATE"]:
            return None
        status, item = self.inbox_row(row["id"])
        if status != "found":
            return self.reconcile(row, state, "receipt reconcile")
        inbox_state = item.get("state")
        if inbox_state == "AVAILABLE":
            # The decision was made under a wider policy; re-run the ladder over
            # the journal's own constants before anything is acked.
            candidate = self.carrier_item(row)
            scan_rc, _ = self.scan(candidate["text"])
            if scan_rc == 3:
                return self._hold_park(row, state, "scan_refused")
            if scan_rc == 2:
                return self.reconcile(row, state, "receipt reconcile")
            outcome = self.ladder(candidate, recovery=True)
            if outcome["reason"]:
                if outcome.get("wait"):
                    return self.reconcile(row, state, "receipt reconcile")
                return self._hold_park(row, state, outcome["reason"])
            return self.close_live(row)
        if inbox_state == "TAKEN":
            probe = self.claim_probe(row)
            if probe == "ours":
                return self.complete_close(row)
            if probe == "foreign":
                return self._hold_park(row, state, "receipt_claim_conflict")
            return self.reconcile(row, state, "receipt reconcile")
        if inbox_state == "COMPLETED":
            return self.complete_close(row)
        if inbox_state in ("EXPIRED", "CANCELLED"):
            return self.reconcile(row, state, "receipt reconcile")
        if not isinstance(inbox_state, str):
            return self.reconcile(row, state, "receipt reconcile")
        return self.reconcile(row, state, "receipt reconcile")

    def reversal(self, row):
        """A park is not the last word on a row whose ack landed late.

        Runs only while the slot is unreleased: a release is a decision taken
        with a fresh read in hand, and a margin re-read is not a stronger fact
        (design 3.6.3).
        """
        if row["slot_released"]:
            self.audit("receipt_late_ack_refused", row["id"],
                       reason="slot released", close_meaning=row["close_meaning"])
            return None
        since = row["reserved_at"] or row["created"]
        if self.now() - since < self.c["AGE_GATE"]:
            return None
        status, item = self.inbox_row(row["id"])
        if status != "found" or item.get("state") != "TAKEN":
            return None
        if self.claim_probe(row) != "ours":
            return None
        new = self.cas(row, "PARKED", "ACKED", ack=self.now(),
                       last_attempt_at=self.now())
        if new is None:
            return None
        self.audit("receipt_late_ack_reversal", new["id"], reason="ack landed late",
                   close_meaning=new["close_meaning"], parent_msg_id=new["parent_msg_id"])
        return self.complete_close(new)

    # -- operator verbs ----------------------------------------------------

    LADDER_REASONS = frozenset({
        "non-human sender", "receipt_sender_unverified", "receipt_carrier_not_granted",
        "receipt_shape_invalid", "receipt_link_unverified", "receipt_l3_parent",
        "receipt_duplicate_parent", "receipt_parent_held", "receipt_guard_allow",
        "receipt_guard_rule", "receipt_guard_unevaluable", "receipt_budget",
        "receipt_claim_conflict", "receipt_classify_error", "receipt_autoclose_off",
        "receipt_autoclose_policy", "receipt_park_manual", "scan_refused",
        "scan_unevaluable",
    })

    def park_manual(self, msg, reason):
        """`reconcile --park`: settle a row that will never resolve.

        It does not free the parent slot, so parking an ambiguous close cannot
        open the parent to a second carrier (design 3.6.3).
        """
        if reason not in self.LADDER_REASONS:
            raise ValueError("unknown reason")
        rows = self.query("SELECT * FROM messages WHERE id=?", (msg,))
        if len(rows) != 1 or not rows[0]["autoclose"]:
            raise ValueError("not a D2 close row")
        row = rows[0]
        if row["state"] != "RECONCILING":
            raise ValueError("only a RECONCILING row can be parked")
        new = self.cas(row, "RECONCILING", "PARKED", reason=reason)
        if new is None:
            raise ValueError("row moved")
        self.audit("receipt_park_manual", msg, reason=reason,
                   close_meaning=new["close_meaning"], parent_msg_id=new["parent_msg_id"])
        return {"msg_id": msg, "state": new["state"], "reason": reason,
                "slot": "held"}

    def release_parent(self, parent, reason, evidence):
        """`reconcile --release-parent`: the one release, and it is human.

        The operator is asserting that the ack did not land, and that assertion
        is only as good as the fresh read behind it, so a read is required. The
        slot flag and the audit event are one statement, and the holder becomes
        terminal: a late acknowledgement that would have reversed the park is
        refused from then on (design 3.6.2 step 6).
        """
        if reason not in self.LADDER_REASONS:
            raise ValueError("unknown reason")
        if not isinstance(evidence, str) or not evidence.strip():
            raise ValueError("a fresh inbox read is required")
        rows = self.query("""SELECT * FROM messages
            WHERE parent_msg_id=? AND autoclose=1 AND slot_released=0""", (parent,))
        if len(rows) != 1:
            raise ValueError("want exactly one holder for that parent")
        row = rows[0]
        if row["state"] != "PARKED":
            raise ValueError("only a PARKED holder can be released")
        with self.mutex, self.db:
            # The row stays PARKED: a release is a statement about the slot, not
            # a new outcome for the receipt, and keeping the row where it is lets
            # the reversal pass see the released slot and record its refusal
            # instead of silently dropping a late acknowledgement.
            self.db.execute("UPDATE messages SET slot_released=1, changed=?, reason=? "
                            "WHERE id=?", (self.now(), reason, row["id"]))
            self.audit("receipt_release_parent", row["id"], reason=reason,
                       parent_msg_id=parent, close_meaning=row["close_meaning"])
        return {"parent_msg_id": parent, "holder": row["id"], "state": "PARKED",
                "slot_released": 1}

    # -- the watch ---------------------------------------------------------

    def receipt_events(self):
        """Logical `receipt_autoclose` events, one per msg_id."""
        return receipt_events(self.c["state"])

    def verify_receipts(self, since=None):
        """The local half of the audit check, as code the bench can run."""
        return verify_receipts(self.c, self.now(), since)

    def notice(self, key, reason, msg=""):
        """Fire an alert at most once per cadence window (six hours)."""
        rows = self.query("SELECT at FROM notices WHERE key=?", (key,))
        if rows and self.now() - rows[0]["at"] < 6 * 3600:
            return
        with self.mutex, self.db:
            self.db.execute("INSERT OR REPLACE INTO notices (key, at) VALUES (?,?)",
                            (key, self.now()))
        self.alert(reason, msg)

    def receipt_watch(self):
        """Overdue and parent-held alerts, and the prune that retention allows."""
        now = self.now()
        held = self.query("""SELECT * FROM messages WHERE autoclose=1 AND slot_released=0
            AND state IN ('PARKED','ACKING','ACKED','COMPLETING')""")
        for row in held:
            if now - (row["reserved_at"] or row["created"]) > 3600:
                self.notice("held:" + row["id"], "receipt parent held", row["id"])
        for row in self.query("""SELECT * FROM messages WHERE autoclose=1
                AND state='RECONCILING'"""):
            age = now - (row["reserved_at"] or row["created"])
            if age > self.c["RETENTION"]:
                self.notice("overdue:" + row["id"], "receipt reconcile overdue", row["id"])
        # Retention never opens an unresolved slot: only a COMPLETED holder (an
        # event exists) or a released holder (a human decided) may be pruned.
        horizon = now - self.c["RETENTION"]
        for row in self.query("""SELECT * FROM messages WHERE autoclose=1
                AND (state='COMPLETED' OR slot_released=1)
                AND coalesce(reserved_at, created) <= ?""", (horizon,)):
            with self.mutex, self.db:
                self.db.execute("DELETE FROM messages WHERE id=?", (row["id"],))

    def reexport(self):
        """One logical event per closed message: re-export until it exists.

        The flag is not the authority. A crash can lose the append after the
        flag was set, so a COMPLETED row with no logical event is exported again
        even when it says `audited=1` (design 3.6.3, the lost-append window).
        Repeating a raw line is harmless: the reader de-duplicates by `msg_id`.
        """
        events = self.receipt_events()
        for row in self.query("""SELECT * FROM messages WHERE autoclose=1
                AND state='COMPLETED'"""):
            if row["id"] not in events:
                self.export(row)

    def dismiss(self, msg, reason):
        """Settle one row by hand, leaving the peer row where it is."""
        rows = self.query("SELECT * FROM messages WHERE id=?", (msg,))
        if len(rows) != 1:
            raise ValueError("no such row")
        self.change(rows[0], "DISMISSED", reason=reason)

    def l3_prompt(self, reference):
        """Prompt from reference fields only: no history, no body, no handle."""
        return ("SYSTEM: %s\nL3 REFERENCE FIELDS ONLY (no thread, no body):\n"
                "request_id: %s\noperation: %s\npurpose: %s\n"
                "approval_id: %s\napproval_status: %s\n"
                % (POLICY, reference["request_id"], reference["operation"],
                   reference["purpose"], reference["approval"]["id"],
                   reference["approval"]["status"]))

    def receive(self, item, members):
        if self.stop.is_set():
            return
        if item.get("to_agent", "") not in ("", self.c["agent"]):
            return
        msg = item["msg_id"]
        existing = self.query("SELECT state,reason FROM messages WHERE id=?", (msg,))
        if existing:
            with self.mutex:
                if existing[0]["state"] == "FAILED" and existing[0]["reason"] == "ack expired":
                    with self.db:
                        self.db.execute("DELETE FROM messages WHERE id=?", (msg,))
                else:
                    return
        sender = item.get("from_agent", "").strip(ASCII_SPACE)
        humans, agents = members[0], members[1]
        person = bool(humans) and sender in humans
        # ARCH-346 option A (2026-12-08): a roster agent is answered too. Its
        # authorship comes from the signed bearer the daemon resolved, never from
        # a caller flag and never from a borrowed human token. Loop safety is the
        # per-msg_id answer record, the thread turn cap and the fact that the
        # responder never initiates; being an agent is not itself a refusal.
        agent_peer = bool(agents) and sender in agents and sender not in humans
        answering = person or agent_peer
        kind = item.get("kind")
        wanted = kind in ("text", "msg.text")
        text = item.get("text", "") or ""
        l3_row = l3doc.stored_is_l3(item.get("content_type"))

        # The scan runs for every message, before any write. 3 outranks 4.
        scan_rc, _ = self.scan(text)

        # Classify the marker before deciding: a variant is a shape error, and
        # a body that the daemon redacted is not a document we will validate.
        # A content type that is not even a string is not an L3 variant; on a
        # non-human row D2's step 1 owns it (design 3.6.2), so it is left to
        # the ladder rather than turned into an S7 shape refusal.
        marker = None
        marker_error = None
        try:
            if not isinstance(item.get("content_type"), str):
                marker = None
            else:
                marker = l3doc.marker_of(item.get("content_type", ""))
            if item.get("redacted"):
                raise l3doc.L3Error(l3doc.REASON_BAD_FIELD, "redacted")
        except l3doc.L3Error as exc:
            marker_error = exc

        reference = None
        receipt = None
        if marker_error is None and marker == "ref" and not item.get("blobs"):
            try:
                reference, _ = l3doc.validate_reference(text, self.c["L3_PURPOSES"])
            except l3doc.L3Error as exc:
                marker_error = exc
        elif marker_error is None and marker == "outcome":
            try:
                receipt, _ = l3doc.validate_outcome(text)
            except l3doc.L3Error as exc:
                marker_error = exc

        # Senders outside the roster's principal list never reach the answerer:
        # an unknown author has no proven identity to answer. Scan refusals park
        # with an empty body, and a valid L3 outcome (a receipt, not mail) parks
        # for D2 to close. A roster agent does reach the answerer (ARCH-346
        # option A), with the refusal routes below completing and storing no
        # body. A valid L3 outcome document is validated first and journalled
        # as {request_id, outcome}: it is a receipt, not mail, and D2 closes it,
        # so S7 parks it here without acking or completing it. Every other
        # non-human row goes to D2's ladder (design 3.6.4): a row that is not
        # receipt-shaped keeps today's reason, so enabling D2 changes nothing
        # for ordinary agent mail.
        # A receipt stays D2's business whoever sends it: it is a slot close, not
        # mail, so an agent's receipt keeps the ladder path and is never answered.
        # The carrier test is the cheap predicate ladder() step 2 uses.
        # An agent's row is mail only when it is plain text: no attachment, no
        # content type, no L3 marker. Anything else keeps the ladder path, which
        # names the actual shape problem instead of answering a receipt as if it
        # were a question.
        # A CLI text message carries `text/plain; charset=utf-8`, while the
        # ARCH-346 fixtures carry an empty content type. Treat the text/plain
        # family as ordinary mail, but keep any L3 marker and any attachment out
        # of this branch: those still go to the ladder and are never answered.
        raw_content_type = item.get("content_type")
        content_type = (raw_content_type.split(";", 1)[0].strip().lower()
                        if isinstance(raw_content_type, str) else "")
        # A text/plain body can still be a receipt document. It is not mail:
        # leave it to the receipt ladder instead of answering it.
        receipt_shape = text.lstrip().startswith('{"schema":"a2a.receipt')
        plain_mail = (wanted and not item.get("blobs")
                      and (raw_content_type is None or isinstance(raw_content_type, str))
                      and content_type in ("", "text/plain")
                      and not (content_type == "text/plain" and receipt_shape)
                      and marker is None and marker_error is None
                      and text not in LITERAL_BODIES)
        if not answering or (agent_peer and not plain_mail):
            if scan_rc == 3:
                self._park(item, "scan_refused", event="inbound_secret_refused")
            elif scan_rc in (2,):
                self._park(item, "scan_unevaluable", event="scan_unevaluable")
            elif marker_error is not None or (marker in ("ref", "outcome") and item.get("blobs")):
                detail = (marker_error.reason if marker_error is not None
                          else l3doc.REASON_ATTACHMENT)
                self._park(item, "scan_refused", event="l3_payload_forbidden",
                           audit_reason=detail)
            elif marker == "outcome" and receipt is not None and wanted:
                self._insert(item, "PARKED", body="", reason="non-human sender",
                             l3=1, l3_kind="outcome",
                             request_id=receipt["request_id"],
                             l3_outcome=receipt["outcome"])
                self.audit("l3_answer_received", msg, data_class="L3",
                           request_id=receipt["request_id"],
                           outcome=receipt["outcome"], from_agent=sender)
            else:
                self.autoclose(item, marker)
            return

        # Human refusal routes: no body stored, no prompt, terminal rejection.
        if scan_rc == 3:
            self.refuse(item, "inbound_secret_refused", text="", l3=l3_row,
                        event="inbound_secret_refused", alert=True)
            return
        if scan_rc == 2:
            self.refuse(item, "scan_unevaluable", text="scan_unevaluable", l3=l3_row,
                        event="scan_unevaluable", alert=True)
            return
        if marker_error is not None or (marker in ("ref", "outcome") and item.get("blobs")):
            reason = marker_error.reason if marker_error is not None else l3doc.REASON_ATTACHMENT
            self.refuse(item, reason, text=reason, l3=l3_row, event="l3_payload_forbidden",
                        alert=True)
            return
        if marker == "ref":
            with self.mutex:
                depth = self.depth()
            admitted = answering and wanted and depth < self.c["QUEUE_MAX"]
            reason = ("" if admitted else "unsupported kind" if not wanted
                      else "busy; retry later")
            self._insert(item, "ACKING",
                         body=l3doc.canonical(reference).decode("ascii") if reference else "",
                         reason=reason, admitted=int(admitted),
                         claim=str(uuid.uuid4()), l3=1, l3_kind="ref",
                         request_id=reference["request_id"] if reference else None)
            if reference is not None:
                self.audit("l3_reference_accepted", msg, data_class="L3",
                           request_id=reference["request_id"],
                           operation=reference["operation"],
                           approval_id=reference["approval"]["id"],
                           approval_status=reference["approval"]["status"],
                           from_agent=sender)
            self.ack(self.query("SELECT * FROM messages WHERE id=?", (msg,))[0])
            return
        if marker == "outcome":
            # A receipt is not mail: it is validated, audited and closed, and
            # it never calls the brain or sends another message. admitted is 0
            # so it does not occupy the answer queue; ack() completes it.
            self._insert(item, "ACKING", body="", admitted=0,
                         claim=str(uuid.uuid4()), l3=1, l3_kind="outcome",
                         request_id=receipt["request_id"] if receipt else None,
                         l3_outcome=receipt["outcome"] if receipt else None)
            if receipt is not None:
                self.audit("l3_answer_received", msg, data_class="L3",
                           request_id=receipt["request_id"],
                           outcome=receipt["outcome"], from_agent=sender)
            self.ack(self.query("SELECT * FROM messages WHERE id=?", (msg,))[0])
            return

        # Ordinary text. An acknowledgement is a terminal no-answer; it is
        # journaled and acked, and never reaches the brain.
        with self.mutex:
            depth = self.depth()
            admitted = answering and wanted and (scan_rc == 4 or depth < self.c["QUEUE_MAX"])
            reason = ("acknowledgement" if scan_rc == 4 else
                      "unsupported kind" if not wanted else
                      "busy; retry later" if not admitted else "")
        self._insert(item, "ACKING", body=text[:4000] if admitted else "",
                     reason=reason, admitted=int(admitted),
                     claim=str(uuid.uuid4()) if answering else None)
        self.ack(self.query("SELECT * FROM messages WHERE id=?", (msg,))[0])

    def transient(self, row):
        failures = row["failures"] + 1
        self.change(row, row["state"], failures=failures, retry_at=self.now() + 5)
        if failures == 3:
            self.alert(row["state"].lower() + " retry", row["id"])

    def ack(self, row, abandoning=False, rollback=False):
        if not rollback:
            self.check_job()
            self.members()
        if self.stop.is_set():
            return
        args = ("--claim-id", row["claim"], row["id"])
        result = self.io.api("ack", *args, *((("--claim-only",) if abandoning else ())))
        code = result.get("code")
        state = result["status"]
        if abandoning and not rollback and (code == "NOT_FOUND" or state == 404):
            result = self.io.api("ack", "--claim-id", row["claim"], row["id"])
            code = result.get("code")
            state = result["status"]
        if state == 200:
            row = self.change(row, "ACKED", ack=self.now(), failures=0, retry_at=0)
            if row["autoclose"]:
                # A D2 close is acknowledged before today's `not admitted ->
                # rejected` rule, because a receipt is not mail and is never
                # answered (design 3.6.3 step 2). wake is not set, and the row
                # goes straight on to its completion.
                self.wake.clear()
                self.complete_close(row)
            elif row["l3_kind"] == "outcome":
                # A validated receipt closes here: no brain, no answer, no
                # memory turn. The completion carries the authorised code.
                self.finish(row, "done", row["l3_outcome"] or "done")
            elif not row["admitted"] and not rollback:
                self.finish(row, "rejected", row["reason"], alert=True)
            else:
                self.wake.set()
        elif code == "CONFLICT":
            # The live daemon reports a foreign claim, an expired row and a
            # released row all as CONFLICT. A claim-only read distinguishes
            # "the row is no longer TAKEN" (NOT_FOUND) from "someone else holds
            # it" (CONFLICT); no claim id is returned on the refusal.
            probe = self.io.api("ack", "--claim-id", row["claim"], row["id"], "--claim-only")
            if probe.get("code") == "NOT_FOUND" or probe.get("status") == 404:
                self.change(row, "FAILED", reason="ack expired", outcome="failed")
                self.alert("ack expired", row["id"])
            else:
                self.change(row, "CONFLICT", reason="ack conflict", outcome="failed")
                self.alert("ack conflict", row["id"])
        elif code == "NOT_FOUND" or state == 404:
            self.change(row, "FAILED", reason="ack expired", outcome="failed")
            self.alert("ack expired", row["id"])
        else:
            self.transient(row)

    def finish(self, row, outcome, reason="", alert=False):
        row = self.change(row, "COMPLETING", outcome=outcome, reason=reason, failures=0,
                          retry_at=self.now() + 10)
        if alert:
            self.alert(reason, row["id"])
        self.complete(row)

    def complete(self, row):
        text = completion_text(row["outcome"], row["reason"], row["l3"])
        result = self._complete(row, text)
        if result.get("status") == 422:
            # The daemon refused the completion text and the row is still
            # TAKEN. Retry once with a text every branch allows; if that is
            # refused too, stop instead of leaving the row TAKEN forever.
            fallback = ("done" if row["outcome"] == "done" else
                        "ref_unavailable" if row["outcome"] == "failed" else "")
            result = self._complete(row, fallback)
            if result.get("status") == 422:
                self.stuck(row, "complete refused")
                return
        code = result.get("code")
        if result["status"] == 200 or code == "ALREADY_COMPLETED":
            self.change(row, "COMPLETED")
        elif code == "NOT_FOUND":
            self.change(row, "QUARANTINED", reason="row released")
            self.alert("row released", row["id"])
        elif result["status"] == 409:
            self.stuck(row, "complete conflict")
        else:
            self.transient(row)

    def _complete(self, row, text):
        return self.io.api("complete", "--claim-id", row["claim"],
                           "--outcome", row["outcome"], "--text", text, row["id"])

    def stuck(self, row, reason):
        self.change(row, "STUCK", reason=reason)
        self.alert(reason, row["id"])

    def guard(self, row, text):
        if self.stop.is_set():
            return False
        self.members()
        rc, output = self.io.mem("guard", "--data-dir", self.c["A2A_DATA_DIR"],
                                 "--msg-id", row["id"], "--check-text-file", "-",
                                 "--max-turn", str(self.c["MAX_TURN"]), "--json",
                                 text=text)
        if rc != 0:
            # The guard's own output can echo a fragment of the message. Log
            # the rule code and a fixed sentence instead (design section 4.5).
            rule = ""
            try:
                rule = str(json.loads(output).get("rule") or "")
            except (ValueError, TypeError, AttributeError):
                pass
            print("responder guard rc=%s rule=%s" % (rc, rule or "unevaluable"),
                  file=sys.stderr)
        if rc == 0:
            return True
        if rc == 3:
            try:
                code = json.loads(output).get("rule")
            except (ValueError, TypeError, AttributeError):
                code = None
            if code in ("R5", "L3", "R6"):
                self.finish(row, "rejected", code, alert=True)
                return False
        self.finish(row, "failed", "guard error", alert=True)
        return False

    def brain_count(self, rc):
        with self.mutex, self.db:
            failures, until = self.db.execute("SELECT failures, until FROM breaker").fetchone()
            failures = failures + 1 if rc else 0
            until = self.now() + self.c["BREAKER_OPEN"] if failures >= self.c["BREAKER_FAILS"] else 0
            self.db.execute("UPDATE breaker SET failures=?, until=?", (failures, until))
        if failures == 3:
            self.alert("brain failures")

    def memory_history(self, row):
        """The thread's last turns, through the memory CLI's real subcommands.

        `context` returns this thread's recorded turns; `scan` classifies the
        joined text before it is put into a prompt. The old code called
        `history`/`check-text`, which the memory CLI never had: both exited 2 and
        the responder silently answered without memory (D1). Silence is the
        defect, so a memory read that fails now alerts instead of degrading into
        an empty thread. Classification (3 secret, 4 acknowledgement) is traffic,
        not a fault: the history is simply not used. In practice `context`
        prefixes every line with `[turn N, peer, date]`, so a stored
        acknowledgement reads as clean and 4 is rare here; the branch stays
        because 4 is still a legal verdict from the scanner.
        """
        args = ["--msg-id", row["id"], "--limit", "6", "--data-dir", self.c["A2A_DATA_DIR"]]
        if self.c.get("A2A_MEM_DB"):
            args += ["--db", self.c["A2A_MEM_DB"]]
        rc, output = self.io.mem("context", *args)
        if rc != 0:
            self.alert("memory context failed", row["id"])
            return ""
        if not output.strip():
            return ""
        # The prompt carries the tail of what context returned, clipped at 4000
        # characters. The scan sees that same string, and the whole output when
        # the clip drops anything: a shape cut by the clip must not survive, and
        # a shape cut by a line-based split must not either, so the text is never
        # re-split and re-joined.
        text = output[-4000:]
        rc, detail = self.io.mem("scan", "--text-file", "-", text=output)
        if rc == 0 and text != output:
            rc, detail = self.io.mem("scan", "--text-file", "-", text=text)
        if rc == 0:
            return text
        if rc not in (3, 4):
            self.alert("scan unevaluable", row["id"])
        else:
            # Not a fault, but not invisible either: a stored turn carries a
            # credential shape (3) or the whole history reads as an
            # acknowledgement (4). The thread answers without memory until the
            # turn ages out; the journal names the pattern where there is one,
            # with the CLI's `secret: <name>` prefix stripped so the entry does
            # not depend on how the scanner words its output.
            detail = detail.strip()
            if detail.startswith("secret:"):
                detail = detail[len("secret:"):].strip()
            self.audit("history_dropped", row["id"],
                       (detail or ("secret" if rc == 3 else "acknowledgement"))[:80])
        return ""

    def think(self, row):
        if not row["admitted"]:
            return self.finish(row, "rejected", row["reason"], alert=True)
        with self.mutex:
            count = sent_count(self.db, row["sender"], self.now() - 3600)
            until = self.query("SELECT until FROM breaker")[0][0]
            if until and until <= self.now():
                with self.db:
                    self.db.execute("UPDATE breaker SET failures=0, until=0")
        if count >= self.c["R6_CAP"]:
            return self.finish(row, "rejected", "rate limit", alert=True)
        if until > self.now():
            return self.finish(row, "failed", "brain breaker open", alert=True)
        if not self.guard(row, row["body"]):
            return
        history = self.memory_history(row)
        prompt = (f"SYSTEM: {POLICY}\nUSER: {row['sender']}\nTHREAD (most recent last):\n"
                  f"{history}\nMESSAGE:\n{row['body']}")
        if not self.guard(row, prompt):
            return
        row = self.change(row, "THINKING", prompt=prompt)
        try:
            rc, draft = self.io.brain(prompt)
        except (OSError, ValueError):
            rc, draft = 2, ""
        rc = rc or (0 if draft.strip() else 2)
        self.brain_count(rc)
        if rc:
            return self.finish(row, "failed", "brain error", alert=True)
        truncated = len(draft) > 2000
        draft = draft[:2000] + (" [truncated]" if truncated else "")
        if not self.guard(row, draft):
            return
        self.change(row, "DRAFTED", draft=draft, idem=str(uuid.uuid4()), truncated=int(truncated))
        if truncated:
            self.alert("draft truncated", row["id"])

    def found(self, result, row):
        if not (result["status"] == 200 and isinstance(result.get("msg_id"), str)
                and bool(result["msg_id"])):
            return False
        # A send response has no reply_to. Ask the idempotency status endpoint
        # and require the outbox row to prove it answers this inbound message;
        # a bare outbox hit is not enough.
        if not result.get("reply_to"):
            result = self.io.api("status", "--idem", row["idem"])
            if not (result["status"] == 200 and isinstance(result.get("msg_id"), str)
                    and bool(result["msg_id"])):
                return False
        return result.get("reply_to") == row["id"]

    def answered(self, row, result):
        self.change(row, "ANSWERED", answer=result["msg_id"], sent=self.now(), sent_kind="answer")

    def send(self, row):
        if self.stop.is_set():
            return
        self.members()
        if row["attempts"]:
            status = self.io.api("status", "--idem", row["idem"])
            if self.found(status, row):
                return self.answered(row, status)
            if status["status"] == 0 or status["status"] >= 500:
                delay = (5, 15, 45)[min(max(row["attempts"], 1) - 1, 2)]
                return self.change(row, "SENDING", retry_at=self.now() + delay)
            if status["status"] != 404:
                return self.stuck(row, "send unknown")
        if row["attempts"] >= 4:
            return self.finish(row, "failed", "send error", alert=True)
        attempts = row["attempts"] + 1
        row = self.change(row, "SENDING", attempts=attempts, ambiguous=1)
        result = self.io.api("send", "--to", row["peer"] or row["sender"],
                             "--reply-to", row["id"], "--idem", row["idem"],
                             "--text-file", "-", text=row["draft"])
        if self.found(result, row):
            return self.answered(row, result)
        if result["status"] in (401, 403) and attempts == 1:
            return self.finish(row, "failed", "bearer rejected", alert=True)
        self.change(row, "SENDING", retry_at=self.now() + (5, 15, 45, 0)[attempts - 1])

    def answer_l3(self, row):
        """Answer a validated reference without the brain and without the vault.

        A reference is a pointer, not a question about a value. The responder
        accepts it, stores the pointer-only conclusion, and completes the
        message with the outcome code `done`; the owner and the vault handle
        the referenced value (design sections 4.3 and 4.5). No history, no
        thread body, no handle and no digest reach the prompt.
        """
        if not row["admitted"]:
            return self.finish(row, "rejected", row["reason"], alert=True)
        try:
            reference, _ = l3doc.validate_reference(row["body"], self.c["L3_PURPOSES"])
        except l3doc.L3Error as exc:
            return self.finish(row, "rejected", exc.reason, alert=True)
        row = self.change(row, "THINKING", prompt=self.l3_prompt(reference))
        self.record(row)

    def record(self, row):
        row = self.change(row, "RECORDING")
        # A crash after record but before finish must not write the turn twice
        # (or change it). The turn is keyed by the inbound answer id, or by the
        # inbound message id on the L3 path, which has no answer of its own.
        l3 = row["l3_kind"] == "ref"
        db = self.c.get("A2A_MEM_DB")
        key = row["id"] if l3 else row["answer"]
        common = ["--msg-id", key]
        if db:
            common += ["--db", db]
        conclusion = row["draft"]
        l3_args = []
        if l3:
            try:
                reference, _ = l3doc.validate_reference(row["body"], self.c["L3_PURPOSES"])
            except l3doc.L3Error:
                self.alert("l3 journal unreadable", row["id"])
                return self.finish(row, "done", "done", alert=True)
            conclusion = l3doc.memory_conclusion(reference).decode("ascii")
            l3_args = ["--data-class", "L3"]
        rc, _ = self.io.mem("has", *common)
        if rc == 0:
            return self.finish(row, "done", "done" if l3 else "")
        rc, _ = self.io.mem("record", *common, *l3_args, "--conclusion-file", "-",
                            "--data-dir", self.c["A2A_DATA_DIR"], text=conclusion)
        if l3 and rc != 0:
            # An L3 turn that was not stored cannot be completed as done: the
            # pointer-only conclusion is what makes the answer idempotent.
            self.finish(row, "rejected", "memory record failed", alert=True)
            return
        reason = "" if l3 else ("memory record failed" if rc else "")
        # The completion text on an L3 row must be an outcome code, not a
        # reason string; the alert carries the failure instead.
        self.finish(row, "done", "done" if l3 else reason, alert=bool(reason))

    def step(self, row):
        state = row["state"]
        if state == "ACKED":
            if row["l3_kind"] == "ref":
                self.answer_l3(row)
            elif row["reason"] == "acknowledgement":
                self.finish(row, "done", "")
            else:
                self.think(row)
        elif state == "THINKING":
            self.finish(row, "failed", "crashed while thinking", alert=True)
        elif state == "DRAFTED":
            rc, _ = self.scan(row["draft"])
            if rc != 0:
                # A draft that is a secret shape, an acknowledgement or
                # unevaluable is not sent (design section 4.5). The reason is
                # fixed; the scanner's output is not echoed.
                reason = ("scan_unevaluable" if rc == 2 else
                          "draft_secret_refused" if rc == 3 else
                          "draft_acknowledgement")
                self.audit("draft_refused", row["id"], reason=reason)
                self.finish(row, "rejected", reason, alert=rc == 2)
                return
            if self.guard(row, row["draft"]):
                self.change(row, "SENDING")
        elif state == "SENDING":
            self.send(row)
        elif state in ("ANSWERED", "RECORDING"):
            self.record(row)

    def maintenance(self):
        now = self.now()
        # A D2 holder is never dismissed by the generic park TTL: its slot is
        # the only record that a close may exist (design 3.6.2 step 6).
        for row in self.query("""SELECT * FROM messages WHERE state='PARKED' AND autoclose=0
                                  AND changed<=?""", (now - self.c["PARKED_TTL"],)):
            self.change(row, "DISMISSED", reason="parked ttl")
        for row in self.query("""SELECT * FROM messages WHERE state='ACKING' AND autoclose=0
                                  AND retry_at<=?""", (now,)):
            self.ack(row, abandoning=now - (row["first_seen"] or row["created"]) >= self.c["CLAIM_TTL"])
        for row in self.query("SELECT * FROM messages WHERE state='ACKED' AND admitted=0 "
                              "AND autoclose=0"):
            if row["l3_kind"] == "outcome":
                self.finish(row, "done", row["l3_outcome"] or "done")
            else:
                self.finish(row, "rejected", row["reason"], alert=True)
        for row in self.query("""SELECT * FROM messages WHERE state='COMPLETING'
                                  AND autoclose=0 AND retry_at<=?""", (now,)):
            self.complete(row)
        # D2: recovery, re-export, reversal and the watch. A stranded row must
        # have an owner, or it is neither a park nor a close (design 3.6.3).
        for row in self.query("""SELECT * FROM messages WHERE autoclose=1
                AND state IN ('ACKING','ACKED','COMPLETING','RECONCILING')"""):
            self.recover(row)
        self.reversal_pass()
        self.reexport()
        self.receipt_watch()

    def reversal_pass(self):
        for row in self.query("""SELECT * FROM messages WHERE autoclose=1
                AND state='PARKED'"""):
            if row["slot_released"]:
                # A human decided with a fresh read in hand; the refusal is
                # recorded rather than silently dropped (design 3.6.3).
                if self.now() - (row["reserved_at"] or row["created"]) >= self.c["AGE_GATE"]:
                    self.audit("receipt_late_ack_refused", row["id"],
                               reason="slot released", close_meaning=row["close_meaning"])
            else:
                self.reversal(row)

    def rollback(self):
        self.identity()
        # A D2 close is drained, never downgraded: an older binary would apply
        # its `not admitted -> rejected` rule to an ACKING autoclose row and
        # does not know RECONCILING at all (design 3.6.7, down-level safety).
        stranded = self.query("""SELECT count(*) FROM messages WHERE autoclose=1
            AND state IN ('ACKING','ACKED','COMPLETING','RECONCILING')""")[0][0]
        if stranded:
            self.alert("receipt drain required", "rollback with %d D2 row(s) open" % stranded)
        for row in self.query("SELECT * FROM messages ORDER BY created"):
            if row["autoclose"]:
                continue
            state = row["state"]
            if state == "PARKED":
                self.change(row, "DISMISSED", reason="responder rollback")
            elif state == "ACKING":
                self.ack(row, abandoning=True, rollback=True)
                row = self.query("SELECT * FROM messages WHERE id=?", (row["id"],))[0]
                if row["state"] == "ACKED":
                    self.finish(row, "failed", "responder rollback")
            elif state == "COMPLETING":
                self.complete(row)
            elif state in ("SENDING", "ANSWERED", "RECORDING"):
                result = self.io.api("status", "--idem", row["idem"])
                if self.found(result, row):
                    self.answered(row, result)
                    self.record(self.query("SELECT * FROM messages WHERE id=?", (row["id"],))[0])
                elif result["status"] == 404:
                    self.finish(row, "failed", "responder rollback")
                elif result["status"] == 0 or result["status"] >= 500:
                    if row["attempts"] >= 4:
                        self.stuck(row, "send unknown")
                    else:
                        self.change(row, row["state"], retry_at=self.now() + 5)
                else:
                    self.stuck(row, "send unknown")
            elif state in WORK:
                self.finish(row, "failed", "responder rollback")

    def depth(self):
        return self.query("""SELECT count(*) FROM messages WHERE admitted=1 AND state IN
            ('ACKING','ACKED','THINKING','DRAFTED','SENDING','ANSWERED','RECORDING')""")[0][0]

    def snapshot(self):
        states = {}
        old = []
        for row in self.query("SELECT * FROM messages ORDER BY changed"):
            state = row["state"]
            states[state] = states.get(state, 0) + 1
            threshold = 86400 if state in ("PARKED", "STUCK") else 900
            age_from = row["changed"] if state in ("PARKED", "STUCK") else row["ack"] or row["created"]
            if state in (*ACTIVE, "PARKED", "STUCK") and self.now() - age_from > threshold:
                old.append(row["id"])
        recent = self.query("SELECT * FROM messages WHERE ack IS NOT NULL ORDER BY ack DESC LIMIT 1")
        answers = self.query("SELECT * FROM messages WHERE sent IS NOT NULL ORDER BY sent DESC LIMIT 1")
        outcomes = dict(self.query("SELECT outcome,count(*) FROM messages GROUP BY outcome"))
        acknowledged = self.query("""SELECT count(*) FROM messages
            WHERE autoclose=1 AND state='COMPLETED' AND close_meaning=?""",
                                  (CLOSE_MEANING,))[0][0]
        return {"ts": self.now(), "pid": os.getpid(), "state": "stopping" if self.stop.is_set() else "running",
                "queue_depth": self.depth(), "inflight": self.inflight, "last_ok": self.last_ok,
                "last_error": self.last_error, "states": states, "old": old,
                "parked": states.get("PARKED", 0), "failed": outcomes.get("failed", 0),
                "rejected": outcomes.get("rejected", 0),
                # The name carries the meaning: a counter called `autoclosed`
                # is read as "finished" by anyone who has not read the design
                # (section 3.6.6).
                "autoclosed_acknowledged": acknowledged,
                "breaker": dict(self.query("SELECT failures,until FROM breaker")[0]),
                "last_ack_ms": int(1000 * (recent[0]["ack"] - (recent[0]["first_seen"] or recent[0]["created"]))) if recent else None,
                "last_answer_ms": int(1000 * (answers[0]["sent"] - (answers[0]["first_seen"] or answers[0]["created"]))) if answers else None}

    def heartbeat(self):
        while not self.stop.is_set():
            atomic(self.c["state"] / "heartbeat.json", self.snapshot())
            self.stop.wait(self.c["HEARTBEAT_INTERVAL"])

    def work(self):
        while not self.stop.is_set():
            self.wake.clear()
            rows = self.query("""SELECT * FROM messages WHERE state IN
                ('ACKED','THINKING','DRAFTED','SENDING','ANSWERED','RECORDING')
                AND admitted=1 AND retry_at<=? ORDER BY created,id LIMIT 1""", (self.now(),))
            if rows:
                self.inflight = rows[0]["id"][:8]
                self.step(rows[0])
                self.inflight = None
            else:
                self.wake.wait(1)

    def protected(self, target):
        try:
            target()
        except (OSError, sqlite3.Error, RuntimeError, ValueError, TypeError, KeyError) as exc:
            print("responder: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
            self.stop.set()
            self.alert(self.last_error or "journal unavailable")

    def poll(self):
        while not self.stop.is_set():
            self.check_job()
            self.members()
            self.reload_nodes()
            self.maintenance()
            result = self.io.api("inbox", "--wait", str(self.c["POLL_WAIT"]))
            if result["status"] != 200:
                if self.down_since is None:
                    self.down_since = self.now()
                if self.now() - self.down_since >= 120:
                    self.alert("daemon down")
                    self.down_since = self.now()
                self.stop.wait(2)
                continue
            self.last_ok = self.now()
            self.down_since = None
            members = self.members()
            for item in result["rows"]:
                self.receive(item, members)
            self.stop.wait(0.2)

    def run(self):
        self.startup()
        threads = [threading.Thread(target=self.protected, args=(target,), daemon=True)
                   for target in (self.heartbeat, self.work)]
        for thread in threads:
            thread.start()
        try:
            self.protected(self.poll)
        finally:
            self.stop.set()
            self.wake.set()


def main():
    os.umask(0o077)
    responder = Responder(config(os.environ))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: responder.stop.set())
    responder.run()


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError) as exc:
        print("responder: %s" % exc, file=sys.stderr)
        raise SystemExit(1)
