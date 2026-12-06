import fcntl
import json
import os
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
                    "guard_rule"):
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

    def alert(self, reason, msg=""):
        self.last_error = reason
        try:
            atomic(self.c["A2A_ALERT_FILE"], {"ts": self.now(), "reason": reason})
        finally:
            self.audit("critical", msg, reason)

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

    def _insert(self, item, state, body="", reason="", admitted=0, claim=None,
                l3=0, l3_kind=None, request_id=None, l3_outcome=None, prompt=None):
        msg = item["msg_id"]
        sender = item.get("from_agent", "").strip(ASCII_SPACE)
        now = self.now()
        with self.mutex:
            with self.db:
                self.db.execute("""INSERT INTO messages
                    (id,state,sender,peer,thread,body,claim,admitted,reason,created,
                     first_seen,changed,l3,l3_kind,request_id,l3_outcome,prompt)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (msg, state, sender, item.get("from", ""),
                     item.get("thread_id") or item.get("in_reply_to") or msg,
                     body, claim, int(admitted), reason,
                     item.get("available_at", now), now, now,
                     int(l3), l3_kind, request_id, l3_outcome, prompt))
                self.audit("transition", msg, state)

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
        person = bool(members[0]) and sender in members[0]
        kind = item.get("kind")
        wanted = kind in ("text", "msg.text")
        text = item.get("text", "") or ""
        l3_row = l3doc.stored_is_l3(item.get("content_type"))

        # The scan runs for every message, before any write. 3 outranks 4.
        scan_rc, _ = self.scan(text)

        # Classify the marker before deciding: a variant is a shape error, and
        # a body that the daemon redacted is not a document we will validate.
        marker = None
        marker_error = None
        try:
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

        # Non-human senders never reach the answerer. Scan refusals park with
        # an empty body; the human refusal routes below complete and store no
        # body. A valid L3 outcome document is validated first and journalled
        # as {request_id, outcome}: it is a receipt, not mail, and D2 closes it,
        # so S7 parks it here without acking or completing it.
        if not person:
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
                self._park(item, "non-human sender")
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
            admitted = person and wanted and depth < self.c["QUEUE_MAX"]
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
            admitted = person and wanted and (scan_rc == 4 or depth < self.c["QUEUE_MAX"])
            reason = ("acknowledgement" if scan_rc == 4 else
                      "unsupported kind" if not wanted else
                      "busy; retry later" if not admitted else "")
        self._insert(item, "ACKING", body=text[:4000] if admitted else "",
                     reason=reason, admitted=int(admitted),
                     claim=str(uuid.uuid4()) if person else None)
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
            if row["l3_kind"] == "outcome":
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
        for row in self.query("SELECT * FROM messages WHERE state='PARKED' AND changed<=?",
                              (now - self.c["PARKED_TTL"],)):
            self.change(row, "DISMISSED", reason="parked ttl")
        for row in self.query("SELECT * FROM messages WHERE state='ACKING' AND retry_at<=?", (now,)):
            self.ack(row, abandoning=now - (row["first_seen"] or row["created"]) >= self.c["CLAIM_TTL"])
        for row in self.query("SELECT * FROM messages WHERE state='ACKED' AND admitted=0"):
            if row["l3_kind"] == "outcome":
                self.finish(row, "done", row["l3_outcome"] or "done")
            else:
                self.finish(row, "rejected", row["reason"], alert=True)
        for row in self.query("SELECT * FROM messages WHERE state='COMPLETING' AND retry_at<=?", (now,)):
            self.complete(row)

    def rollback(self):
        self.identity()
        for row in self.query("SELECT * FROM messages ORDER BY created"):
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
        return {"ts": self.now(), "pid": os.getpid(), "state": "stopping" if self.stop.is_set() else "running",
                "queue_depth": self.depth(), "inflight": self.inflight, "last_ok": self.last_ok,
                "last_error": self.last_error, "states": states, "old": old,
                "parked": states.get("PARKED", 0), "failed": outcomes.get("failed", 0),
                "rejected": outcomes.get("rejected", 0),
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
