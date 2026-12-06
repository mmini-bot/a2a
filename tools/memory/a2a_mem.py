#!/usr/bin/env python3
"""Adapter-side conversation memory for A2A responders.

The transport carries messages, not conversations. This tool gives a responder
that wakes per message a small, durable memory keyed by (peer, thread_root),
where thread_root is the end of the in_reply_to chain.

Standard library only. The message store is read, never written; this tool owns
only its SQLite database ($A2A_MEM_DB, default ~/.a2a/memory.db, mode 0600).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path

CONCLUSION_MAX = 500
TURNS_PER_THREAD = 200
DEFAULT_RETENTION_DAYS = 30
BUSY_TIMEOUT_MS = 5000
ELLIPSIS = "\u2026"

# Loop guard defaults (docs/loop-guard.md, R6 and A5).
DEFAULT_BUDGET_CAP = 20
DEFAULT_WINDOW_MINUTES = 60
# Q1 (design v0.1 section 7): turns 1-3 are answered, the fourth is silent.
DEFAULT_MAX_TURN = 3
# L3 memory mode refuses a conclusion that is not a pointer-only turn. It is a
# distinct exit so an operator can tell a shape refusal from a write failure.
RECORD_EXIT_L3_SHAPE = 6

# A6: secret shapes that must never leave the machine inside an answer. These
# are token-prefixed or structural rather than "some long random string": a bare
# 32-char hex could be a commit id, and a guard that cries wolf gets switched
# off, which is worse than the leak it was meant to stop.
SECRET_PATTERNS = (
    ("mimo_token_plan", r"tp-[a-z0-9]{30,}"),
    ("openai_key", r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{30,}"),
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("private_key_block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("age_secret", r"AGE-SECRET-KEY-1[0-9A-Z]{50,}"),
)


ASCII_SPACE = " \t\n\r\v\f"


def roster(path, age, now):
    """Load the signed roster and return (humans, agents), exact names only."""
    with Path(path).open(encoding="utf-8") as source:
        if now - os.fstat(source.fileno()).st_mtime > age:
            raise ValueError("stale roster")
        data = json.load(source)

    def names(values):
        if not isinstance(values, list):
            raise ValueError("invalid roster names")
        result = set()
        for value in values:
            if isinstance(value, dict):
                value = value.get("id")
            if isinstance(value, str):
                result.add(value.strip(ASCII_SPACE))
        return result

    humans = names(data["humans"])
    nodes = data["nodes"]
    if isinstance(nodes, dict):
        nodes = list(nodes.values())
    agents = set().union(*(names(node.get("agents", [])) for node in nodes))
    return humans - agents - {"", "operator"}, agents


def sent_count(db, sender, since):
    """Count answers this responder sent to one peer since a timestamp."""
    row = db.execute(
        "SELECT count(*) FROM messages WHERE sender=? AND sent>? AND sent_kind='answer'",
        (sender, since),
    ).fetchone()
    return int(row[0])

def find_secret(text: str) -> str | None:
    """Name of the first secret shape in `text`, or None."""
    for name, pattern in SECRET_PATTERNS:
        if re.search(pattern, text or ""):
            return name
    return None


# --------------------------------------------------------------------------
# scan: the responder's text classifier (design v0.1 section 4.5).
#
# These codes are a2a-mem's own and internal to the helper; they are not the
# transport CLI's exit table. 0 clean, 3 secret shape, 4 pure acknowledgement,
# 2 the pattern file could not be loaded. 3 outranks 4: a body that is both a
# credential shape and an acknowledgement is a secret, so it is never journaled,
# prompted or answered.
#
# NOTE: `guard` still judges drafts with SECRET_PATTERNS (find_secret) and the
# acknowledgement list below, so the two sets can disagree (a `tp-` token is in
# SECRET_PATTERNS only). Making guard call this scanner is design section 4.5
# work scheduled with the responder hygiene slice; until then the responder
# keeps guard for drafts and uses scan for memory, and nothing treats scan as
# the draft check.

SCAN_EXIT_CLEAN = 0
SCAN_EXIT_UNEVALUABLE = 2
SCAN_EXIT_SECRET = 3
SCAN_EXIT_ACK = 4

# The one pattern file, the same one the Go scanner embeds (internal/l3scan).
# It is read from the tree this tool lives in; a deployment that cannot find it
# must fail closed (exit 2) rather than scan with an empty set -- an unavailable
# scanner silently disabling a check is exactly how D1 hid.
PATTERNS_PATH = Path(__file__).resolve().parents[2] / "internal" / "l3scan" / "patterns.json"

# RE2 POSIX classes, e.g. [[:digit:]], also inside a wider class such as
# [a-z[:digit:]] or [^[:space:]]. Python's re has no such classes; it would treat
# the text as ordinary characters and silently match nothing.
POSIX_CLASS = re.compile(r"\[:\^?[a-z]+:\]")

# The escapes whose meaning is the same in RE2 and in Python with re.ASCII:
# \d \w \b are ASCII in both. \s is excluded because Python's set adds \v, which
# RE2's does not, so \S would miss what RE2 catches.
ALLOWED_ESCAPES = frozenset("AbBdDwWxnrtfv")
# (?i) is refused: RE2 folds Unicode case, Python with re.ASCII folds ASCII, so a
# case-insensitive pattern would miss what the Go scanner catches.
GROUP_HEAD = re.compile(r"\(\?[ms]*(?:-[ms]+)?[:)]")
NAMED_GROUP = re.compile(r"\(\?P<[A-Za-z_][A-Za-z0-9_]*>")
# {,n} is a literal brace pair in RE2 and a quantifier in Python; {n,m}+ is a
# possessive quantifier Python accepts and RE2 does not.
BRACE_QUIRK = re.compile(r"\{,|\{\d*(?:,\d*)*\}\+")


def re2_divergence(regex):
    """The first construct this scanner would read differently from RE2, or None.

    The pattern file is shared with the Go scanner, so a construct that means one
    thing to RE2 and another to Python must be refused rather than compiled into
    a checker that quietly answers a different question. Escapes, groups and
    quantifiers are therefore limited to the spellings both engines agree on;
    the shipped file uses only those. One difference is left on purpose: Python's
    `$` also matches before a trailing newline where RE2's does not, which can
    only make this scanner fire more often than the Go one, never less.
    """
    in_class = False
    i, n = 0, len(regex)
    while i < n:
        ch = regex[i]
        if ch == "\\":
            nxt = regex[i + 1] if i + 1 < n else ""
            if not nxt:
                return "a trailing backslash"
            if nxt.isalnum() and nxt not in ALLOWED_ESCAPES:
                return "the escape \\%s" % nxt
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if regex.startswith("(?", i):
            if GROUP_HEAD.match(regex, i) or NAMED_GROUP.match(regex, i):
                i += 1
                continue
            return "the group %.4s" % regex[i:i + 4]
        if ch == "{" and BRACE_QUIRK.match(regex, i):
            span = re.match(r"\{[^}]*\}", regex[i:])
            return "the quantifier %s" % (span.group(0) if span else "{")
        if ch in "+*?" and regex.startswith(ch + "+", i):
            return "the possessive quantifier %s+" % ch
        i += 1
    if in_class:
        return "an unclosed character class"
    return None


class ScanUnevaluable(Exception):
    """The scanner's pattern file could not be loaded, so no verdict exists."""


def _stdin_text():
    """Read stdin as UTF-8 regardless of the caller's locale.

    The responder pipes UTF-8, but a terminal may not. A byte that is not valid
    UTF-8 raises UnicodeDecodeError, which the scan branch maps to exit 2: an
    unreadable body is unevaluable, never clean.
    """
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is None:  # a StringIO in tests, already text
        return sys.stdin.read()
    return buffer.read().decode("utf-8")


def load_secret_patterns(path=None):
    """Compile the shared pattern file into (name, regex) pairs in file order.

    Raises ScanUnevaluable for a missing/unreadable/malformed file, an empty or
    duplicate pattern set, or a regex Python cannot compile. It never returns an
    empty scanner: "no patterns" must not read as "no secrets". The checks mirror
    internal/l3scan.NewScanner so the two scanners accept the same file, and the
    patterns compile with re.ASCII so \\d, \\w, \\s and \\b mean what they mean in
    RE2 (ASCII only) rather than Python's Unicode-aware default.
    """
    if path is not None:
        if not str(path).strip():
            raise ScanUnevaluable("pattern file path is empty")
        source = Path(path)
    else:
        override = os.environ.get("A2A_L3_PATTERNS")
        if override is not None and not override.strip():
            # An empty override is a misconfiguration, not "use the default":
            # the same rule the --patterns flag follows.
            raise ScanUnevaluable("A2A_L3_PATTERNS is empty")
        source = Path(override) if override else PATTERNS_PATH
    try:
        with source.open(encoding="utf-8") as fh:
            document = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        raise ScanUnevaluable("cannot read %s: %s" % (source, exc)) from exc
    specs = document.get("patterns") if isinstance(document, dict) else None
    if not isinstance(specs, list) or not specs:
        raise ScanUnevaluable("pattern set is empty: %s" % source)
    compiled, seen = [], set()
    for spec in specs:
        name = spec.get("name") if isinstance(spec, dict) else None
        regex = spec.get("regex") if isinstance(spec, dict) else None
        if not isinstance(name, str) or not name or not isinstance(regex, str) or not regex:
            raise ScanUnevaluable("pattern with an empty name or regex: %s" % source)
        if name in seen:
            raise ScanUnevaluable("duplicate pattern name %r: %s" % (name, source))
        seen.add(name)
        # A POSIX class is valid RE2 and is not a character class in Python: it
        # would compile into a set of literal characters and silently match
        # nothing (and Python does not always warn). Refusing keeps the two
        # scanners from diverging quietly.
        if POSIX_CLASS.search(regex):
            raise ScanUnevaluable("pattern %r uses a POSIX class, which this "
                                  "scanner cannot translate: %s" % (name, source))
        divergence = re2_divergence(regex)
        if divergence is not None:
            raise ScanUnevaluable("pattern %r uses %s, which RE2 reads "
                                  "differently: %s" % (name, divergence, source))
        try:
            # A nested-set warning ("Possible nested set") means Python read the
            # regex differently from RE2; treat any warning as unloadable rather
            # than run a weaker pattern.
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                compiled.append((name, re.compile(regex, re.ASCII)))
        except (re.error, OverflowError, RecursionError, Warning) as exc:
            raise ScanUnevaluable("pattern %r: %s" % (name, exc)) from exc
    return tuple(compiled)


def scan_text(text, path=None):
    """Classify text and return (exit code, matched pattern name).

    Only 0, 3 and 4 are returned; an unusable pattern file raises
    ScanUnevaluable and the caller reports 2.
    """
    for name, pattern in load_secret_patterns(path):
        if pattern.search(text or ""):
            return SCAN_EXIT_SECRET, name
    if is_acknowledgement(text):
        return SCAN_EXIT_ACK, ""
    return SCAN_EXIT_CLEAN, ""


GUARD_EXIT_ALLOW = 0
GUARD_EXIT_DENY = 3
GUARD_EXIT_UNEVALUABLE = 2

# A node id or role name containing one of these is a responder, not a person.
AGENT_MARKERS = ("agent", "bot", "responder")

# R2/R3's whole-answer acknowledgements. Stored in normalised form (lowercase,
# punctuation and whitespace removed) so "Understood!" and "No action needed."
# match without one regex per spelling. Only a body that is *nothing but* one
# of these is denied; "ok, port 7443 is open" is a substantive answer.
#
# The seven entries written as \u escapes are the operators' own
# acknowledgements, kept verbatim as data: they are matched, never displayed,
# and the escapes keep every tracked file ASCII.
ACK_PHRASES = (
    "\u6536\u5230",
    "\u597d\u7684",
    "\u597d",
    "\u660e\u767d",
    "\u660e\u767d\u4e86",
    "\u5df2\u786e\u8ba4",
    "\u786e\u8ba4",
    "ack",
    "ok",
    "okay",
    "understood",
    "noted",
    "roger",
    "no action needed",
    "no further action",
    "no action required",
    "copy that",
)
ACK_NORMS = frozenset("".join(phrase.split()) for phrase in ACK_PHRASES)
PUNCTUATION = set(" \t\r\n.,!?;:'\"()[]{}<>/\\|`~@#$%^&*+=_-")
PUNCTUATION.update(
    "\u3002\uff0c\u3001\uff01\uff1f\uff1b\uff1a\uff08\uff09\u3010"
    "\u3011\u300a\u300b\u3008\u3009\u300c\u300d\u300e\u300f\u2026"
    "\u2014\uff5e\u00b7"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS turns (
    msg_id      TEXT PRIMARY KEY,
    peer        TEXT NOT NULL,
    thread_root TEXT NOT NULL,
    turn        INTEGER NOT NULL,
    conclusion  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS turns_thread
    ON turns (peer, thread_root, turn, created_at);
CREATE INDEX IF NOT EXISTS turns_created
    ON turns (created_at);
"""


# --------------------------------------------------------------------------
# paths


def resolve_data_dir(value: str | None = None) -> Path:
    """The A2A data directory: --data-dir, else $A2A_DATA_DIR, else the OS path."""
    if value:
        return Path(value).expanduser()
    env = os.environ.get("A2A_DATA_DIR")
    if env:
        return Path(env).expanduser()
    return Path("/var/lib/a2a")


def resolve_db_path(value: str | None = None) -> Path:
    """The memory database: --db, else $A2A_MEM_DB, else ~/.a2a/memory.db."""
    if value:
        return Path(value).expanduser()
    env = os.environ.get("A2A_MEM_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".a2a" / "memory.db"


# --------------------------------------------------------------------------
# message store reading


def safe_id(value: str) -> str:
    """Mirror internal/store.safe: keep ids usable as file names."""
    chars = []
    for ch in value:
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in "-_.":
            chars.append(ch)
        else:
            chars.append("_")
    return "".join(chars)


class ReadDenied(Exception):
    """A store file exists but this user may not read it.

    Reported separately from "not found" because the two have different fixes:
    a missing message is the caller's mistake, an unreadable one is a
    permission problem (the daemon writes its records mode 0600 as root, so a
    responder running as its own user cannot read them without sudo).
    """


def _read_json(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except PermissionError as exc:
        raise ReadDenied("%s: %s" % (path, exc.strerror or "permission denied")) from exc
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _envelope(record: dict) -> dict:
    env = record.get("envelope")
    return env if isinstance(env, dict) else {}


def _record_msg_id(record: dict) -> str:
    return str(record.get("msg_id") or _envelope(record).get("msg_id") or "")


def _in_reply_to(record: dict) -> str:
    return str(_envelope(record).get("in_reply_to") or "")


def _record_created_at(record: dict) -> str:
    return str(record.get("created_at") or _envelope(record).get("created_at") or "")


def _record_peer(record: dict, where: str) -> str:
    env = _envelope(record)
    if where == "inbox":
        return str(record.get("from") or env.get("from") or "")
    # In an outbox row "from" is this node; the peer is the recipient.
    return str(env.get("to") or record.get("peer") or "")


def find_message(data_dir: Path, msg_id: str):
    """Find one message record by id.

    Returns (record, "inbox"|"outbox") or (None, None). Inbox files live under
    state/inbox/<peer>/<msg_id>.json; outbox files under state/outbox/.
    """
    if not msg_id:
        return None, None
    name = safe_id(msg_id) + ".json"
    inbox_root = data_dir / "state" / "inbox"
    outbox_root = data_dir / "state" / "outbox"

    # Fast path: the deterministic file name in the documented layout.
    if inbox_root.is_dir():
        for peer_dir in sorted(p for p in inbox_root.iterdir() if p.is_dir()):
            path = peer_dir / name
            if path.is_file():
                record = _read_json(path)
                if record is not None and _record_msg_id(record) == msg_id:
                    return record, "inbox"
    path = outbox_root / name
    if path.is_file():
        record = _read_json(path)
        if record is not None and _record_msg_id(record) == msg_id:
            return record, "outbox"

    # Slow path: a record whose file was named differently (or whose safe()
    # name collided). Only reached for ids the fast path did not find.
    for root, where in ((inbox_root, "inbox"), (outbox_root, "outbox")):
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.json")):
            record = _read_json(path)
            if record is not None and _record_msg_id(record) == msg_id:
                return record, where
    return None, None


def walk_thread(data_dir: Path, msg_id: str):
    """Walk in_reply_to to its end.

    Returns (thread_root, turn, peer, record) or None when the message is not
    in the store. turn is 1 for a root (no in_reply_to, or a missing parent).
    A cycle or a missing parent ends the walk at the last id found.
    """
    record, where = find_message(data_dir, msg_id)
    if record is None:
        return None

    where = where or "inbox"
    chain = [msg_id]
    seen = {msg_id}
    current = record
    while True:
        parent = _in_reply_to(current)
        if not parent or parent in seen:
            break
        parent_record, _ = find_message(data_dir, parent)
        if parent_record is None:
            break
        seen.add(parent)
        chain.append(parent)
        current = parent_record

    return chain[-1], len(chain), _record_peer(record, where), record


# --------------------------------------------------------------------------
# timestamps


def parse_timestamp(value: str):
    """Parse the RFC3339-ish timestamps the store writes; None if unparseable."""
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def display_time(value: str) -> str:
    parsed = parse_timestamp(value)
    if parsed is None:
        return value or "?"
    return parsed.strftime("%y-%m-%d %H:%M")


def cap_conclusion(text: str) -> str:
    """Cap a conclusion at 500 characters, ending with an ellipsis if cut."""
    if len(text) <= CONCLUSION_MAX:
        return text
    return text[: CONCLUSION_MAX - 1] + ELLIPSIS


# --------------------------------------------------------------------------
# database


def connect(path: Path | None = None) -> sqlite3.Connection:
    db = Path(path) if path is not None else resolve_db_path()
    db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        conn = sqlite3.connect(
            str(db),
            timeout=BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,  # explicit short transactions
        )
        conn.execute("PRAGMA busy_timeout=%d" % BUSY_TIMEOUT_MS)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        conn.row_factory = sqlite3.Row
    finally:
        os.umask(old_umask)
    try:
        os.chmod(db, 0o600)
    except OSError:
        pass
    return conn


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# commands

L3_OPERATIONS = frozenset({"read", "update", "delete", "export"})
L3_OUTCOMES = frozenset({
    "done", "ref_unavailable", "approval_pending", "approval_denied", "out_of_scope",
})
L3_REF_RE = re.compile(r"^vault://[a-z0-9-]{1,32}/items/[A-Za-z0-9_-]{1,64}$")


def _l3_pairs(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen.add(key)
    return dict(pairs)


def l3_conclusion(text: str) -> str:
    """Return the canonical pointer-only conclusion, or raise ValueError.

    Design section 4.5: an L3 turn stores {ref, operation, outcome} and no free
    text. The outcome is an enum. Every value is ASCII by grammar, so compact
    sorted JSON is the same canonical form the receiver validated.
    """
    try:
        value = json.loads(text, object_pairs_hook=_l3_pairs,
                           parse_constant=lambda _v: (_ for _ in ()).throw(ValueError("constant")))
    except (ValueError, TypeError, RecursionError):
        raise ValueError("not a JSON object") from None
    if not isinstance(value, dict) or set(value) != {"ref", "operation", "outcome"}:
        raise ValueError("keys must be exactly ref, operation, outcome")
    ref, operation, outcome = value["ref"], value["operation"], value["outcome"]
    if not all(isinstance(v, str) and v for v in (ref, operation, outcome)):
        raise ValueError("values must be strings")
    if not L3_REF_RE.match(ref):
        raise ValueError("ref is not a vault handle")
    if operation not in L3_OPERATIONS:
        raise ValueError("operation is not allowed")
    if outcome not in L3_OUTCOMES:
        raise ValueError("outcome is not an allowed code")
    try:
        for v in (ref, operation, outcome):
            v.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("values must be ASCII") from None
    for _name, pattern in load_secret_patterns():
        if pattern.search(ref) or pattern.search(operation) or pattern.search(outcome):
            raise ValueError("a value matches a secret shape")
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def record(
    data_dir: Path,
    msg_id: str,
    conclusion: str,
    db_path: Path | None = None,
    data_class: str = "",
):
    """Store or replace this message's turn. Returns (peer, thread_root, turn)."""
    if data_class == "L3":
        conclusion = l3_conclusion(conclusion)
    walked = walk_thread(data_dir, msg_id)
    if walked is None:
        raise LookupError("message %r not found under %s" % (msg_id, data_dir / "state"))
    thread_root, turn, peer, message = walked
    created_at = _record_created_at(message) or _now_iso()
    text = cap_conclusion(conclusion)

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR REPLACE INTO turns"
            " (msg_id, peer, thread_root, turn, conclusion, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (msg_id, peer, thread_root, turn, text, created_at),
        )
        # Retention cap: keep the newest 200 turns of this thread.
        conn.execute(
            "DELETE FROM turns WHERE peer = ? AND thread_root = ? AND msg_id NOT IN ("
            "  SELECT msg_id FROM turns WHERE peer = ? AND thread_root = ?"
            "  ORDER BY turn DESC, created_at DESC, msg_id DESC LIMIT ?)",
            (peer, thread_root, peer, thread_root, TURNS_PER_THREAD),
        )
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()
    return peer, thread_root, turn


def has_record(msg_id: str, db_path: Path | None = None) -> bool:
    """True when this message id already has a stored turn."""
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT 1 FROM turns WHERE msg_id = ?", (msg_id,)).fetchone()
        return row is not None
    finally:
        conn.close()


def context(data_dir: Path, msg_id: str, limit: int = 8, db_path: Path | None = None):
    """Return formatted turns of this message's thread, oldest first."""
    walked = walk_thread(data_dir, msg_id)
    if walked is None:
        return []
    thread_root, _turn, peer, _message = walked
    if limit is None or limit <= 0:
        return []

    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT turn, conclusion, created_at FROM turns"
            " WHERE peer = ? AND thread_root = ?"
            " ORDER BY turn DESC, created_at DESC, msg_id DESC LIMIT ?",
            (peer, thread_root, int(limit)),
        ).fetchall()
    finally:
        conn.close()

    lines = []
    for row in reversed(rows):
        lines.append(
            "[turn %d, peer %s, %s] %s"
            % (row["turn"], peer, display_time(row["created_at"]), row["conclusion"])
        )
    return lines


def prune(data_dir: Path, days: int = DEFAULT_RETENTION_DAYS, db_path: Path | None = None):
    """Delete entries older than the retention. Returns the number removed."""
    if days < 0:
        raise ValueError("--days must be >= 0")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT msg_id, created_at FROM turns").fetchall()
        stale = []
        for row in rows:
            parsed = parse_timestamp(row["created_at"])
            if parsed is None:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            if parsed < cutoff:
                stale.append(row["msg_id"])
        if stale:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany("DELETE FROM turns WHERE msg_id = ?", [(m,) for m in stale])
            conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()
    return len(stale)


def stats(data_dir: Path, db_path: Path | None = None) -> dict:
    """Thread and entry counts, oldest/newest entry, and per-thread maxima."""
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT peer, thread_root, turn, created_at FROM turns"
            " ORDER BY peer, thread_root, turn"
        ).fetchall()
    finally:
        conn.close()

    threads: dict[tuple[str, str], dict] = {}
    oldest = None
    newest = None
    for row in rows:
        key = (row["peer"], row["thread_root"])
        item = threads.setdefault(
            key, {"entries": 0, "max_turn": 0, "last": "", "last_dt": None}
        )
        item["entries"] += 1
        item["max_turn"] = max(item["max_turn"], int(row["turn"]))
        parsed = parse_timestamp(row["created_at"])
        if parsed is not None and parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        if parsed is not None and (item["last_dt"] is None or parsed > item["last_dt"]):
            item["last_dt"] = parsed
            item["last"] = row["created_at"]
        if parsed is not None:
            if oldest is None or parsed < oldest[0]:
                oldest = (parsed, row["created_at"])
            if newest is None or parsed > newest[0]:
                newest = (parsed, row["created_at"])

    return {
        "threads": len(threads),
        "entries": len(rows),
        "oldest": oldest[1] if oldest else "",
        "newest": newest[1] if newest else "",
        "per_thread": [
            {
                "peer": peer,
                "thread_root": root,
                "entries": item["entries"],
                "max_turn": item["max_turn"],
                "last": item["last"],
            }
            for (peer, root), item in sorted(threads.items())
        ],
    }


def format_stats(result: dict) -> str:
    lines = [
        "threads: %d" % result["threads"],
        "entries: %d" % result["entries"],
        "oldest: %s" % (result["oldest"] or "-"),
        "newest: %s" % (result["newest"] or "-"),
    ]
    for item in result["per_thread"]:
        lines.append(
            "thread %s/%s: entries %d, max turn %d, last %s"
            % (
                item["peer"],
                item["thread_root"],
                item["entries"],
                item["max_turn"],
                display_time(item["last"]) if item["last"] else "-",
            )
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# loop guard
#
# docs/loop-guard.md states the rules; this is their executable form. A
# responder runs one command per inbound message. Exit 2 means the guard could
# not read what it needed to decide; that is "do not answer", never "allowed".


class GuardUnevaluable(Exception):
    """The guard's inputs could not be read, so no verdict exists."""


def normalise_text(text) -> str:
    """Lowercase text with whitespace and punctuation removed, for R2/R3."""
    if not isinstance(text, str):
        return ""
    return "".join(
        ch
        for ch in text.strip().lower()
        if not ch.isspace() and ch not in PUNCTUATION
    )


def is_acknowledgement(text) -> bool:
    """True only when the whole body is filler: an ack and nothing else."""
    return normalise_text(text) in ACK_NORMS


def _record_kind(record: dict) -> str:
    return str(record.get("kind") or _envelope(record).get("kind") or "")


def _record_from_agent(record: dict) -> str:
    env = _envelope(record)
    return str(env.get("from_agent") or record.get("from_agent") or "")


def _record_author(record: dict, where: str) -> str:
    """The sender a human would name: from_agent when present, else from."""
    agent = _record_from_agent(record)
    if agent:
        return agent
    env = _envelope(record)
    return str(env.get("from") or record.get("from") or "")


_TEXT_FIELDS = ("text", "body", "message")


def _record_text(record: dict) -> str:
    """The message body, from wherever the store put it. Empty when absent."""
    for source in (record, _envelope(record)):
        for field in _TEXT_FIELDS:
            value = source.get(field)
            if isinstance(value, str) and value.strip():
                return value
    return ""


def load_records(data_dir: Path) -> dict:
    """Every record in the store, keyed by msg_id: {msg_id: (record, where)}.

    A missing state directory is unevaluable, not an empty store: treating a
    wrong --data-dir as "nothing was ever answered" would allow every answer.
    """
    state = data_dir / "state"
    if not state.is_dir():
        raise GuardUnevaluable("message store not found under %s" % state)
    records = {}
    for root, where in ((state / "inbox", "inbox"), (state / "outbox", "outbox")):
        if not root.is_dir():
            continue
        try:
            paths = sorted(root.rglob("*.json"))
        except OSError as exc:
            raise GuardUnevaluable("cannot list %s: %s" % (root, exc)) from exc
        for path in paths:
            record = _read_json(path)  # ReadDenied is wrapped by guard()
            if record is None:
                continue
            msg_id = _record_msg_id(record)
            if msg_id and msg_id not in records:
                records[msg_id] = (record, where)
    return records


def _chain(records: dict, msg_id: str) -> list:
    """The in_reply_to chain from msg_id to its root, target first.

    Stops at the last id actually present, like walk_thread: a missing parent
    does not invent a root that is not in the store.
    """
    chain = []
    seen = set()
    current = msg_id
    while current and current not in seen and current in records:
        seen.add(current)
        chain.append(current)
        current = _in_reply_to(records[current][0])
    return chain or [msg_id]


def _root_of(records: dict, msg_id: str) -> str:
    chain = _chain(records, msg_id)
    return chain[-1] if chain else msg_id


def _peer_ids(data_dir: Path, records: dict) -> set:
    """Node ids the store layout names: inbox peer dirs and outbox recipients.

    An author equal to one of these is a responder node even when its name says
    nothing ("mmini2"), which is the common case in this store.
    """
    ids = set()
    inbox = data_dir / "state" / "inbox"
    if inbox.is_dir():
        try:
            ids.update(p.name.lower() for p in inbox.iterdir() if p.is_dir())
        except OSError:
            pass
    for record, where in records.values():
        if where != "outbox":
            continue
        recipient = str(_envelope(record).get("to") or record.get("peer") or "")
        if recipient:
            ids.add(recipient.lower())
    return ids


def is_person(author: str, peer_ids: set) -> bool:
    """R5's test: empty and "operator" are people; peer nodes and role names are not."""
    value = (author or "").strip()
    if not value:
        return True
    lowered = value.lower()
    if lowered == "operator":
        return True
    if lowered in peer_ids:
        return False
    return not any(marker in lowered for marker in AGENT_MARKERS)


def _sort_time(record: dict):
    parsed = parse_timestamp(_record_created_at(record))
    if parsed is not None:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return (0, parsed.timestamp())
    # An unparseable timestamp sorts last: it is more likely new than not, and
    # counting it toward the tripwire is the safe direction.
    return (1, 0.0)


def guard(
    data_dir: Path,
    msg_id: str,
    db_path: Path | None = None,
    cap: int = DEFAULT_BUDGET_CAP,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    check_text: str | None = None,
    max_turn: int = DEFAULT_MAX_TURN,
):
    """Decide whether one inbound message may be answered unattended.

    Returns (verdict, rule, reason, facts). Raises GuardUnevaluable when the
    store or the memory database cannot be read; the caller must not turn that
    into permission to answer.
    """
    try:
        return _guard(data_dir, msg_id, db_path, cap, window_minutes, check_text, max_turn)
    except GuardUnevaluable:
        raise
    except ReadDenied as exc:
        raise GuardUnevaluable("cannot read the store: %s" % exc) from exc
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise GuardUnevaluable(str(exc)) from exc


def _guard(data_dir, msg_id, db_path, cap, window_minutes, check_text, max_turn):
    facts = {}

    record, where = find_message(data_dir, msg_id)
    if record is None:
        raise GuardUnevaluable(
            "message %r not found under %s" % (msg_id, data_dir / "state")
        )
    kind = _record_kind(record)
    facts["kind"] = kind

    # Order: R2, R5, R4, A5, R7, R6, A6, R3. The cheap checks that need only
    # this one record run first; R5/R7 then read the thread but not the
    # database; R4 and R1 open the memory database; A5 is a length check;
    # R6 is the most expensive because it reads every outbox record, so it
    # runs last among the store checks; R3 judges our own draft rather than
    # the inbound message and so comes last.

    # R2 — receipts are not mail. A receipt exists to acknowledge; answering
    # it is the mutual-acknowledgement loop. The text arm catches a plain
    # message whose body is an acknowledgement.
    if kind.strip().lower().startswith("receipt"):
        return "deny", "R2", "message kind %r is a receipt, not mail" % kind, facts
    if is_acknowledgement(_record_text(record)):
        return "deny", "R2", "message text is only an acknowledgement", facts

    walked = walk_thread(data_dir, msg_id)
    if walked is None:
        raise GuardUnevaluable("message %r disappeared from the store" % msg_id)
    thread_root, depth, peer, message = walked
    facts["thread_depth"] = depth

    records = load_records(data_dir)
    peer_ids = _peer_ids(data_dir, records)
    root_record, root_where = records.get(thread_root, (message, where))
    root_from_agent = _record_from_agent(root_record)
    root_author = root_from_agent or _record_author(root_record, root_where)
    facts["root_author"] = root_author
    facts["root_from_agent"] = root_from_agent

    # R5 — the sender must be a person. Two agents deriving authority from each
    # other have none. This judges the sender and NOT the thread root: threading
    # is routinely incomplete (an adapter that answers without --reply-to breaks
    # the chain), and a root-based test then denies a human's legitimate
    # follow-up — measured on a real Mate thread, where the root of the chain
    # became the responder's own unthreaded answer.
    sender = _record_from_agent(message) or _record_author(message, where)
    facts["sender"] = sender
    if where == "outbox" or not is_person(sender, peer_ids):
        return "deny", "R5", "sender is an agent, not a person", facts
    # ... and the thread it sits in must have been started by a person. Both
    # halves are needed: an agent may not answer an agent, and a human's message
    # inside an agent-started thread is still agent-to-agent traffic with extra
    # steps. Adapters that do not pass --from-agent stamp "operator" on their
    # own sends, so the root test is what catches them.
    if root_where == "outbox" or not is_person(root_author, peer_ids):
        return "deny", "R5", "thread root is an agent's message", facts

    # R4 — the memory database is this node's record of the turns it took. The
    # question is whether THIS message was answered, not whether the thread has
    # any turn: a thread with turns is a conversation.
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT msg_id FROM turns WHERE peer = ? AND thread_root = ?",
            (peer, thread_root),
        ).fetchall()
    finally:
        conn.close()
    our_turn_ids = {str(row["msg_id"]) for row in rows}
    facts["our_turns"] = len(our_turn_ids)
    chain = _chain(records, msg_id)
    facts["thread_depth"] = len(chain)
    # R4 - answer once per message. A recorded turn for this exact message
    # means we answered it already. Turns elsewhere in the thread are normal:
    # that is a conversation, and denying it would make every follow-up
    # unanswerable after the first reply.
    if msg_id in our_turn_ids:
        return "deny", "R4", "this message was already answered", facts
    # A5 - the round cap. A thread that has run this long between agents is a
    # loop even when every hop looked legitimate; past the cap the responder
    # acknowledges and says nothing else.
    if max_turn and len(chain) > max_turn:
        return (
            "deny",
            "A5",
            "thread depth %d has reached the round cap (%d): acknowledge only"
            % (len(chain), max_turn),
            facts,
        )

    # R7 — tripwire. Every message whose chain roots at this thread, both
    # directions, ordered by created_at. Our own outbox rows are agent turns.
    members = []
    for member_id, (member_record, member_where) in records.items():
        # The message under evaluation is not one of the turns before it: a
        # person's own message must never be counted as evidence against them.
        if member_id == msg_id:
            continue
        if _root_of(records, member_id) != thread_root:
            continue
        author = _record_author(member_record, member_where)
        person = member_where != "outbox" and is_person(author, peer_ids)
        members.append((_sort_time(member_record), author, person))
    members.sort(key=lambda item: item[0])
    last_three = members[-3:]
    facts["last_three_authors"] = [author for _, author, _ in last_three]
    if len(last_three) == 3 and all(not person for _, _, person in last_three):
        return (
            "deny",
            "R7",
            "the last three messages on this thread are all from agents",
            facts,
        )

    # R6 — per-peer budget from the outbox. This is the expensive read, hence
    # last: it walks every outbox record, not just this thread.
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=max(window_minutes, 0))
    sends = 0
    for member_record, member_where in records.values():
        if member_where != "outbox":
            continue
        recipient = str(
            _envelope(member_record).get("to") or member_record.get("peer") or ""
        )
        if recipient != peer:
            continue
        created = parse_timestamp(_record_created_at(member_record))
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        # An unparseable timestamp counts: under-counting a send is the unsafe
        # direction for a budget.
        if created is None or created >= cutoff:
            sends += 1
    facts["peer_sends_in_window"] = sends
    if sends >= cap:
        return (
            "deny",
            "R6",
            "peer %s has %d send%s in the last %d minute%s (cap %d)"
            % (
                peer,
                sends,
                "" if sends == 1 else "s",
                window_minutes,
                "" if window_minutes == 1 else "s",
                cap,
            ),
            facts,
        )

    # R3 — the draft check. It judges what we are about to send, not the
    # message we were given, so it runs after every inbound-message rule.
    if check_text is not None:
        leaked = find_secret(check_text)
        facts["secret_verdict"] = leaked or "clean"
        if leaked:
            return "deny", "A6", "draft text contains a %s" % leaked, facts
        ack = is_acknowledgement(check_text)
        facts["text_verdict"] = "acknowledgement" if ack else "substantive"
        if ack:
            return "deny", "R3", "draft text is only an acknowledgement", facts

    return "allow", None, "", facts


# --------------------------------------------------------------------------
# CLI


class _Parser(argparse.ArgumentParser):
    """An argument error never repeats a caller's value.

    A canary passed by mistake on a command line would otherwise land in the
    error text, and from there in a log. The S1 L3 refusals follow the same rule:
    the reason names the rule, never the value that failed it. Messages that only
    name an option ("the following arguments are required: --msg-id") keep their
    text -- those are how a missing flag is diagnosed.
    """

    # argparse can print a caller's value in almost any message. Only these two
    # shapes are rebuilt from the parser's own option names, so they cannot
    # carry anything the caller typed, and they are the ones that say which flag
    # is missing.
    SAFE = re.compile(
        r"^(?:the following arguments are required: -{1,2}[A-Za-z0-9_-]+"
        r"(?:, -{1,2}[A-Za-z0-9_-]+)*"
        r"|argument -{1,2}[A-Za-z0-9_-]+: expected one argument)$")

    def error(self, message):
        self.print_usage(sys.stderr)
        if not self.SAFE.match(message):
            message = "invalid arguments"
        self.exit(2, "%s: error: %s\n" % (self.prog, message))


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="a2a_mem.py",
        description="Adapter-side A2A conversation memory.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ctx = sub.add_parser("context", help="print the last turns of a message's thread")
    ctx.add_argument("--msg-id", required=True)
    ctx.add_argument("--data-dir")
    ctx.add_argument("--db", help="memory database (default $A2A_MEM_DB)")
    ctx.add_argument("--limit", type=int, default=8)

    rec = sub.add_parser("record", help="store the conclusion for one message")
    rec.add_argument("--msg-id", required=True)
    rec.add_argument("--conclusion")
    rec.add_argument("--conclusion-file", help="read the conclusion from a file ('-' for stdin)")
    rec.add_argument("--data-class", choices=("", "L3"), default="",
                     help="L3 stores the pointer-only conclusion {ref, operation, outcome}")
    rec.add_argument("--data-dir")
    rec.add_argument("--db")

    has = sub.add_parser("has", help="exit 0 when this message id already has a turn")
    has.add_argument("--msg-id", required=True)
    has.add_argument("--db")

    scn = sub.add_parser(
        "scan", help="classify text: 0 clean, 3 secret shape, 4 acknowledgement, 2 unreadable"
    )
    # Text never travels on argv: a canary on a command line is visible to every
    # process on the host. The file is required, and '-' means stdin.
    scn.add_argument(
        "--text-file", required=True, help="read the text from a file ('-' for stdin)"
    )
    scn.add_argument(
        "--patterns", help="pattern file (default the shared internal/l3scan/patterns.json)"
    )
    scn.add_argument("--json", action="store_true", dest="as_json")

    prn = sub.add_parser("prune", help="delete entries older than the retention")
    prn.add_argument("--data-dir")
    prn.add_argument("--db")
    prn.add_argument("--days", type=int, default=DEFAULT_RETENTION_DAYS)

    stt = sub.add_parser("stats", help="show store statistics")
    stt.add_argument("--data-dir")
    stt.add_argument("--db")

    grd = sub.add_parser(
        "guard", help="decide whether an unattended responder may answer a message"
    )
    grd.add_argument("--msg-id", required=True)
    grd.add_argument("--data-dir")
    grd.add_argument("--db")
    grd.add_argument("--cap", type=int, default=None)
    grd.add_argument(
        "--window-minutes", type=int, default=DEFAULT_WINDOW_MINUTES
    )
    grd.add_argument("--max-turn", type=int, default=DEFAULT_MAX_TURN)
    grd.add_argument(
        "--check-text",
        help="also deny when this draft is nothing but an acknowledgement",
    )
    grd.add_argument(
        "--check-text-file",
        help="read the draft from a file ('-' for stdin) instead of argv",
    )
    # dest is as_json so it does not shadow the json module used below.
    grd.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    # argparse turns --data-dir into args.data_dir; reading the dashed name
    # returns None and silently falls back to the OS default, which is how the
    # first version of this CLI looked in the wrong store.
    data_dir = resolve_data_dir(getattr(args, "data_dir", None))
    db_override = getattr(args, "db", None)
    db_path = Path(db_override).expanduser() if db_override else None

    try:
        if args.command == "context":
            for line in context(data_dir, args.msg_id, args.limit, db_path):
                print(line)
            return 0

        if args.command == "record":
            conclusion = args.conclusion
            if args.data_class == "L3":
                # The pointer-only conclusion travels on stdin only: a canary
                # must not appear on a command line (design section 4.5).
                if args.conclusion is not None or args.conclusion_file != "-":
                    print("record: L3 needs --conclusion-file - and no --conclusion",
                          file=sys.stderr)
                    return RECORD_EXIT_L3_SHAPE
                try:
                    stream = getattr(sys.stdin, "buffer", sys.stdin)
                    raw = stream.read()
                    conclusion = raw.decode("utf-8", "strict") if isinstance(raw, bytes) else raw
                except (OSError, ValueError) as exc:
                    print("record: cannot read the conclusion: %s" % exc, file=sys.stderr)
                    return RECORD_EXIT_L3_SHAPE
            elif args.conclusion_file:
                if args.conclusion_file == "-":
                    conclusion = sys.stdin.read()
                else:
                    with open(args.conclusion_file, encoding="utf-8") as source:
                        conclusion = source.read()
            if not conclusion:
                print("record: --conclusion or --conclusion-file is required", file=sys.stderr)
                return 2
            try:
                peer, root, turn = record(data_dir, args.msg_id, conclusion, db_path,
                                          args.data_class)
            except ValueError as exc:
                if args.data_class != "L3":
                    raise
                print("record: L3 conclusion refused: %s" % exc, file=sys.stderr)
                return RECORD_EXIT_L3_SHAPE
            print("recorded %s turn %d for %s/%s" % (args.msg_id, turn, peer, root))
            return 0

        if args.command == "has":
            return 0 if has_record(args.msg_id, db_path) else 1

        if args.command == "scan":
            try:
                if args.text_file == "-":
                    text = _stdin_text()
                else:
                    # Bytes, then strict UTF-8: read_text() would translate CRLF
                    # and lone CR to LF, so a pattern containing \r\n would match
                    # the stdin branch and miss the file branch.
                    text = Path(args.text_file).read_bytes().decode("utf-8")
            except (OSError, ValueError) as exc:
                print("a2a-mem: cannot read the text to scan: %s" % exc, file=sys.stderr)
                return SCAN_EXIT_UNEVALUABLE
            code, name = scan_text(text, args.patterns)
            if getattr(args, "as_json", False):
                print(json.dumps({"verdict": {SCAN_EXIT_CLEAN: "clean",
                                              SCAN_EXIT_SECRET: "secret",
                                              SCAN_EXIT_ACK: "acknowledgement"}[code],
                                  "pattern": name}, sort_keys=True))
            elif code == SCAN_EXIT_SECRET:
                print("secret: %s" % name)
            elif code == SCAN_EXIT_ACK:
                print("acknowledgement")
            else:
                print("clean")
            return code

        if args.command == "prune":
            removed = prune(data_dir, args.days, db_path)
            print("pruned %d entr%s" % (removed, "y" if removed == 1 else "ies"))
            return 0

        if args.command == "stats":
            print(format_stats(stats(data_dir, db_path)))
            return 0

        if args.command == "guard":
            check_text = args.check_text
            if args.check_text_file:
                if args.check_text_file == "-":
                    check_text = sys.stdin.read()
                else:
                    with open(args.check_text_file, encoding="utf-8") as source:
                        check_text = source.read()
            verdict, rule, reason, facts = guard(
                data_dir,
                args.msg_id,
                db_path,
                int(os.environ.get("A2A_R6_CAP", DEFAULT_BUDGET_CAP)) if args.cap is None else args.cap,
                args.window_minutes,
                check_text,
                args.max_turn,
            )
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "verdict": verdict,
                            "rule": rule,
                            "reason": reason,
                            "facts": facts,
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                )
            elif verdict == "allow":
                print("ALLOW")
            else:
                print("DENY %s: %s" % (rule, reason))
            return GUARD_EXIT_ALLOW if verdict == "allow" else GUARD_EXIT_DENY
    except GuardUnevaluable as exc:
        # Distinct from "deny": there is no verdict, so the responder must not
        # treat this as permission. The prompt checks for exit 2 explicitly.
        print("guard could not be evaluated: %s" % exc, file=sys.stderr)
        return GUARD_EXIT_UNEVALUABLE
    except ScanUnevaluable as exc:
        # Fail closed: no pattern file, no scan. Never "clean" by default.
        print("a2a-mem: scan could not be evaluated: %s" % exc, file=sys.stderr)
        return SCAN_EXIT_UNEVALUABLE
    except ReadDenied as exc:
        print("a2a-mem: cannot read the store: %s" % exc, file=sys.stderr)
        print(
            "a2a-mem: the daemon writes records mode 0600; run this with sudo, "
            "or point --data-dir at a store you own",
            file=sys.stderr,
        )
        return 2

    except LookupError as exc:
        print("a2a-mem: %s" % exc, file=sys.stderr)
        return 1
    except (sqlite3.Error, OSError, ValueError) as exc:
        print("a2a-mem: %s" % exc, file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
