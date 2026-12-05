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
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CONCLUSION_MAX = 500
TURNS_PER_THREAD = 200
DEFAULT_RETENTION_DAYS = 30
BUSY_TIMEOUT_MS = 5000
ELLIPSIS = "\u2026"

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


def record(
    data_dir: Path,
    msg_id: str,
    conclusion: str,
    db_path: Path | None = None,
):
    """Store or replace this message's turn. Returns (peer, thread_root, turn)."""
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
# CLI


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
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
    rec.add_argument("--conclusion", required=True)
    rec.add_argument("--data-dir")
    rec.add_argument("--db")

    prn = sub.add_parser("prune", help="delete entries older than the retention")
    prn.add_argument("--data-dir")
    prn.add_argument("--db")
    prn.add_argument("--days", type=int, default=DEFAULT_RETENTION_DAYS)

    stt = sub.add_parser("stats", help="show store statistics")
    stt.add_argument("--data-dir")
    stt.add_argument("--db")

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
            peer, root, turn = record(data_dir, args.msg_id, args.conclusion, db_path)
            print("recorded %s turn %d for %s/%s" % (args.msg_id, turn, peer, root))
            return 0

        if args.command == "prune":
            removed = prune(data_dir, args.days, db_path)
            print("pruned %d entr%s" % (removed, "y" if removed == 1 else "ies"))
            return 0

        if args.command == "stats":
            print(format_stats(stats(data_dir, db_path)))
            return 0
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
