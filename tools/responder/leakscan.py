#!/usr/bin/env python3
"""Find a canary in a tree, in the encodings a sink can hold it in.

The L3 evidence run (design section 4.7 test 15) seeds one canary into every
sink the responder touches - journal, memory database and its WAL, audit log,
daemon inbox/outbox/blob stores, stderr captures, evidence files and child
argv - and requires each sink to be detected. A scanner that only greps the raw
string would miss a canary that a sink base64-encoded, JSON-escaped or clipped.

This is an evidence tool, not a boundary: the boundary is the scan before the
write. It reports a hit with the sink path, the encoding and the offset, and it
never prints the canary itself.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path

# A truncated canary is still evidence: a sink that clipped a value at 4000
# bytes leaves at least this much of it. Eight characters is short enough to
# catch a clip and long enough not to fire on ordinary text.
MIN_TRUNCATED = 8


def variants(canary: str):
    raw = canary.encode("utf-8")
    out = [("raw", raw)]
    out.append(("base64", base64.b64encode(raw)))
    out.append(("base64url", base64.urlsafe_b64encode(raw)))
    escaped = json.dumps(canary, ensure_ascii=True)[1:-1].encode("ascii")
    if escaped != raw:
        out.append(("json_escaped", escaped))
    if len(canary) >= MIN_TRUNCATED:
        out.append(("truncated_half", canary[:len(canary) // 2].encode("utf-8")))
        out.append(("truncated_head", canary[:MIN_TRUNCATED].encode("utf-8")))
    return out


def find_in(path: Path, canary: str):
    """Return [(encoding, offset)] for one file; empty when clean."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    hits = []
    for encoding, needle in variants(canary):
        if not needle:
            continue
        offset = data.find(needle)
        if offset >= 0:
            hits.append((encoding, offset))
    return hits


def scan(root, canary, skip=()):
    """Walk root and return [(path, encoding, offset)] for every hit."""
    root = Path(root)
    results = []
    if root.is_file():
        paths = [root]
    else:
        paths = []
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if Path(base, d) not in skip]
            paths.extend(Path(base, name) for name in files)
    for path in paths:
        for encoding, offset in find_in(path, canary):
            results.append((str(path), encoding, offset))
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="find a canary in a tree")
    parser.add_argument("--canary-file", required=True,
                        help="read the canary from a file ('-' for stdin)")
    parser.add_argument("--root", action="append", required=True,
                        help="file or directory to scan; repeatable")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    if args.canary_file == "-":
        canary = sys.stdin.read().strip()
    else:
        try:
            canary = Path(args.canary_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            print("leakscan: cannot read the canary: %s" % exc, file=sys.stderr)
            return 2
    if not canary:
        print("leakscan: empty canary", file=sys.stderr)
        return 2

    hits = []
    for root in args.root:
        hits.extend(scan(root, canary))
    if args.as_json:
        print(json.dumps([{"path": path, "encoding": enc, "offset": off}
                          for path, enc, off in hits], sort_keys=True))
    else:
        for path, enc, off in hits:
            print("%s: %s at %d" % (path, enc, off))
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
