#!/usr/bin/env python3
"""Fail when a tracked text file contains CJK characters.

The repository is English only: prose, comments, docstrings and string
literals. Prose that drifts back into another language is invisible in review
until someone cannot read it, so this gate reads the tree instead of trusting
the diff.

What is scanned: every file `git ls-files` reports, which is every tracked file
including Markdown, Go, Python and shell. Nothing is skipped by extension, so a
comment cannot hide in a file the scanner forgot.

What is excluded, and why:
  vendor/            third-party code, not ours to edit;
  scripts/testdata/  this checker's own fixtures, which must contain CJK to
                     prove that the checker still catches it;
  binary files       no NUL byte in the first 8 KiB and valid UTF-8 required.
                     A file that is not text has no prose to police.

CJK means the Unicode blocks for Chinese, Japanese and Korean text, plus the
fullwidth forms that accompany them: CJK symbols and punctuation, Hiragana,
Katakana, Bopomofo, Hangul, CJK Unified Ideographs (including extensions A and
B-F), CJK compatibility ideographs and compatibility forms. Accented Latin,
Greek, Cyrillic and the like are not CJK and are not flagged.

Exit codes: 0 clean, 1 findings, 2 the tree could not be read (not a git
repository, git missing, unreadable file).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# Inclusive code point ranges that count as CJK.
CJK_RANGES = (
    (0x2E80, 0x2EFF),    # CJK Radicals Supplement
    (0x2F00, 0x2FDF),    # Kangxi Radicals
    (0x3000, 0x303F),    # CJK Symbols and Punctuation
    (0x3040, 0x30FF),    # Hiragana and Katakana
    (0x3100, 0x312F),    # Bopomofo
    (0x31A0, 0x31BF),    # Bopomofo Extended
    (0x31F0, 0x31FF),    # Katakana Phonetic Extensions
    (0x3400, 0x4DBF),    # CJK Unified Ideographs Extension A
    (0x4E00, 0x9FFF),    # CJK Unified Ideographs
    (0xA960, 0xA97F),    # Hangul Jamo Extended-A
    (0xAC00, 0xD7AF),    # Hangul Syllables
    (0xF900, 0xFAFF),    # CJK Compatibility Ideographs
    (0xFE30, 0xFE4F),    # CJK Compatibility Forms
    (0xFF00, 0xFFEF),    # Halfwidth and Fullwidth Forms
    (0x20000, 0x2FA1F),  # CJK Unified Ideographs Extension B-F and supplement
)

EXCLUDED_PREFIXES = ("vendor/", "scripts/testdata/")

BINARY_SNIFF_BYTES = 8192


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    column: int
    char: str

    def describe(self) -> str:
        name = unicodedata.name(self.char, "UNNAMED")
        return "%s:%d:%d U+%04X %s" % (
            self.path, self.line, self.column, ord(self.char), name)


def is_cjk(char: str) -> bool:
    point = ord(char)
    return any(low <= point <= high for low, high in CJK_RANGES)


def is_excluded(relative: str) -> bool:
    return relative.startswith(EXCLUDED_PREFIXES)


def is_binary(data: bytes) -> bool:
    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def scan_text(text: str, path: str) -> list[Finding]:
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        for offset, char in enumerate(line, 1):
            if is_cjk(char):
                findings.append(Finding(path, number, offset, char))
    return findings


def repo_root(start: Path) -> Path:
    result = subprocess.run(
        ["git", "-C", str(start), "rev-parse", "--show-toplevel"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "not a git repository: %s: %s"
            % (start, result.stderr.decode("utf-8", "replace").strip())
        )
    return Path(result.stdout.decode("utf-8").strip())


def iter_tracked_files(root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--full-name"],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "git ls-files failed in %s: %s"
            % (root, result.stderr.decode("utf-8", "replace").strip())
        )
    names = result.stdout.split(b"\0")
    return [root / name.decode("utf-8") for name in names if name]


def check(root: Path, files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for path in files:
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:
            relative = path.as_posix()
        if is_excluded(relative):
            continue
        data = path.read_bytes()
        if is_binary(data):
            continue
        findings.extend(scan_text(data.decode("utf-8"), relative))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail if a tracked text file contains CJK characters.")
    parser.add_argument(
        "--root", default=".", help="repository root (default: the current directory)")
    parser.add_argument(
        "--verbose", action="store_true", help="print the number of files scanned")
    parser.add_argument(
        "files", nargs="*", help="scan these paths instead of the tracked tree")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    try:
        if args.files:
            files = [Path(name).resolve() for name in args.files]
        else:
            root = repo_root(root)
            files = iter_tracked_files(root)
        findings = check(root, files)
    except (OSError, RuntimeError) as exc:
        print("english-only: %s" % exc, file=sys.stderr)
        return 2

    if findings:
        for finding in findings:
            print("FAIL %s" % finding.describe())
        files_with_hits = {finding.path for finding in findings}
        print("english-only: %d finding(s) in %d file(s)"
              % (len(findings), len(files_with_hits)))
        return 1
    if args.verbose:
        print("english-only: OK (%d tracked paths, vendor/ and fixtures excluded)"
              % len(files))
    else:
        print("english-only: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
