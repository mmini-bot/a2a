#!/usr/bin/env python3
"""Batch thirty-one red evidence.

Each item's rule is reverted, one item at a time, in its own copy of the tree,
and the tests that carry the item must FAIL. A revert that leaves the tests
passing is reported loudly: a test that passes on both trees says nothing.

The "before" side of this batch cannot be built on this host at all: a platform
that cannot sync a directory does not exist on Linux, and the seam that fakes
one is part of the change. So - exactly as in batch thirty - the revert is the
rule itself: the old verdict (dir-sync-unsupported is a failed write), the old
doctor row (a mismatch fails, and journal-only has no sentence), the missing
health field, and a tolerant wrapper that swallows a real failure.

Usage: python3 scripts/batch31-red.py [item1 item4 ...]   (default: all)
"""
import os
import shutil
import subprocess
import sys

MODULE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../a2a
OUT = os.path.join(os.path.dirname(MODULE), "batch31")
WORK = "/tmp/a2a-red31"
GOCACHE = os.path.join(os.path.dirname(MODULE), ".gocache")

VERDICT = (
    'func verdict(err error) (Durability, error) {\n'
    '\tswitch {\n'
    '\tcase errors.Is(err, ErrDirSyncUnsupported):\n'
    '\t\treturn DurabilityJournalOnly, nil\n'
    '\tcase err != nil:\n'
    '\t\treturn DurabilityFull, err\n'
    '\t}\n'
    '\treturn DurabilityFull, nil\n'
    '}'
)

# (name, edits, tests)
#   edits: (file relative to MODULE, exact text, replacement, expected count)
#   tests: (package, -run regex)
ITEMS = [
    ("item1", [
        # The write helpers return the platform's inability as an error again:
        # every caller treats it as a failed write, and init cannot create a
        # node (the reported symptom).
        ("internal/fsutil/fsutil.go",
         VERDICT,
         'func verdict(err error) (Durability, error) {\n'
         '\treturn DurabilityFull, err\n'
         '}',
         1),
    ], [
        ("internal/fsutil", "TestAPlatformWithoutDirSyncReportsJournalOnly"),
        ("internal/cli", "TestAPlatformWithoutDirSyncWritesAndSaysJournalOnly"),
    ]),
    ("item2", [
        # The doctor row is the platform gate it was: journal-only fails, and
        # the sentence an operator needs is gone.
        ("internal/doctor/doctor.go",
         '\tcase fsutil.DurabilityJournalOnly:\n'
         '\t\trep.add(name, Warn, "%s: a crash may undo the last rename; the bytes are on disk", d)',
         '\tcase fsutil.DurabilityJournalOnly:\n'
         '\t\trep.add(name, Fail, "%s: this platform cannot sync a directory", d)',
         1),
    ], [
        ("internal/cli", "TestAPlatformWithoutDirSyncWritesAndSaysJournalOnly"),
    ]),
    ("item3", [
        # health stops reporting the promise: the operator and the peers see
        # nothing, and the node's durability is unrecorded again.
        ("internal/daemon/local.go",
         '\t\t"durability": n.st.Durability(),\n',
         '',
         1),
    ], [
        ("internal/cli", "TestAPlatformWithoutDirSyncWritesAndSaysJournalOnly"),
    ]),
    ("item4", [
        # The tolerant path swallows every error, including a real failed sync
        # on a platform that has one: "written, degraded" and "not written"
        # become the same answer.
        ("internal/fsutil/fsutil.go",
         VERDICT,
         'func verdict(err error) (Durability, error) {\n'
         '\t_ = err\n'
         '\treturn DurabilityJournalOnly, nil\n'
         '}',
         1),
    ], [
        ("internal/fsutil", "TestAFailedDirectorySyncOnASyncingPlatformIsStillAnError"),
    ]),
    ("item5", [
        # The same rule as item1, seen from the node init leaves behind: with
        # the error back, the node is never created, so there is nothing to
        # show a roster for and no second init to refuse.
        ("internal/fsutil/fsutil.go",
         VERDICT,
         'func verdict(err error) (Durability, error) {\n'
         '\treturn DurabilityFull, err\n'
         '}',
         1),
    ], [
        ("internal/cli", "TestInitOnAPlatformWithoutDirSyncLeavesAUsableNode"),
    ]),
]


def _ignore(directory, names):
    # Only the report directories and files at the tree root: a "batch*" filter
    # would also drop every batchNN_test.go, and then every item would look red
    # because no test ran (batch twenty-two's pitfall).
    if os.path.abspath(directory) != os.path.abspath(MODULE):
        return set()
    skip = set()
    for n in names:
        if n == ".gocache" or n.startswith("BATCH-"):
            skip.add(n)
        elif n.startswith("batch") and n[5:].isdigit():
            skip.add(n)
    return skip


def fresh(dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(MODULE, dst, ignore=_ignore)


def main(argv):
    wanted = argv[1:] or [name for name, _, _ in ITEMS]
    os.makedirs(OUT, exist_ok=True)
    failures = []
    for name, edits, tests in ITEMS:
        if name not in wanted:
            continue
        dst = os.path.join(WORK, name)
        fresh(dst)
        for rel, old, new, count in edits:
            path = os.path.join(dst, rel)
            s = open(path).read()
            if s.count(old) != count:
                failures.append("%s: pattern occurs %d times in %s, want %d: %r"
                                % (name, s.count(old), rel, count, old[:80]))
                break
            open(path, "w").write(s.replace(old, new))
        else:
            log = ["# %s: the rule reverted, the item's tests must fail" % name]
            all_failed = True
            for pkg, run in tests:
                p = subprocess.run(["go", "test", "./" + pkg, "-run", run, "-count=1", "-v"],
                                   cwd=dst, capture_output=True, text=True,
                                   env=dict(os.environ, GOCACHE=GOCACHE))
                out = (p.stdout or "") + (p.stderr or "")
                log.append("\n$ go test ./%s -run '%s' -count=1\nexit %d\n%s" % (pkg, run, p.returncode, out.strip()))
                red = p.returncode != 0 and "build failed" not in out and "[build failed]" not in out
                if not red:
                    all_failed = False
                    failures.append("%s: %s -run '%s' did not fail with the rule reverted (exit %d)"
                                    % (name, pkg, run, p.returncode))
            with open(os.path.join(OUT, name + "-red.txt"), "w") as f:
                f.write("\n".join(log) + "\n")
            print("%s: %s" % (name, "RED (as required)" if all_failed else "NOT RED - see the log"))
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print("  " + f)
        return 1
    print("\nall items red as required")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
