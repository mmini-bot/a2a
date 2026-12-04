#!/usr/bin/env python3
"""Batch twenty-seven evidence: one revert per rule, and the test that must fail.

The batch claims three things about the ceremony, and this script proves each
one is really held by the code and really asserted by a test: copy the tree,
revert exactly that rule by string replacement, run the one test that is
supposed to catch it, and fail loudly if the test still passes.

  H1  every signing step names the ceremony's own data directory
  G1  the ceremony's own chain starts at genesisSeq, on every machine
  B1  the record is bound to the deployment's roster hash

Usage: scripts/batch27-red.py [H1 G1 B1]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red27"
LOGS = str(ROOT / "batch27")
GOCACHE = "/tmp/red27/.gocache"

TOP_BATCH = re.compile(r"^batch\d+$")
REPORT = re.compile(r"^BATCH-.*\.md$")


def ignore_evidence(dirname, names):
    return [n for n in names
            if n == ".gocache" or REPORT.match(n)
            or (TOP_BATCH.match(n) and os.path.isdir(os.path.join(dirname, n)))]


def fresh_copy(name):
    root = os.path.join(WORK, name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    shutil.copytree(SRC, root, ignore=ignore_evidence)
    return root


def edit(root, rel, old, new):
    p = os.path.join(root, rel)
    s = open(p).read()
    if s.count(old) != 1:
        raise SystemExit("pattern %r appears %d times in %s, want 1" % (old[:70], s.count(old), rel))
    open(p, "w").write(s.replace(old, new))


def run(root, pkg, test):
    env = dict(os.environ)
    env["GOCACHE"] = GOCACHE
    env["GOFLAGS"] = "-mod=vendor"
    p = subprocess.run(["go", "test", "./" + pkg, "-count=1", "-run", test, "-v"],
                       cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


HERMETIC = "TestCeremonyIsHermeticAgainstADeploymentAtAnySeq"

# item -> (package, test, file, old, new, what the revert reinstates)
ITEMS = {
    "H1": ("test/acceptance", HERMETIC, "internal/selftest/selftest.go",
           '\treturn c.run(append(args, "--data-dir", dir)...)',
           "\t_ = dir\n\treturn c.run(args...)",
           "the signing steps name no data directory, so the CLI resolves the host's "
           "(A2A_DATA_DIR here) and signs on top of the deployment's roster"),
    "G1": ("test/acceptance", HERMETIC, "internal/selftest/selftest.go",
           "const genesisSeq uint64 = 1",
           "const genesisSeq uint64 = 2",
           "the ceremony's own chain is claimed to start at seq 2"),
    "B1": ("test/acceptance", HERMETIC, "internal/cli/selftest.go",
           "\t\tRosterHash: nodeRosterHash(*dd)})",
           "\t\tRosterHash: \"\"})",
           "the record is written bound to no roster"),
}


def main():
    os.makedirs(LOGS, exist_ok=True)
    os.makedirs(GOCACHE, exist_ok=True)
    want = sys.argv[1:] or sorted(ITEMS)
    bad = []
    for name in want:
        pkg, test, rel, old, new, what = ITEMS[name]
        root = fresh_copy(name)
        edit(root, rel, old, new)
        rc, out = run(root, pkg, test)
        log = os.path.join(LOGS, "item%s-red.txt" % name)
        with open(log, "w") as f:
            f.write("Reverted: %s\nFile: %s\nTest: %s (./%s)\n\n$ go test ./%s -run %s\n%s\nexit=%d\n"
                    % (what, rel, test, pkg, pkg, test, out, rc))
            f.write("\nverdict: %s\n" % (
                "the test fails on the reverted rule, as it must" if rc != 0
                else "UNEXPECTED: the test still passes with the rule reverted"))
        print("item%s: %s" % (name, "ok" if rc != 0 else "NOT PROVED"))
        if rc == 0:
            bad.append(name)
    if bad:
        raise SystemExit("not proved: %s" % ", ".join(bad))


if __name__ == "__main__":
    main()
