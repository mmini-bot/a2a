#!/usr/bin/env python3
"""Batch twenty-eight evidence: one revert per rule, and the test that must fail.

Five rules are claimed. For each one this script copies the tree, reverts
exactly that rule by string replacement, runs the test that is supposed to
catch it, and fails loudly if the test still passes.

  R1  the daemon creates run/ when it is absent, before it takes the lock
  R2  the record carries the time it was written
  R3  a record that cannot be written does not stop the daemon
  R4  doctor reports that record as unavailable, not as absent
  R5  the built binary's whole record lifetime, including the start with no
      run/ (the acceptance test)

Usage: scripts/batch28-red.py [R1 R2 ...]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/var/lib/warden/profiles/warden/cache/scratch/red28"
LOGS = str(ROOT / "batch28")
GOCACHE = os.path.join(WORK, ".gocache")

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


MKDIR_RUN = """	// run/ is the one directory a start has to write before anything else: it
	// holds the lock, the local API address and the run record. `a2a init`
	// creates it, but a data directory restored from a backup, or one whose
	// run/ was removed because a previous daemon would not stop, does not have
	// it - and a start there used to die taking the lock, before the run
	// record this batch is about could be written. Create it first (batch
	// twenty-eight).
	if err := os.MkdirAll(filepath.Join(dataDir, "run"), 0o700); err != nil {
		return cfgErr(fmt.Errorf("run directory: %w", err))
	}
"""

NOT_FATAL = """	if err := n.writeRunFiles(ln.Addr()); err != nil {
		n.warn("the run record could not be written; the daemon is serving, but a command without --data-dir cannot find it from the record",
			"path", service.RunRecordPath(n.dataDir), "err", err.Error())
	}
"""

FATAL_AGAIN = """	if err := n.writeRunFiles(ln.Addr()); err != nil {
		ln.Close()
		return nil, err
	}
"""

UNAVAILABLE = """	if !st.Live {
		if e, ok := service.RunRecordUnavailable(dataDir); ok {
			rep.add(name, Unknown, "the run record is unavailable: pid %d could not write %s at %s (%s); a command without --data-dir cannot find this daemon from it",
				e.PID, e.Path, e.At, e.Error)
			return
		}
	}
"""

# item -> (package, test, [(file, old, new)], what the revert reinstates)
ITEMS = {
    "R1": ("internal/cli", "TestTheDaemonCreatesTheRunDirectoryAndWritesTheRecord",
           [("internal/daemon/daemon.go", MKDIR_RUN, "")],
           "a start dies taking the lock because run/ is not created"),
    "R2": ("internal/cli", "TestTheDaemonCreatesTheRunDirectoryAndWritesTheRecord",
           [("internal/daemon/daemon.go", "\t\tWritten: time.Now().UTC().Format(time.RFC3339),\n", "")],
           "the record carries no written_at"),
    "R3": ("internal/cli", "TestARecordThatCannotBeWrittenIsAWarningAndDoctorSaysUnavailable",
           [("internal/daemon/local.go", NOT_FATAL, FATAL_AGAIN),
            ("internal/daemon/local.go", '\t"a2a/internal/service"\n', "")],
           "an unwritable record stops the daemon, silently"),
    "R4": ("internal/cli", "TestARecordThatCannotBeWrittenIsAWarningAndDoctorSaysUnavailable",
           [("internal/doctor/runrecord.go", UNAVAILABLE, "")],
           "doctor says \"no run record\" about a daemon that is serving"),
    "R5": ("test/acceptance", "TestRunRecordLifetime",
           [("internal/daemon/daemon.go", MKDIR_RUN, "")],
           "the built binary refuses the data directory a restored node has"),
}


def main():
    os.makedirs(LOGS, exist_ok=True)
    want = sys.argv[1:] or sorted(ITEMS)
    bad = []
    for item in want:
        pkg, test, edits, what = ITEMS[item]
        root = fresh_copy(item)
        for rel, old, new in edits:
            edit(root, rel, old, new)
        code, out = run(root, pkg, test)
        log = os.path.join(LOGS, "item%s-red.txt" % item.lstrip("R"))
        with open(log, "w") as f:
            f.write("# %s: %s\n# test: %s %s\n# reverted: %s\n\n%s" % (item, pkg, test, "", what, out))
        if code == 0:
            print("%s: STILL PASSES with %s reverted - the test proves nothing" % (item, what))
            bad.append(item)
        else:
            print("%s: failed as it must (%s)" % (item, what))
    if bad:
        raise SystemExit("green tests on reverted rules: %s" % " ".join(bad))


if __name__ == "__main__":
    main()
