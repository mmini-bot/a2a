#!/usr/bin/env python3
"""Batch twenty-five evidence: one revert per rule, and the test that must fail.

Eight rules are claimed. For each one this script copies the tree, reverts
exactly that rule by string replacement, runs the one test that is supposed to
catch it, and fails loudly if the test still passes. A green test on a reverted
rule proves nothing.

  R1  a record is not live unless its pid exists and is the process named
  R2  the process start time is what tells a recycled pid from the daemon
  R3  a record with no process identity is not evidence of a live daemon
  R4  resolution falls back when the record is not live
  R5  doctor reports `stale_run_record`
  R6  the daemon writes the record at every start
  R7  the warning names the pid, the start time and the directory
  R8  the doctor row never fails the gate

Usage: scripts/batch25-red.py [R1 R2 ...]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/var/lib/warden/profiles/warden/cache/scratch/red25"
LOGS = str(ROOT / "batch25")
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


# item -> (package, test, file, old, new, what the revert reinstates)
ITEMS = {
    "R1": ("internal/service", "TestARecordWhoseProcessWasKilledIsNotLive", "internal/service/runrecord.go",
           """	actual, err := ProcessStart(rec.PID)
	switch {
	case errors.Is(err, ErrNoSuchProcess):
		return RunState{Present: true, Dir: dir, Record: rec, Why: "no such process"}
	case err != nil:
		return RunState{Present: true, Dir: dir, Record: rec, Why: err.Error()}
	case !sameInstant(actual, started):
		return RunState{Present: true, Dir: dir, Record: rec,
			Why: fmt.Sprintf("pid %d now belongs to a process started %s, not this one (the pid was reused)",
				rec.PID, actual.UTC().Format(time.RFC3339))}
	}
""",
           """	_ = started
	_ = errors.Is
""",
           "the process is not asked at all: the address answering is enough (the batch twenty-four check)"),

    "R2": ("internal/service", "TestARecycledPidIsNotTheProcessTheRecordNames", "internal/service/runrecord.go",
           "	case !sameInstant(actual, started):",
           "	case !sameInstant(actual, actual):",
           "any process holding the pid passes, so a recycled pid is taken for the daemon"),

    "R3": ("internal/service", "TestARecordWithNoProcessIdentityIsNotLive", "internal/service/runrecord.go",
           """			if p, ok := RecordedDataDir(dir); ok {
				return RunState{Present: true, Dir: dir, Record: RunRecord{DataDir: p},
					Why: "the record was written by a build that kept no process identity, so its pid and start time cannot be checked"}
			}""",
           """			if p, ok := RecordedDataDir(dir); ok {
				return RunState{Present: true, Dir: dir, Record: RunRecord{DataDir: p}, Live: true}
			}""",
           "the plain directory mirror of an earlier build is believed as a live daemon"),

    "R4": ("internal/service", "TestAStaleRecordFallsBackToTheInstalledInstance", "internal/service/instance.go",
           """		if !st.Live {
			return "", false
		}
		return st.Record.DataDir, true""",
           """		if st.Record.DataDir != "" {
			return st.Record.DataDir, true
		}
		return "", false""",
           "any record on disk is an answer, live or not"),

    "R5": ("internal/cli", "TestDoctorWarnsAboutAStaleRunRecord", "internal/doctor/doctor.go",
           "	checkRunRecord(rep, dataDir)\n",
           "	_ = checkRunRecord\n",
           "doctor carries no stale_run_record row, so a crash is an unexplained silence"),

    "R6": ("internal/cli", "TestTheDaemonWritesAndRemovesTheRunRecord", "internal/daemon/daemon.go",
           """	if err := service.WriteRunRecord(n.dataDir, rec); err != nil {
		return err
	}
""",
           """	_ = rec
""",
           "the daemon writes the address and the directory, and no record of which process it is"),

    "R7": ("internal/cli", "TestACommandDoesNotClaimACrashedDaemon", "internal/service/runrecord.go",
           """		return fmt.Sprintf("stale run record from pid %d started %s at %s; %s",
			s.Record.PID, orPath(s.Record.Started, "an unrecorded time"), orPath(s.Record.DataDir, s.Dir), s.Why)""",
           """		return fmt.Sprintf("stale run record at %s; %s", orPath(s.Record.DataDir, s.Dir), s.Why)""",
           "the warning does not say which pid died or when it started"),

    "R8": ("internal/cli", "TestDoctorWarnsAboutAStaleRunRecord", "internal/doctor/runrecord.go",
           "		rep.add(name, Warn, \"%s\", st.Warning())",
           "		rep.add(name, Fail, \"%s\", st.Warning())",
           "a stale record closes the deployment gate, which is a second alarm rather than an explanation"),
}


def main():
    wanted = sys.argv[1:] or list(ITEMS)
    if not os.path.isdir(WORK):
        os.makedirs(WORK)
    if not os.path.isdir(LOGS):
        os.makedirs(LOGS)
    failures = []
    for item in wanted:
        pkg, test, rel, old, new, what = ITEMS[item]
        root = fresh_copy(item)
        edit(root, rel, old, new)
        code, out = run(root, pkg, test)
        path = os.path.join(LOGS, "item%s-red.txt" % item)
        with open(path, "w") as f:
            f.write("revert %s: %s\n\n%s" % (item, what, out))
        if code == 0:
            failures.append("%s: the test still passed with the rule reverted (%s)" % (item, what))
            print("%s GAP - the test passed anyway; see %s" % (item, path))
        else:
            print("%s red - %s" % (item, what))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print("every reverted rule was caught")


if __name__ == "__main__":
    main()
