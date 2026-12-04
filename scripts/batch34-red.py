#!/usr/bin/env python3
"""Batch thirty-four red evidence: one rule reverted at a time.

The batch splits one check into two questions. Each rule it adds is reverted
here by a literal string replacement, and the test that describes the rule must
fail; a revert whose pattern no longer occurs is a hard failure of this script
(the tree moved under it), never a skip.

Two kinds of evidence, under batch34/:

  itemN-red.txt     one rule put back the way it was, the test failing;
  itemN-green.txt   the same test on the real tree;
  pre-change-tests.txt  every rule reverted at once: the new tests, on a tree
                    that does not have the fix.

The reverts are the whole change: item 1 (the build question no longer compares
rosters), item 2 (the deployment_roster row and its two sentences), item 3 (a
live roster install moves the start record with it).
"""

import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

HERE = os.path.dirname(os.path.abspath(__file__))
MOD = os.path.dirname(HERE)                 # .../a2a-design/a2a
OUT = os.path.join(os.path.dirname(MOD), "batch34")
GOCACHE = str(ROOT / ".gocache")
TREES = "/tmp/a2a-red34"

DOCTOR = "internal/doctor/doctor.go"
DAEMON = "internal/daemon/daemon.go"


def ignore_evidence(dirname, names):
    out = []
    for n in names:
        full = os.path.join(dirname, n)
        if n == ".gocache" or n.endswith(".pcap") or (n.startswith("BATCH-") and n.endswith(".md")):
            out.append(n)
        elif os.path.isdir(full) and re.fullmatch(r"batch[0-9]+[a-z]?", n):
            out.append(n)
    return out


def run(cmd, cwd):
    e = dict(os.environ, GOCACHE=GOCACHE)
    p = subprocess.run(cmd, cwd=cwd, env=e, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


def copy_tree(dest):
    if os.path.exists(dest):
        shutil.rmtree(dest)
    shutil.copytree(MOD, dest, ignore=ignore_evidence)


def replace_one(tree, rel, old, new, want=1):
    path = os.path.join(tree, rel)
    with open(path) as f:
        s = f.read()
    n = s.count(old)
    if n != want:
        raise SystemExit("revert pattern occurs %d times in %s (want %d): the tree moved under the script"
                         % (n, rel, want))
    with open(path, "w") as f:
        f.write(s.replace(old, new))


def write(name, text):
    path = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    print("wrote", os.path.relpath(path, os.path.dirname(MOD)))


# --- the reverts -----------------------------------------------------------

def revert_no_roster_comparison(tree):
    replace_one(tree, DOCTOR, '''	case rec.Version != version:
		return Warn, fmt.Sprintf("no valid self-test for this deployment: a record for build %s, this node runs %s", rec.Version, version)
	}
''', '''	case rec.Version != version:
		return Warn, fmt.Sprintf("no valid self-test for this deployment: a record for build %s, this node runs %s", rec.Version, version)
	case rec.RosterHash != rosterHash:
		return Warn, fmt.Sprintf("no valid self-test for this deployment: a record for roster %s, this node holds %s", rec.RosterHash, rosterHash)
	}
''')


def revert_differ_is_not_a_failure(tree):
    replace_one(tree, DOCTOR, '''	if rec.RosterHash != disk {''',
                '''	if false && rec.RosterHash != disk {''')


def revert_no_roster_is_not_a_pass(tree):
    replace_one(tree, DOCTOR, '''		} else {
			rep.add(name, Pass, "no roster installed (the node has not joined a chain)")
		}''', '''		} else {
			rep.add(name, Unknown, "this node has no roster to compare")
		}''')


def revert_live_install_leaves_the_record(tree):
    replace_one(tree, DAEMON, "\t\tn.refreshStartRecord()\n", "", want=2)


ITEMS = [
    ("item1", "the record's roster is compared with the node's again",
     "a pass for this build beside another roster reads as a warning",
     [revert_no_roster_comparison],
     ["go", "test", "./internal/doctor", "-run",
      "TestCeremonySelftestPassesForABuildThatPassedBesideAnotherRoster|TestACeremonyRecordObservesTheDeploymentWithoutBindingToIt",
      "-count=1"]),
    ("item2a", "a daemon serving a roster nobody installed is not a failure",
     "the differ case passes instead of failing",
     [revert_differ_is_not_a_failure],
     ["go", "test", "./internal/cli", "-run",
      "TestDeploymentRosterComparesWhatTheDaemonLoadedWithTheFile", "-count=1"]),
    ("item2b", "a node with no roster reports a warning instead of a pass",
     "the node that has not joined a chain is not told it is fine",
     [revert_no_roster_is_not_a_pass],
     ["go", "test", "./internal/doctor", "-run",
      "TestABareNodeHasNoDeploymentRosterToCompare", "-count=1"]),
    ("item3", "a live roster install leaves the start record where it was",
     "doctor's deployment_roster would fail on a healthy node after a live install",
     [revert_live_install_leaves_the_record],
     ["go", "test", "./internal/daemon", "-run",
      "TestALiveRosterInstallMovesTheStartRecordWithIt", "-count=1"]),
]


def main():
    os.makedirs(OUT, exist_ok=True)
    failures = []

    # ---- every rule reverted at once: the new tests on a pre-change tree ----
    pre = os.path.join(TREES, "pre")
    copy_tree(pre)
    for fn in (revert_no_roster_comparison, revert_differ_is_not_a_failure,
               revert_no_roster_is_not_a_pass, revert_live_install_leaves_the_record):
        fn(pre)
    log = ["command: every batch-thirty-four rule reverted in one copied tree",
           "        (the pre-change behaviour), then each new test run alone", ""]
    for pkg, tests in [
        ("internal/doctor", "TestCeremonySelftestPassesForABuildThatPassedBesideAnotherRoster|"
                            "TestACeremonyRecordObservesTheDeploymentWithoutBindingToIt|"
                            "TestABareNodeHasNoDeploymentRosterToCompare"),
        ("internal/cli", "TestDeploymentRosterComparesWhatTheDaemonLoadedWithTheFile"),
        ("internal/daemon", "TestALiveRosterInstallMovesTheStartRecordWithIt"),
    ]:
        code, out = run(["go", "test", "./" + pkg, "-run", tests, "-count=1"], pre)
        log.append("go test ./%s -run %s -count=1\nexit: %d (want non-zero)\n%s\n" % (pkg, tests, code, out))
        if code == 0:
            failures.append("the new %s tests passed with every rule reverted" % pkg)
    write("pre-change-tests.txt", "\n".join(log))

    # ---- one rule at a time -------------------------------------------------
    for name, what, effect, reverts, cmd in ITEMS:
        tree = os.path.join(TREES, name)
        copy_tree(tree)
        for fn in reverts:
            fn(tree)
        code, out = run(cmd, tree)
        write(name + "-red.txt", "revert: %s\neffect: %s\ncommand: %s\nexit: %d (want non-zero)\n\n%s"
              % (what, effect, " ".join(cmd), code, out))
        if code == 0:
            failures.append("%s: the test passed with the rule reverted (%s)" % (name, what))

        gcode, gout = run(cmd, MOD)
        write(name + "-green.txt", "command: %s (real tree)\nexit: %d (want zero)\n\n%s"
              % (" ".join(cmd), gcode, gout))
        if gcode != 0:
            failures.append("%s: the test did not pass on the real tree" % (name + "-green.txt"))

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print(" -", f)
        return 1
    print("\nall reds are red and all greens are green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
