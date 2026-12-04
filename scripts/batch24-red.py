#!/usr/bin/env python3
"""Batch twenty-four evidence: one revert per rule, and the test that must fail.

Nine rules are claimed in this batch. For each one this script copies the tree,
reverts exactly that rule by string replacement, runs the one test that is
supposed to catch it, and fails loudly if the test still passes. A green test on
a reverted rule proves nothing, which is how a batch ends up certifying a
behaviour it never exercised.

  A1  a live daemon's record beats the static registration
  A2  `service install` writes the record beside the unit
  A3  the record beats the unit's own arguments
  A4  no instance is one line, not a wall of failures
  A5  a --data-dir that is not the installed one is stated
  A6  `service status` describes the installed instance
  B1  the backlog is a warning that names the message
  B2  `inbox --stale` lists only the rows past the threshold
  B3  `peers` ends with the backlog line
  B4  `inbox --stale` asks the daemon for the stale set
  B5  the threshold is the node's, not a constant

Usage: scripts/batch24-red.py [A1 A2 ...]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red24"
LOGS = str(ROOT / "batch24")
GOCACHE = "/tmp/red24/.gocache"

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
    "A1": ("internal/service", "TestResolvePrefersTheLiveProcessOverTheInstalledRecord", "internal/service/instance.go",
           "for _, dir := range append(append([]string{}, registered...), def) {",
           "for _, dir := range []string{} {",
           "the live-daemon scan is removed, so the static registration always wins"),
    "A2": ("internal/service", "TestInstallRecordsTheDataDirectoryBesideTheUnit", "internal/service/service.go",
           'if err := WriteRecord(p, path, p.DataDir, time.Now()); err != nil {\n\t\treturn res, fmt.Errorf("the unit is installed at %s but its record cannot be written: %w", path, err)\n\t}',
           '_ = path',
           "install writes the unit and no record (the `already installed` copy of this block is left alone)"),
    "A3": ("internal/service", "TestServiceRecordOutranksTheUnitArguments", "internal/service/instance.go",
           "\tfor _, c := range p.unitCandidates() {\n\t\tif rec, ok := ReadRecord(c.Path); ok {\n\t\t\tadd(rec.DataDir)\n\t\t}\n\t}\n",
           "",
           "the static registration is not consulted; only the unit's arguments are"),
    "A4": ("internal/cli", "TestDoctorSaysNoInstalledInstanceInsteadOfAWall", "internal/cli/doctor.go",
           'if inst.Source == service.SourceNone && !flagGiven(fs, "data-dir") && os.Getenv("A2A_DATA_DIR") == "" {',
           'if false && inst.Source == service.SourceNone && !flagGiven(fs, "data-dir") && os.Getenv("A2A_DATA_DIR") == "" {',
           "doctor runs its checks on the default path with nothing installed"),
    "A5": ("internal/cli", "TestExplicitDataDirStatesItsDisagreementWithTheInstall", "internal/cli/commands.go",
           '\t\tif (inst.Source == service.SourceLive || inst.Source == service.SourceInstalled) &&\n'
           '\t\t\tfilepath.Clean(inst.Dir) != filepath.Clean(cur) {\n'
           '\t\t\tinst.Note = fmt.Sprintf("note: --data-dir %s differs from the installed instance at %s; using %s", cur, inst.Dir, cur)\n'
           '\t\t}',
           "\t\t_ = cur",
           "a --data-dir that is not the installed one is used silently"),
    "A6": ("internal/cli", "TestServiceStatusDescribesTheInstalledInstance", "internal/cli/commands.go",
           '\tif strings.HasPrefix(name, "service ") {\n\t\treturn name != "service status"\n\t}',
           '\tif strings.HasPrefix(name, "service ") {\n\t\treturn true\n\t}',
           "`service status` is exempt from resolution and asks about the default path"),
    "B1": ("internal/doctor", "TestInboxBacklogWarnsAndNeverFailsTheGate", "internal/doctor/backlog.go",
           'rep.add(name, Warn, "%s", detail)',
           'rep.add(name, Pass, "%s", detail)',
           "an old unacknowledged message is reported as a pass"),
    "B2": ("internal/daemon", "TestInboxStaleListsTheUnacknowledgedOldestFirst", "internal/daemon/local.go",
           "\t\tif w.Age < threshold {\n\t\t\tcontinue\n\t\t}\n",
           "\t\tif w.Age < threshold && false {\n\t\t\tcontinue\n\t\t}\n",
           "`inbox --stale` lists every unacknowledged row, fresh ones included"),
    "B3": ("internal/cli", "TestPeersPrintsTheBacklogSummaryLine", "internal/cli/commands.go",
           "\treturn printBacklog(stdout, c)\n}",
           "\treturn nil\n}",
           "`peers` prints the table and no backlog line"),
    "B5": ("internal/doctor", "TestInboxBacklogUsesTheConfiguredThreshold", "internal/opview/backlog.go",
           '\tv := strings.TrimSpace(cfg.InboxBacklogWarn)\n\tif v == "" {',
           '\tv := strings.TrimSpace(cfg.InboxBacklogWarn)\n\tif true || v == "" {',
           "inbox_backlog_warn is ignored and the default is always used"),
    "B4": ("internal/cli", "TestInboxStaleShowsTheReadableTimeAndAge", "internal/cli/commands.go",
           '\t\tq.Set("stale", "1")\n',
           "",
           "`inbox --stale` asks the daemon for the ordinary inbox"),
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
