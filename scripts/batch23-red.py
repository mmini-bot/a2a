#!/usr/bin/env python3
"""Batch twenty-three evidence: the fixture that certified Linux and lied about darwin.

Three things are proved here, none of them by reasoning:

  item1  the batch twenty-two fixture, unchanged, run under two shells. GNU dash
         (this host's /bin/sh) keeps the shell's own argv, so the fixture passes
         here; bash (what /bin/sh is on the darwin gate) execs its last command,
         so the process that remains says `sleep 30` and the fixture fails with
         the reader's message. This host cannot run darwin, so bash stands in for
         it - and the failure mode is the same exec, not a timing difference.
  item2  the new fixture, with its script's shebang changed to bash, still passes:
         the fixture does not depend on which shell interprets it.
  item3  the guard: startHelperProcess replaced by the old `sh -c` shape - the
         copy-paste regression this helper exists to stop - fails in the guard
         with a message naming argv[1], not somewhere downstream.

Usage: scripts/batch23-red.py [item ...]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red23"
LOGS = str(ROOT / "batch23")
GOCACHE = "/tmp/red23/.gocache"

HELPER = "internal/service/helper_process_test.go"
PROBE = "internal/service/batch23_probe_test.go"

TOP_BATCH = re.compile(r"^batch\d+$")
REPORT = re.compile(r"^BATCH-.*\.md$")

PROBE_SRC = '''package service

// The batch twenty-two fixture, unchanged except that the shell is named by the
// caller: on this host /bin/sh is GNU dash, on the darwin gate it is bash.

import (
\t"os"
\t"os/exec"
\t"testing"
\t"time"
)

func TestTheBatchTwentyTwoFixture(t *testing.T) {
\tshell := os.Getenv("A2A_FIXTURE_SHELL")
\tif shell == "" {
\t\tt.Fatal("A2A_FIXTURE_SHELL names the shell to run the fixture with")
\t}
\tdir := t.TempDir()
\tcmd := exec.Command(shell, "-c", "sleep 30", "a2a", "daemon", "--data-dir", dir)
\tif err := cmd.Start(); err != nil {
\t\tt.Skipf("no %s to run as a helper process: %v", shell, err)
\t}
\tdefer func() {
\t\t_ = cmd.Process.Kill()
\t\t_ = cmd.Wait()
\t}()
\tproc := inspectProcess(cmd.Process.Pid)
\tdeadline := time.Now().Add(5 * time.Second)
\tfor (proc.Err != "" || proc.DataDir == "") && time.Now().Before(deadline) {
\t\ttime.Sleep(20 * time.Millisecond)
\t\tproc = inspectProcess(cmd.Process.Pid)
\t}
\tif proc.Err != "" || proc.DataDir != dir {
\t\tt.Fatalf("inspectProcess = %+v, want the helper's binary and data directory %q", proc, dir)
\t}
}
'''


def ignore_evidence(dirname, names):
    out = []
    for n in names:
        if n == ".gocache" or REPORT.match(n) or (TOP_BATCH.match(n) and os.path.isdir(os.path.join(dirname, n))):
            out.append(n)
    return out


def fresh_copy(name):
    root = os.path.join(WORK, name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    shutil.copytree(SRC, root, ignore=ignore_evidence)
    return root


def edit(root, rel, old, new, count=1):
    p = os.path.join(root, rel)
    s = open(p).read()
    if s.count(old) != count:
        raise SystemExit("pattern %r appears %d times in %s, want %d" % (old[:70], s.count(old), rel, count))
    open(p, "w").write(s.replace(old, new))


def run(root, test, out, extra_env=None, log=None):
    env = dict(os.environ)
    env["GOCACHE"] = GOCACHE
    env["GOFLAGS"] = "-mod=vendor"
    env.update(extra_env or {})
    p = subprocess.run(["go", "test", "./internal/service", "-count=1", "-run", test, "-v"],
                       cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    text = "$ go test ./internal/service -run %s  (%s)\n%s\nexit=%d\n" % (
        test, " ".join("%s=%s" % kv for kv in (extra_env or {}).items()), p.stdout, p.returncode)
    if log:
        open(log, "a").write(text)
    else:
        open(out, "w").write(text)
    return p.returncode, p.stdout


def item1(root):
    open(os.path.join(root, PROBE), "w").write(PROBE_SRC)
    log = os.path.join(LOGS, "item1-red.txt")
    open(log, "w").write(
        "The batch twenty-two fixture (sh -c \"sleep 30\" a2a daemon --data-dir DIR), unchanged,\n"
        "run under both shells this host can offer. The gate's /bin/sh is bash; GNU dash is this\n"
        "host's, and it is why the fixture passed here.\n\n")
    rc_sh, out_sh = run(root, "TestTheBatchTwentyTwoFixture", None, {"A2A_FIXTURE_SHELL": "/bin/sh"}, log)
    rc_bash, out_bash = run(root, "TestTheBatchTwentyTwoFixture", None, {"A2A_FIXTURE_SHELL": "/bin/bash"}, log)
    verdict = []
    if rc_sh != 0:
        verdict.append("UNEXPECTED: the old fixture fails under dash as well; the diagnosis is incomplete")
    if rc_bash == 0:
        verdict.append("UNEXPECTED: the old fixture passes under bash; the darwin failure is not reproduced")
    if "want the helper's binary and data directory" not in out_bash:
        verdict.append("UNEXPECTED: the bash failure is not the reader's message")
    open(log, "a").write("\nverdict: " + ("; ".join(verdict) if verdict else
        "dash passes (argv kept), bash fails with the reader's message (argv exec'd away)") + "\n")
    return not verdict


def item2(root):
    edit(root, HELPER, 'const script = "#!/bin/sh\\n"', 'const script = "#!/bin/bash\\n"')
    log = os.path.join(LOGS, "item2-green.txt")
    open(log, "w").write(
        "The new fixture with its script's shebang changed to bash: the fixture must not care which\n"
        "shell interprets the script.\n\n")
    rc, out = run(root, "TestHelperProcessKeepsItsOwnArgv", None, None, log)
    ok = rc == 0
    open(log, "a").write("\nverdict: %s\n" % ("passes under bash too" if ok else "FAILS under bash - the fixture is still shell-shaped"))
    return ok


def item3(root):
    edit(root, HELPER,
         '\th := &helperProcess{Path: path, Argv: []string{"daemon", helperDataDirFlag, dir}}\n'
         '\th.cmd = exec.Command(path, h.Argv...)\n',
         '\th := &helperProcess{Path: "/bin/bash", Argv: []string{"daemon", helperDataDirFlag, dir}}\n'
         '\th.cmd = exec.Command("/bin/bash", append([]string{"-c", "sleep 30"}, h.Argv...)...)\n')
    log = os.path.join(LOGS, "item3-red.txt")
    open(log, "w").write(
        "The copy-paste regression the helper exists to stop: startHelperProcess rewired to the old\n"
        "`sh -c` shape (bash, as on the gate). The guard must fail and name argv[1].\n\n")
    rc, out = run(root, "TestHelperProcessKeepsItsOwnArgv", None, None, log)
    named = "argv[1] should be the program that was started" in out
    ok = rc != 0 and named
    open(log, "a").write("\nverdict: %s\n" % (
        "the guard fails and names argv[1]" if ok else "UNEXPECTED: the guard did not catch the regression"))
    return ok


ITEMS = {"1": item1, "2": item2, "3": item3}


def main():
    os.makedirs(LOGS, exist_ok=True)
    os.makedirs(GOCACHE, exist_ok=True)
    want = sys.argv[1:] or sorted(ITEMS)
    bad = []
    for name in want:
        fn = ITEMS[name]
        root = fresh_copy("item" + name)
        ok = fn(root)
        print("item%s: %s" % (name, "ok" if ok else "NOT PROVED"))
        if not ok:
            bad.append(name)
    if bad:
        raise SystemExit("not proved: %s" % ", ".join(bad))


if __name__ == "__main__":
    main()
