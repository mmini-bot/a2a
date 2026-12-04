#!/usr/bin/env python3
"""Batch twenty-nine red evidence.

Each item's rule is reverted, one item at a time, in its own copy of the tree,
and the tests that carry the item must FAIL. A revert that leaves the tests
passing is reported loudly: a test that passes on both trees says nothing.

Usage: python3 scripts/batch29-red.py [item1 item4 ...]   (default: all)
"""
import os
import shutil
import subprocess
import sys

MODULE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../a2a
OUT = os.path.join(os.path.dirname(MODULE), "batch29")
WORK = "/tmp/a2a-red29"
GOCACHE = os.path.join(os.path.dirname(MODULE), ".gocache")

# (name, edits, tests)
#   edits: (file relative to MODULE, exact text, replacement, expected count)
#   tests: (package, -run regex)
ITEMS = [
    ("item1", [
        ("internal/service/service.go",
         '\tb.WriteString("\\t<key>KeepAlive</key>\\n\\t<dict>\\n\\t\\t<key>PathState</key>\\n\\t\\t<dict>\\n")\n'
         '\tfmt.Fprintf(&b, "\\t\\t\\t<key>%s</key>\\n\\t\\t\\t<true/>\\n", xmlEscape(p.RunMarker()))\n'
         '\tb.WriteString("\\t\\t</dict>\\n\\t</dict>\\n")\n',
         '\tb.WriteString("\\t<key>KeepAlive</key>\\n\\t<dict>\\n\\t\\t<key>SuccessfulExit</key>\\n\\t\\t<false/>\\n\\t</dict>\\n")\n',
         1),
        ("internal/service/service.go",
         '\tif err := TouchRunMarker(p.DataDir); err != nil {\n'
         '\t\treturn res, fmt.Errorf("the restart marker %s cannot be created: %w", p.RunMarker(), err)\n'
         '\t}\n',
         '',
         1),
        ("internal/service/refusal.go",
         '\treturn r.Reason\n',
         '\treturn ""\n',
         1),
        ("internal/daemon/daemon.go",
         'func shouldRecordRefusal(err error, served bool) bool {\n',
         'func shouldRecordRefusal(err error, served bool) bool {\n\treturn false\n',
         1),
    ], [
        ("internal/service",
         "TestLaunchdKeepAliveFollowsTheDaemonsRefusalMarker|TestLaunchDaemonDoesNotRestartARequestedStop|"
         "TestInstallCreatesTheRestartMarker|TestStatusSaysStoppedAfterConfigurationRefusal"),
        ("internal/daemon", "TestAConfigurationRefusalRemovesTheRestartMarkerAndRecordsWhy"),
    ]),
    ("item2", [
        ("internal/service/service.go",
         '\t\tif fp == "" {\n',
         '\t\tif fp == "" && false {\n',
         1),
        ("internal/service/service.go",
         '\t\tpid := parseLaunchdPID(out)\n\t\tif pid <= 0 {\n',
         '\t\tpid := parseLaunchdPID(out)\n\t\tif pid <= 0 && false {\n',
         1),
        ("internal/service/service.go",
         '\t\treturn p.verifyProcess(pid)\n',
         '\t\treturn nil\n',
         2),
    ], [
        ("internal/service",
         "TestInstallRefusesASupervisorAnswerWithNoUnitPath|TestInstallRefusesALaunchdJobThatReportsNoPID|"
         "TestInstallRefusesAPIDThatIsAnotherProcess"),
    ]),
    ("item3", [
        ("internal/selftest/selftest.go",
         '\tvar env []string\n'
         '\tfor _, k := range []string{"PATH", "HOME", "TMPDIR"} {\n'
         '\t\tif v, ok := os.LookupEnv(k); ok {\n'
         '\t\t\tenv = append(env, k+"="+v)\n'
         '\t\t}\n'
         '\t}\n'
         '\treturn env\n',
         '\treturn os.Environ()\n',
         1),
    ], [
        ("internal/selftest", "TestCeremonyChildrenDoNotInheritTheParentEnvironment"),
    ]),
    ("item4", [
        ("internal/selftest/selftest.go",
         '\t\t\tif !waitClosed(n.done, stopWait) {\n'
         '\t\t\t\tproblems = append(problems, fmt.Sprintf("%s (pid %d) did not exit within %s of SIGTERM and SIGKILL; its process is still unreaped and the workspace will not be removed",\n'
         '\t\t\t\t\tn.id, pid, 2*stopWait))\n'
         '\t\t\t\tcontinue\n'
         '\t\t\t}\n',
         '\t\t\tif !waitClosed(n.done, stopWait) {\n'
         '\t\t\t\tproblems = append(problems, fmt.Sprintf("%s (pid %d) did not exit within %s of SIGTERM and SIGKILL", n.id, pid, 2*stopWait))\n'
         '\t\t\t}\n',
         1),
        ("internal/selftest/selftest.go",
         '\t\tif forced {\n'
         '\t\t\tproblems = append(problems, fmt.Sprintf("%s (pid %d) had to be killed with SIGKILL: a stop that needs a forced kill is a failure, not an orderly stop",\n'
         '\t\t\t\tn.id, pid))\n'
         '\t\t} else if n.exitErr != nil {\n',
         '\t\tif forced && false {\n'
         '\t\t\tproblems = append(problems, "")\n'
         '\t\t} else if n.exitErr != nil {\n',
         1),
        ("internal/selftest/selftest.go",
         '\tfor _, n := range c.nodes {\n'
         '\t\tif n.cmd == nil && n.done == nil {\n'
         '\t\t\tcontinue\n'
         '\t\t}\n'
         '\t\treturn fmt.Errorf("the workspace %s was kept: daemon %s (pid %d) has not been waited for, and removing the directory it may still be writing to would destroy the evidence",\n'
         '\t\t\tc.root, n.id, n.pid)\n'
         '\t}\n',
         '',
         1),
    ], [
        ("internal/selftest", "TestStopReportsAForcedKill|TestStopRetainsAnUnreapedChild|TestWorkspaceIsKeptForAnUnreapedChild"),
    ]),
    ("item5", [
        ("internal/daemon/daemon.go",
         '\tn.publishStart(apiLn.Addr(), cfg.Listen, r.Seq)\n\tif served != nil {\n\t\t*served = true\n\t}\n\tn.serveLocalAPI(apiLn, apiSrv)\n',
         '\tif served != nil {\n\t\t*served = true\n\t}\n\tn.serveLocalAPI(apiLn, apiSrv)\n',
         1),
        ("internal/daemon/daemon.go",
         '\tvar peerLn net.Listener\n',
         '\tn.publishStart(apiLn.Addr(), cfg.Listen, r.Seq)\n\tvar peerLn net.Listener\n',
         1),
    ], [
        ("internal/daemon", "TestAFailedPeerBindLeavesTheStartRecordsOfTheRunningDaemon"),
    ]),
    ("item6", [
        ("internal/daemon/daemon.go",
         '\tif err := fsutil.WriteJSONAtomic(ReadyPath(n.dataDir), rec, 0o644); err != nil {\n'
         '\t\tn.warn("the readiness signal could not be written; a supervisor or a test that waits for it will not see this start",\n'
         '\t\t\t"path", ReadyPath(n.dataDir), "err", err.Error())\n'
         '\t}\n',
         '\t_ = rec\n',
         1),
        ("internal/selftest/selftest.go",
         '\t\tn.exitErr = cmd.Wait()\n',
         '\t\t_ = cmd.Wait()\n',
         1),
        ("internal/selftest/selftest.go",
         '\t\tif forced {\n'
         '\t\t\tproblems = append(problems, fmt.Sprintf("%s (pid %d) had to be killed with SIGKILL: a stop that needs a forced kill is a failure, not an orderly stop",\n'
         '\t\t\t\tn.id, pid))\n'
         '\t\t} else if n.exitErr != nil {\n'
         '\t\t\tproblems = append(problems, fmt.Sprintf("%s (pid %d) exited with an error of its own: %v", n.id, pid, n.exitErr))\n'
         '\t\t}\n',
         '\t\tif forced && false {\n'
         '\t\t\tproblems = append(problems, "")\n'
         '\t\t} else if false && n.exitErr != nil {\n'
         '\t\t\tproblems = append(problems, "")\n'
         '\t\t}\n',
         1),
    ], [
        ("internal/daemon", "TestReadinessIsPublishedWithBothListenersBound"),
        ("internal/selftest", "TestStopReportsAForcedKill|TestStopReportsAChildThatExitedWithAnError"),
    ]),
    ("item7", [
        ("internal/service/service.go",
         'func reachProcessProblem(supervised int, supervisedStarted string, r Reach) string {\n',
         'func reachProcessProblem(supervised int, supervisedStarted string, r Reach) string {\n\treturn ""\n',
         1),
    ], [
        ("internal/service", "TestStatusRejectsAPeerAnswerFromAnotherProcess|TestStatusRejectsAnAnswerWithTheSupervisedPIDButAnotherStartTime"),
    ]),
    ("item8", [
        ("internal/selftest/selftest.go",
         '\t\tfor _, e := range want {\n'
         '\t\t\tif seen[e.id] {\n'
         '\t\t\t\tcontinue\n'
         '\t\t\t}\n'
         '\t\t\tremaining := time.Until(deadline)\n'
         '\t\t\tif remaining <= 0 {\n'
         '\t\t\t\tbreak\n'
         '\t\t\t}\n'
         '\t\t\tif err := c.checkArrived(e, remaining); err == nil {\n',
         '\t\tremaining := time.Until(deadline)\n'
         '\t\tfor _, e := range want {\n'
         '\t\t\tif seen[e.id] {\n'
         '\t\t\t\tcontinue\n'
         '\t\t\t}\n'
         '\t\t\tif remaining <= 0 {\n'
         '\t\t\t\tbreak\n'
         '\t\t\t}\n'
         '\t\t\tif err := c.checkArrived(e, remaining); err == nil {\n',
         1),
        ("internal/selftest/selftest.go",
         '\t\tproblems = append(problems, c.diagnose(e, diagnoseBudget))\n',
         '\t\tproblems = append(problems, c.diagnose(e, time.Until(deadline)))\n',
         1),
    ], [
        ("internal/selftest", "TestWaitForUsesOneDeadlineAndABoundedDiagnosis"),
    ]),
]


def fresh(dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(MODULE, dst, ignore=shutil.ignore_patterns(".gocache"))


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
