#!/usr/bin/env python3
"""Batch thirty red evidence.

Each item's rule is reverted, one item at a time, in its own copy of the tree,
and the tests that carry the item must FAIL. A revert that leaves the tests
passing is reported loudly: a test that passes on both trees says nothing.

The Windows adapter cannot run on this host at all - there is no Service
Control Manager here - so the "before" side of every item is a stated failure
the adapter must handle, not a platform difference. What is reverted below is
therefore the rule itself: the quoting of the image path, the report of the
running state, the disable after a refusal, the readback of what is running,
the kill escalation, the rename retry, and the log redirection.

Usage: python3 scripts/batch30-red.py [item1 item4 ...]   (default: all)
"""
import os
import shutil
import subprocess
import sys

MODULE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../a2a
OUT = os.path.join(os.path.dirname(MODULE), "batch30")
WORK = "/tmp/a2a-red30"
GOCACHE = os.path.join(os.path.dirname(MODULE), ".gocache")

# (name, edits, tests)
#   edits: (file relative to MODULE, exact text, replacement, expected count)
#   tests: (package, -run regex)
ITEMS = [
    ("item1", [
        # The command line the SCM is given, unquoted: a path with a space
        # then splits into two arguments.
        ("internal/service/servicewin.go",
         '\treturn quoteWindowsArg(binary) + " daemon --data-dir " + quoteWindowsArg(dataDir) + " --service"',
         '\treturn binary + " daemon --data-dir " + dataDir + " --service"',
         1),
        # One restart instead of the contract's three.
        ("internal/service/servicewin.go",
         "\t\tFailureCount:        3,",
         "\t\tFailureCount:        1,",
         1),
    ], [
        ("internal/service",
         "TestWindowsInstallCreatesAServiceThatStartsAtBoot|TestWindowsImagePathSurvivesQuotingAndParsing"),
    ]),
    ("item2", [
        # The running state is never reported: the SCM is told start-pending
        # and then nothing.
        ("internal/service/servicemode.go",
         '\tif err := rep.Report(StateRunning, 0); err != nil {\n'
         '\t\to.logf("the running state could not be reported to the supervisor: %v", err)\n'
         '\t}\n',
         '',
         1),
        # The console form asks the service manager, which is the branch the
        # console test exists to keep out.
        ("internal/cli/commands.go",
         '\tctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)',
         '\t_, _ = service.SCMFromEnvironment().Query(service.WindowsServiceName)\n'
         '\tctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)',
         1),
    ], [
        ("internal/service", "TestServiceModeReportsStartPendingThenRunning"),
        ("internal/cli", "TestConsoleDaemonNeverAsksTheServiceManager"),
    ]),
    ("item3", [
        # The refusal no longer disables the service: the loop is back.
        ("internal/service/servicemode.go",
         '\t\tif derr := o.SCM.SetStartType(o.Name, StartTypeDisabled); derr != nil {',
         '\t\tif derr := error(nil); derr != nil {',
         1),
        # The refusal record loses the service's exit code.
        ("internal/service/refusal.go",
         '\trec.Service, rec.Code, rec.Loop = service, code, loop',
         '\trec.Service = service',
         1),
    ], [
        ("internal/service",
         "TestServiceModeRefusalReportsTheCodeAndDisablesTheService|TestServiceModeRefusalWithoutARecordStillStopsTheLoop"),
        ("internal/daemon", "TestServiceModeRefusalDisablesTheServiceOnARealNode"),
    ]),
    ("item4", [
        # The running process is no longer compared with what was installed.
        ("internal/service/servicewin.go",
         '\t\tu.Mismatch = windowsProcessProblem(rec, haveRec, def, defOK, q)',
         '\t\tu.Mismatch = ""',
         1),
        # A definition with no service behind it is reported as "not loaded"
        # instead of as the half-install it is.
        ("internal/service/servicewin.go",
         '\t\tif defOK {\n'
         '\t\t\tu.Installed = true\n'
         '\t\t\tu.Problem = fmt.Sprintf("the service definition %s says %s is installed and the SCM has no such service: "+\n'
         '\t\t\t\t"install it again, or remove the file", path, WindowsServiceName)\n'
         '\t\t}\n',
         '\t\t_ = defOK\n',
         1),
    ], [
        ("internal/service",
         "TestWindowsStatusNamesBothDataDirectoriesOfARunningService|"
         "TestWindowsStatusSaysWhenTheSCMHasNoServiceBehindTheDefinition"),
    ]),
    ("item5", [
        # The escalation is gone: a stop that did not take is not escalated,
        # and the kill that would have been recorded never happens.
        ("internal/service/servicewin.go",
         '\t\t\t\tpid, kerr := scm.Kill(WindowsServiceName)',
         '\t\t\t\tpid, kerr := 0, errors.New("no escalation")',
         1),
    ], [
        ("internal/service",
         "TestWindowsUninstallRecordsAForcedKill|TestWindowsUninstallFailsWhenTheServiceWillNotStop"),
    ]),
    ("item6", [
        # One attempt at the rename, the way a Unix host needs: a Windows
        # sharing violation then fails the write outright.
        ("internal/fsutil/fsutil.go",
         '\tfor attempt := 0; attempt < 12; attempt++ {',
         '\tfor attempt := 0; attempt < 1; attempt++ {',
         1),
    ], [
        ("internal/fsutil", "TestWriteFileAtomicRetriesARenameBlockedByAnOpenFile"),
    ]),
    ("item7", [
        # The service's streams are not redirected: the output goes nowhere,
        # because a service has no console.
        ("internal/daemon/servicemode.go",
         '\tos.Stdout, os.Stderr = out, errf',
         '\t_, _ = out, errf',
         1),
    ], [
        ("internal/daemon", "TestServiceModeWritesItsOutputToTheLogFiles"),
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
