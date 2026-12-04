#!/usr/bin/env python3
"""Batch thirty-two red evidence.

Each item's rule is reverted, one item at a time, in its own copy of the tree,
and the tests that carry the item must FAIL. A revert that leaves the tests
passing is reported loudly: a test that passes on both trees says nothing.

Usage: python3 scripts/batch32-red.py [item1 item4 ...]   (default: all)
"""
import os
import shutil
import subprocess
import sys

MODULE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../a2a
OUT = os.path.join(os.path.dirname(MODULE), "batch32")
WORK = "/tmp/a2a-red32"
GOCACHE = os.path.join(os.path.dirname(MODULE), ".gocache")

ITEMS = [
    ("item1", [
        # The stop endpoint is gone: the daemon cannot be asked, which is the
        # Windows defect this batch exists to remove.
        ("internal/daemon/local.go",
         '\tmux.HandleFunc("POST /local/v1/stop", n.local(n.apiStop))\n',
         '\t// RED: the stop endpoint is not registered\n',
         1),
    ], [
        ("internal/daemon", "TestStopEndpointStopsTheDaemon"),
    ]),
    ("item2", [
        # `a2a stop` is not a command: unknown command, exit 2.
        ("internal/cli/cli.go",
         '\t{"stop", "9", "ask the running daemon to perform its orderly stop", runStop},\n',
         '',
         1),
    ], [
        ("internal/cli", "TestStopAsksTheDaemonAndReportsTheElapsedTime"),
    ]),
    ("item3", [
        # The ceremony kills again instead of asking: a daemon that ignores
        # SIGTERM is reported as a forced kill, and the API is never asked.
        ("internal/selftest/selftest.go",
         '\t\tpid := n.pid\n'
         '\t\tout, err := c.stopCommand(n)\n',
         '\t\tpid := n.pid\n'
         '\t\tvar out string\n'
         '\t\tvar err error\n'
         '\t\t_ = n.cmd.Process.Kill()\n',
         1),
    ], [
        ("internal/selftest", "TestCeremonyAsksADaemonThatIgnoresSIGTERMThroughTheAPI|TestNoCodePathInTheCeremonySignalsADaemon"),
    ]),
    ("item4", [
        # The uninstall never asks the daemon: it goes straight back to the
        # supervisor stop and the escalation-by-timeout.
        ("internal/service/servicewin.go",
         '\t\t\tif line, aerr := askDaemonToStop(dd, windowsStopWait); aerr == nil {\n',
         '\t\t\tif line, aerr := askDaemonToStop(dd, windowsStopWait); aerr == nil && strings.Contains(dd, "unasked-daemon") {\n',
         1),
    ], [
        ("internal/service", "TestWindowsUninstallAsksTheDaemonThroughItsAPI|TestWindowsUninstallStillEscalatesWhenTheDaemonRefuses"),
    ]),
    ("item5", [
        # Every unreachable endpoint fails again, whether or not this node has
        # ever reached the peer: the check nobody on a NAT'd node can pass.
        ("internal/doctor/doctor.go",
         '\t\t\tif ev.reached {\n'
         '\t\t\t\tregressed = append(regressed, row)\n'
         '\t\t\t} else {\n'
         '\t\t\t\tnever = append(never, row)\n'
         '\t\t\t}\n',
         '\t\t\tregressed = append(regressed, row)\n',
         1),
    ], [
        ("internal/cli", "TestEndpointsNeverReachableIsAWarning|TestDoctorFailsOnAnUnreachableEndpoint"),
    ]),
    ("item6", [
        # An inbound session counts as proof of reachability: the NAT'd node's
        # designed path (THEY_DIAL) becomes a permanent FAIL.
        ("internal/doctor/doctor.go",
         'ev := peerReach{failures: map[string]backoffRow{}, reached: p.LastDialOK != ""}',
         'ev := peerReach{failures: map[string]backoffRow{}, reached: p.LastDialOK != "" || p.LastContact != ""}',
         1),
    ], [
        ("internal/cli", "TestEndpointsInboundContactIsNotProofOfReachability"),
    ]),
    ("item7", [
        # A per-endpoint success is not proof: only the peer row's LastDialOK is.
        ("internal/doctor/doctor.go",
         '\t\t\tif e.LastOK != "" {\n'
         '\t\t\t\tev.reached = true\n'
         '\t\t\t}\n',
         '',
         1),
    ], [
        ("internal/cli", "TestEndpointsPerEndpointSuccessIsAlsoProof"),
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
