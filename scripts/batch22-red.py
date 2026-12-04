#!/usr/bin/env python3
"""Batch twenty-two red evidence.

For each finding: copy the current tree, revert exactly that rule (nothing
else), run that finding's test, and keep the output. A finding whose test still
passes with its rule removed is not proved, and this script exits non-zero.

Usage: scripts/batch22-red.py [item ...]
"""
import os
import re
import shutil
import subprocess
import sys

from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

SRC = str(ROOT / "a2a")
WORK = "/tmp/red22"
LOGS = str(ROOT / "batch22")
GOCACHE = str(ROOT / ".gocache")

DOCTOR = "internal/doctor/doctor.go"
SERVICE = "internal/service/service.go"
SELFTEST = "internal/selftest/selftest.go"
OPVIEW = "internal/opview/opview.go"
DELEGATION = "internal/delegation/delegation.go"
LOCALAPI = "internal/localapi/localapi.go"


TOP_BATCH = re.compile(r"^batch\d+$")
REPORT = re.compile(r"^BATCH-.*\.md$")


def ignore_evidence(dirname, names):
    """Leave out the build cache and the evidence directories, never a test
    file that happens to start with batch."""
    out = []
    for n in names:
        if n == ".gocache" or REPORT.match(n) or (TOP_BATCH.match(n) and os.path.isdir(os.path.join(dirname, n))):
            out.append(n)
    return out


def edit(root, rel, old, new, count=1):
    p = os.path.join(root, rel)
    s = open(p).read()
    if s.count(old) != count:
        raise SystemExit("pattern %r appears %d times in %s, want %d" % (old[:70], s.count(old), rel, count))
    open(p, "w").write(s.replace(old, new))


# ---- item 1: an identity failure is excused by a recorded failure ----
def item1(root):
    edit(root, DOCTOR,
         "\t\t\tif msg, isID := identityProblem(err); isID {",
         "\t\t\tif msg, isID := identityProblem(err); isID && msg == \"\\x00\" {")


# ---- item 2: ok:true is a pass whatever it is bound to ----
def item2(root):
    edit(root, DOCTOR,
         "func selftestBinding(rec selftestRecord, version string, rosterSeq uint64) (bool, string) {\n\tswitch {",
         "func selftestBinding(rec selftestRecord, version string, rosterSeq uint64) (bool, string) {\n\tif true {\n\t\treturn true, \"\"\n\t}\n\tswitch {")


# ---- item 3: passes describe more than the checks observed ----
def item3(root):
    edit(root, DOCTOR,
         "\trep.add(name, Pass, \"%s match roster seq %d%s\", strings.Join(compared, \", \"), cur.Seq, unobserved)",
         "\t_ = compared\n\t_ = unobserved\n\trep.add(name, Pass, \"signing key, TLS pin and encryption key match roster seq %d\", cur.Seq)")
    # Batch thirty-one replaced the sentence this item used to revert ("the
    # store reports ... expected value"): doctor now reports the platform's own
    # verdict and never fails on it. What the item still says - a pass describes
    # what the check observed - is reverted by turning that pass into a failure.
    edit(root, DOCTOR,
         "\tdefault:\n"
         "\t\trep.add(name, Pass, \"%s: the bytes, the rename and every created directory are synced\", d)",
         "\tdefault:\n"
         "\t\trep.add(name, Fail, \"%s: this platform can provide it\", d)")
    edit(root, DOCTOR,
         "\tscope := fmt.Sprintf(\"%d authenticated version(s)\", len(versions))\n"
         "\tif len(problems) > 0 {\n"
         "\t\tscope = fmt.Sprintf(\"%d authenticated version(s) above the recorded baseline (the chain below it is not verified)\", len(versions))\n"
         "\t}",
         "\tscope := fmt.Sprintf(\"%d authenticated version(s)\", len(versions))")


# ---- item 4: a PID is the node's daemon, whatever it runs ----
def item4(root):
    edit(root, SERVICE,
         "\treturn s.Installed && !s.Conflict && s.Loaded && s.PID > 0 && s.Mismatch == \"\" && s.Reachable",
         "\treturn s.Installed && !s.Conflict && s.Loaded && s.PID > 0 && s.Reachable")
    edit(root, SERVICE,
         "func (p Plan) processProblem(u Unit, proc ProcInfo) string {\n\tif proc.Err != \"\" {",
         "func (p Plan) processProblem(u Unit, proc ProcInfo) string {\n\tif true {\n\t\treturn \"\"\n\t}\n\tif proc.Err != \"\" {")


# ---- item 5: uninstall reports success with steps that failed ----
def item5(root):
    edit(root, SERVICE,
         "\tif len(problems) > 0 {\n\t\treturn res, fmt.Errorf(\"uninstall of %s did not fully take effect: %s\", u.Path, strings.Join(problems, \"; \"))\n\t}",
         "\tif false && len(problems) > 0 {\n\t\treturn res, fmt.Errorf(\"uninstall of %s did not fully take effect: %s\", u.Path, strings.Join(problems, \"; \"))\n\t}")


# ---- item 6: an install is done when enable succeeded ----
def item6(root):
    edit(root, SERVICE,
         "\tif err := p.verifyRunning(path); err != nil {",
         "\tif err := p.verifyRunning(path); err != nil && false {", count=2)


# ---- item 7: KeepAlive restarts every exit ----
def item7(root):
    # The Go source writes the plist lines with real tabs inside one string.
    edit(root, SERVICE,
         "\tb.WriteString(\"\t<key>KeepAlive</key>\\n\t<dict>\\n\t\t<key>SuccessfulExit</key>\\n\t\t<false/>\\n\t</dict>\\n\")",
         "\tb.WriteString(\"\t<key>KeepAlive</key>\\n\t<true/>\\n\")")


# ---- item 8: the duplicate check recognises only the shape it assumes ----
def item8(root):
    edit(root, SERVICE,
         "\t\t\t// Parse the unit for what it says, so a unit this package wrote\n"
         "\t\t\t// with a quoted path (a space) or a doubled `%` is still\n"
         "\t\t\t// recognised as naming the same data directory (batch\n"
         "\t\t\t// twenty-two, item 8).\n"
         "\t\t\tspec, err := parseUnitText(p.os(), string(b))\n"
         "\t\t\tif err != nil {\n"
         "\t\t\t\tcontinue\n"
         "\t\t\t}\n"
         "\t\t\tif spec.DataDir != \"\" && filepath.Clean(spec.DataDir) == filepath.Clean(p.DataDir) {",
         "\t\t\tif strings.Contains(string(b), \"--data-dir \"+p.DataDir) {")


# ---- item 9: the client trusts the address file and the cause is lost ----
def item9(root):
    edit(root, LOCALAPI,
         "\tif err := LoopbackProblem(addr); err != nil {\n\t\treturn nil, err\n\t}",
         "\tif err := LoopbackProblem(addr); err != nil && false {\n\t\treturn nil, err\n\t}")
    edit(root, LOCALAPI,
         "\tif err := LoopbackProblem(c.Addr); err != nil {\n\t\treturn err\n\t}",
         "\tif err := LoopbackProblem(c.Addr); err != nil && false {\n\t\treturn err\n\t}")
    edit(root, LOCALAPI,
         "\tif os.IsPermission(err) {",
         "\tif false && os.IsPermission(err) {")
    edit(root, SERVICE,
         "\tcase errors.Is(err, localapi.ErrRunFilesUnreadable):",
         "\tcase false:")


# ---- item 10: a rotation passes without the fleet serving ----
def item10(root):
    edit(root, SELFTEST,
         "\t\t{\"rotate-captain\", c.stepRotateCaptain},\n\t\t{\"serve-after-rotation\", c.stepServeAfterRotation},",
         "\t\t{\"rotate-captain\", c.stepRotateCaptain},")


# ---- item 11: cleanup deletes the caller's directory and returns early ----
def item11(root):
    edit(root, SELFTEST,
         "\tvar root string\n\tif opts.Work == \"\" {\n\t\td, err := os.MkdirTemp(\"\", \"a2a-selftest-\")\n"
         "\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\troot = d\n\t} else {\n"
         "\t\tif err := os.MkdirAll(opts.Work, 0o700); err != nil {\n\t\t\treturn nil, err\n\t\t}\n"
         "\t\td, err := os.MkdirTemp(opts.Work, \"run-\")\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n"
         "\t\troot = d\n\t}",
         "\troot := opts.Work\n\tif root == \"\" {\n\t\td, err := os.MkdirTemp(\"\", \"a2a-selftest-\")\n"
         "\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\troot = d\n\t}")
    edit(root, SELFTEST,
         "\t\t_ = n.cmd.Process.Signal(syscall.SIGTERM)\n\t\tif !waitClosed(n.done, stopWait) {",
         "\t\t_ = n.cmd.Process.Signal(syscall.SIGTERM)\n\t\tif false && waitClosed(n.done, stopWait) {")


# ---- item 12: the ceremony bypasses the operator's install path ----
def item12(root):
    edit(root, SELFTEST,
         "func (c *ceremony) installRoster(n *node, path string) error {\n"
         "\tout, err := c.run(\"roster\", \"install\", path, \"--data-dir\", n.dir)\n"
         "\tif err != nil {\n"
         "\t\treturn fmt.Errorf(\"install on %s: %w (output: %s)\", n.id, err, strings.TrimSpace(out))\n"
         "\t}\n"
         "\treturn nil\n}",
         "func (c *ceremony) installRoster(n *node, path string) error {\n"
         "\traw, err := os.ReadFile(path)\n"
         "\tif err != nil {\n\t\treturn err\n\t}\n"
         "\tkr, err := (&config.Config{CoordinatorKey: c.ks.capPub, MateKey: c.ks.matePub, RecoveryKey: c.ks.recPub}).Keyring()\n"
         "\tif err != nil {\n\t\treturn err\n\t}\n"
         "\trs, err := roster.OpenStore(n.dir, kr)\n"
         "\tif err != nil {\n\t\treturn err\n\t}\n"
         "\t_, err = rs.Install(raw, nil)\n"
         "\treturn err\n}")


# ---- item 13: a timeout says only that nothing arrived ----
def item13(root):
    edit(root, SELFTEST,
         "\t\t\t\tproblems = append(problems, c.diagnose(e, remaining))",
         "\t\t\t\tproblems = append(problems, fmt.Sprintf(\"message %s %s->%s\", e.id, e.from.id, e.receiver.id))")
    edit(root, SELFTEST,
         "\tcl.HTTP.Timeout = t\n",
         "")


# ---- item 14: unreadable rows vanish, and history is read with today's keys ----
def item14(root):
    edit(root, OPVIEW,
         "\t\tkeyID, kerr := envelopeKey(raw)\n\t\tif kerr != nil {\n"
         "\t\t\trep.Queued = append(rep.Queued, QueuedView{Side: side, MsgID: msgID, Peer: peer, State: state,\n"
         "\t\t\t\tProblem: kerr.Error()})\n\t\t\trep.NeedsAttention++\n\t\t\treturn\n\t\t}",
         "\t\tkeyID, kerr := envelopeKey(raw)\n\t\tif kerr != nil {\n\t\t\treturn\n\t\t}")
    edit(root, DELEGATION,
         "\tseq := c.Grant.RosterSeq",
         "\tseq := uint64(1)")


# ---- item 15: roster show prints the file without verifying it ----
def item15(root):
    edit(root, OPVIEW,
         "\tcur, err := roster.Verify(b, kr)\n\tif err != nil {\n\t\tdoc.VerifyError = err.Error()\n\t\treturn doc, nil\n\t}",
         "\tcur, err := roster.Verify(b, kr)\n\tif err != nil {\n\t\tdoc.Verified = true\n\t\treturn doc, nil\n\t}")


ITEMS = [
    (1, [item1], [("internal/cli", "TestDoctorFailsOnAChangedCertificateEvenWithAKnownFailure",
                   ["TestDoctorFailsOnAChangedCertificateEvenWithAKnownFailure"])]),
    (2, [item2], [("internal/doctor", "TestCeremonySelftestRecord",
                   ["TestCeremonySelftestRecord"])]),
    (3, [item3], [("internal/cli",
                   "TestNodeIdentityClaimsOnlyWhatItCompared|TestDurabilityPassReportsWhatItSaw|TestRosterChainScopesItsClaimToWhatItWalked",
                   ["TestNodeIdentityClaimsOnlyWhatItCompared", "TestDurabilityPassReportsWhatItSaw",
                    "TestRosterChainScopesItsClaimToWhatItWalked"])]),
    (4, [item4], [("internal/service", "TestStatusRefusesAProcessThatIsNotTheUnit|TestProcessProblemComparesTheUnitWithWhatRuns",
                   ["TestStatusRefusesAProcessThatIsNotTheUnit", "TestProcessProblemComparesTheUnitWithWhatRuns"])]),
    (5, [item5], [("internal/service", "TestUninstallReportsAStepThatFailed|TestUninstallFailsWhileTheSupervisorStillHoldsTheUnit",
                   ["TestUninstallReportsAStepThatFailed", "TestUninstallFailsWhileTheSupervisorStillHoldsTheUnit"])]),
    (6, [item6], [("internal/service", "TestInstallFailsWhenTheSupervisorRunsAnotherUnitFile|TestInstallFailsWhenTheSupervisorStartedAnotherDataDirectory",
                   ["TestInstallFailsWhenTheSupervisorRunsAnotherUnitFile",
                    "TestInstallFailsWhenTheSupervisorStartedAnotherDataDirectory"])]),
    (7, [item7], [("internal/service", "TestLaunchDaemonDoesNotRestartARequestedStop",
                   ["TestLaunchDaemonDoesNotRestartARequestedStop"])]),
    (8, [item8], [("internal/service", "TestInstallFindsAUnitItWroteWithAQuotedPath",
                   ["TestInstallFindsAUnitItWroteWithAQuotedPath"])]),
    (9, [item9], [
        ("internal/localapi", "TestRunFileErrorNamesTheReason|TestDoRefusesThatNonLoopbackAfterTheAddressChanges|TestLoopbackProblem",
         ["TestRunFileErrorNamesTheReason", "TestDoRefusesThatNonLoopbackAfterTheAddressChanges"]),
        ("internal/service", "TestClientRefusesANonLoopbackAddress|TestReachProblemNamesAnUnreadableRunDirectory",
         ["TestClientRefusesANonLoopbackAddress", "TestReachProblemNamesAnUnreadableRunDirectory"]),
    ]),
    (10, [item10], [("test/acceptance", "TestCeremonySelftest", ["TestCeremonySelftest"])]),
    (11, [item11], [("internal/selftest", "TestCleanupLeavesTheCallersDirectory|TestStopDaemonsWaitsForTheProcess",
                     ["TestCleanupLeavesTheCallersDirectory", "TestStopDaemonsWaitsForTheProcess"])]),
    (12, [item12], [("internal/selftest", "TestTheCeremonyInstallsThroughTheOperatorCommand",
                     ["TestTheCeremonyInstallsThroughTheOperatorCommand"])]),
    (13, [item13], [("internal/selftest", "TestATimeoutNamesThePeerTheEndpointAndTheError",
                     ["TestATimeoutNamesThePeerTheEndpointAndTheError"])]),
    (14, [item14], [
        ("internal/opview", "TestQueuedCiphertextThatCannotBeReadIsShown",
         ["TestQueuedCiphertextThatCannotBeReadIsShown"]),
        ("internal/delegation", "TestAChainIsVerifiedAgainstTheRosterItWasIssuedUnder",
         ["TestAChainIsVerifiedAgainstTheRosterItWasIssuedUnder"]),
    ]),
    (15, [item15], [
        ("internal/opview", "TestRosterDocumentCarriesItsVerificationResult",
         ["TestRosterDocumentCarriesItsVerificationResult"]),
        ("internal/cli", "TestRosterShowRefusesADocumentThatDoesNotVerify",
         ["TestRosterShowRefusesADocumentThatDoesNotVerify"]),
    ]),
]


def main():
    want = set(int(a) for a in sys.argv[1:])
    os.makedirs(LOGS, exist_ok=True)
    failures = []
    for num, reverts, runs in ITEMS:
        if want and num not in want:
            continue
        root = os.path.join(WORK, "item%d" % num)
        shutil.rmtree(root, ignore_errors=True)
        shutil.copytree(SRC, root, ignore=ignore_evidence)
        for rev in reverts:
            rev(root)
        env = dict(os.environ, GOCACHE=GOCACHE)
        log = os.path.join(LOGS, "item%d-red.txt" % num)
        text = ""
        red = True
        for pkg, test, must in runs:
            out = subprocess.run(
                ["go", "test", "./%s/" % pkg, "-count=1", "-run", "^(" + test + ")$", "-v"],
                cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            text += "$ go test ./%s/ -run '^(%s)$'\n%s\n" % (pkg, test, out.stdout)
            if out.returncode == 0:
                red = False
                failures.append((num, "%s: %s still passes" % (pkg, test)))
            if "build failed" in out.stdout or "cannot use" in out.stdout or "undefined:" in out.stdout:
                red = False
                failures.append((num, "%s: the revert broke the build" % pkg))
            for name in must:
                if ("--- FAIL: " + name) not in out.stdout and ("--- FAIL: " + name + " ") not in out.stdout:
                    red = False
                    failures.append((num, "%s did not fail by name" % name))
        open(log, "w").write(text)
        if red:
            print("item %2d: red shown (%s)" % (num, ", ".join(r[0] for r in runs)))
        else:
            print("item %2d: RED NOT SHOWN" % num)
    if failures:
        print("\nFAILED:")
        for num, why in failures:
            print("  item %d: %s" % (num, why))
        return 1
    print("\nall %d reds shown" % (len(want) if want else len(ITEMS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
