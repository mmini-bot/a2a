BATCH TWENTY-THREE: one red test, and it is the test's fault
================================================================

Date: 2026-12-01 (PST). Tree: <repo> (no git). Raw
evidence: batch23/.

Scope: one fabrication in a fixture, the class it belongs to, and the guard
that stops it coming back. No behaviour changed: every file touched under
internal/ is a _test.go file, plus one new evidence script.


1. What was wrong
------------------

The batch twenty-two fixture, unchanged:

	cmd := exec.Command("/bin/sh", "-c", "sleep 30", "a2a", "daemon", "--data-dir", dir)

`sh -c "sleep 30"` has one command to run, and the shell is allowed to replace
itself with it. The strings after the command string are not the command's
arguments: they are `$0` and the positional parameters, and the shell discards
them when it execs. What remains is a process whose command line is `sleep 30`
and which has never heard of `--data-dir`.

Whether that happens is a property of the shell, not of the kernel:

  - GNU dash, this host's /bin/sh, keeps its own argv. Measured here: the
    child's /proc/<pid>/cmdline still read
    `/bin/sh -c sleep 20 a2a daemon --data-dir /tmp/dirX`.
  - bash, which is what /bin/sh is on the darwin gate, execs the last command.
    Measured here, in every mode reachable on this host (`bash -c`,
    `bash --posix -c`, a symlink named `sh`, both together): the child's
    command line was `sleep 20` and nothing else.

So the fixture certified dash and described a process it had never looked at.
That is the batch sixteen failure again, one layer lower: the reader was right,
the process was not the process the test meant.

Proof on this host, in batch23/item1-red.txt: the batch twenty-two fixture,
unchanged, run twice with only the shell named. Under /bin/sh it passes; under
/bin/bash it fails with

	inspectProcess = {Binary:/usr/bin/sleep DataDir: Args:[sleep 30] Err:}, want the
	helper's binary and data directory "..."

which is the gate's message, character for character, with the same 5 s retry
window spent waiting for a data directory that is never going to appear.


2. What changed
---------------

internal/service/helper_process_test.go (new)

	startHelperProcess(t, dir)  starts a real program and returns it
	requireHelperArgv(t, h)     asserts the process still carries what was started

The program is a script with a shebang; the kernel starts the interpreter with
`[interpreter, script, args...]`, so the argv is the kernel's, not the shell's:

	#!/bin/sh
	# A loop, so the shell cannot replace itself with a single last command.
	while :; do sleep 1; done

The body is a loop on purpose. A script whose last statement is a simple
command is the same trap one level lower - the shell may still exec it away.
The loop cannot be exec'd (there is always another command), and a killed
shell leaves at most one second of `sleep` behind, so the fixture does not
litter the process table either. The fixture is started as

	exec.Command(path, "daemon", "--data-dir", dir)

and requireHelperArgv asserts, in order:

  - the process can be inspected at all;
  - argv[1] is the program the fixture started - this is the assertion that
    fails, by name, if someone reintroduces `sh -c`;
  - argv[2:] carries `daemon --data-dir <dir>`;
  - inspectProcess recovers that data directory;
  - the reported binary and argv[0] are the same program.

A build that cannot inspect processes at all (Windows) skips; a helper program
that will not start FAILS rather than skips. A green skip is how this class of
failure got in, so the fixture refuses to be one. (Batch twenty-two's fixture
had `t.Skipf("no /bin/sh ...")` in the same place.)

internal/service/batch22_test.go

TestProcessProblemComparesTheUnitWithWhatRuns now takes its process from the
helper:

	dir := t.TempDir()
	h := startHelperProcess(t, dir)
	proc := requireHelperArgv(t, h)

and keeps every assertion it had: a unit that names exactly what runs is not a
mismatch; a unit naming another binary reports a mismatch that names both
binaries; a unit naming another data directory reports a mismatch that names
both directories. Two unused imports (`os/exec`, `time`) went with the old
fixture. Nothing else in the file changed.

TestHelperProcessKeepsItsOwnArgv (new) is the guard as a test: the fixture
process keeps its own argv, the probe recovers it, and the process really is
the interpreter (`argv[0]`'s basename contains `sh`).

scripts/batch23-red.py (new evidence script) proves three things on copies of
the tree and fails loudly if any of them comes out otherwise.


3. The sweep
------------

Command and every hit, with what each depends on and whether that holds on
darwin: batch23/sweep.txt. Summary:

  FIXED      internal/service/batch22_test.go - the shell fixture.
  ADDED      internal/service/helper_process_test.go - helper + guard.

  LEFT, holds on darwin
    internal/selftest/batch22_test.go:57   sh -c "trap '' TERM; sleep 30; :" -
      needs a shell that keeps running because it has a trap (no shell execs
      its last command when traps are set), KILL, and Signal(0) after reaping.
      Never reads argv, never reads /proc. Routing it through the new helper
      would remove the trap the test exists to exercise.
    internal/selftest/batch22_test.go:76   syscall.Signal(0) - kill(pid, 0),
      portable POSIX.
    internal/service/batch22_test.go:143,160; internal/cli/service_test.go:99;
    internal/service/service_test.go:79   "argv[]=" only inside fabricated
      `systemctl show` text that the parser reads. No process, no host.
    test/acceptance/t5_test.go:56; test/acceptance/selftest_test.go:20,59,102
      real Go binaries started directly - the kernel keeps argv when there is
      no shell in the chain.
    test/acceptance/t5_test.go:23   GOOS branch choosing lo0 / no -Z root for
      darwin, in a printed instruction, not in an executed command.
    internal/cli/service_test.go:303,403   GOOS branches asserting darwin's
      "Local Network" wording - host-shaped on purpose since batch eighteen.
    internal/service/process_{linux,darwin,unsupported}.go   one inspectProcess
      each, selected by filename suffix or build tag; GOOS=darwin vet passes
      for amd64 and arm64, so darwin compiles its own path and its tests.

  FOUND, NOT CHANGED (named so it is not a surprise)
    process_darwin.go calls `ps -o args= -p PID` without -ww. On this host ps
    does not truncate when its output is a pipe (measured: a 152-byte command
    line came back whole, with and without -ww); whether darwin truncates to
    the terminal width when it is not a tty could not be established from
    here, and the implementation was left alone as instructed. If darwin did
    truncate, the new fixture fails visibly with the data-directory message -
    it does not certify a false match.
    GOOS=windows go vet ./... fails on internal/daemon/idemclaim_test.go:190
    (undefined: rowOnDisk, a Linux/darwin-only helper). Pre-existing, test
    only, invisible to the darwin gate; the six cross builds, which do not
    compile test files, all pass. Not touched in this batch.


4. Evidence
-----------

batch23/item1-red.txt    the old fixture under /bin/sh (passes) and /bin/bash
                         (fails with the gate's message)
batch23/item2-green.txt  the new fixture with the script's shebang changed to
                         /bin/bash: still passes - the fixture does not depend
                         on which shell interprets it
batch23/item3-red.txt    startHelperProcess rewired to the old `sh -c` shape:
                         the guard fails naming argv[1] and quoting the argv
                         it found (["sleep" "30"])
batch23/sweep.txt        the class sweep
batch23/unit.txt         go test ./internal/... -count=1: 28 packages, 0 fail
batch23/acceptance.txt   full acceptance with a root tcpdump capture:
                         27 top-level tests, all PASS, 146.8 s, exit 0
batch23/t5.txt           T5 alone with its own capture: PASS 32.0 s
batch23/t5-negative.txt  A2A_FAULT_THIRD_PARTY=1: FAIL naming the observer
                         4-tuple `tcp 127.0.0.1:40996 -> 127.0.0.1:21319`
batch23/selftest.txt     ceremony self-test: PASS 40.2 s
batch23/rerun-batch22-item{4,5,9}-red.txt
                         batch twenty-two's rules re-removed on this tree; the
                         three tests still fail when their rule is gone, so
                         the fixture was not weakened:
                           item 4: TestStatusRefusesAProcessThatIsNotTheUnit,
                                   TestProcessProblemComparesTheUnitWithWhatRuns
                           item 5: TestUninstallReportsAStepThatFailed,
                                   TestUninstallFailsWhileTheSupervisorStillHoldsTheUnit
                           item 9: TestClientRefusesANonLoopbackAddress,
                                   TestRunFileErrorNamesTheReason,
                                   TestDoRefusesThatNonLoopbackAfterTheAddressChanges,
                                   TestReachProblemNamesAnUnreadableRunDirectory

Other runs on the final tree:

  gofmt -l internal cmd test ..... nothing
  go vet ./... ................... clean
  GOOS=darwin GOARCH=amd64 vet ... clean (test files included)
  GOOS=darwin GOARCH=arm64 vet ... clean (test files included)
  go test -race ./internal/service ./internal/selftest ./internal/cli ... ok
  six cross builds (linux/darwin/windows x amd64/arm64) ... all succeed
  go test ./internal/... -count=1 ... 33.3 s, every package ok
  392 top-level test functions (391 at batch twenty-two), 197 .go files,
  48,494 lines across internal/ cmd/ test/ (vendor excluded).


5. What I could not verify, and the risk that is left
-----------------------------------------------------

This host is Linux; the gate is darwin. I cannot run `go test ./...` on darwin
from here, and saying otherwise would be the same lie one level up. What was
done instead:

  - the failure was reproduced on this host with bash standing in for the
    gate's /bin/sh, in the exact shape that fails there (item1-red.txt), and
    the fixture is proved not to care which shell interprets its script
    (item2-green.txt);
  - the darwin build of the package and its test files is type-checked by
    GOOS=darwin vet for both architectures, and the darwin binary links
    (six cross builds);
  - the guard fails at the fixture, by name, if the process is not the one
    that was started - so a darwin surprise shows up as
    "argv[1] should be the program that was started", not as a data-directory
    mismatch five seconds later.

Residual risk, stated plainly: the fixture assumes darwin's `ps -o args=`
prints the full argv for a script's interpreter. If it does not, this test
fails on the gate rather than passing wrongly, and the message will say which
of the five assertions broke.


6. For the reviewer
-------------------

- The implementation is untouched. `a2a peers`, `a2a doctor` and `a2a service
  status` on the real machine see exactly the code they saw at batch
  twenty-two; the local API, the unit writer and the process reader are the
  same bytes.
- The change is confined to internal/service/*_test.go. A reviewer diffing
  non-test files will find nothing but the new scripts/batch23-red.py.
- batch22/item{4,5,9}-red.txt were rewritten by the re-run above (same
  evidence, current tree). Timestamps are 17:51 PST; the batch twenty-two
  report's numbers are unchanged.
