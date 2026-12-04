# BATCH TWENTY-NINE

Eight lifecycle contradictions, all one shape: a component claims something the
process it started did not actually do. The daemon said "started" before its peer
listener was bound; install said "loaded" on a supervisor answer that named no
process; the ceremony said "the daemon started" from `GET /peers`; cleanup said
"stopped" over a child that needed SIGKILL; `service status` said "healthy" from
two different processes; the delivery loop said "delivered" from a budget that
restarted per request. And the supervisor said "restart it" to a configuration
refusal, which is how a broken unit becomes a crash loop nobody reads.

Everything is item-ordered as the review gave it. Evidence is in `batch29/`:
`item1-red.txt` .. `item8-red.txt` (`scripts/batch29-red.py`: one rule reverted
per item in a copy of the tree, and the item's tests fail - 8 of 8, and a revert
that still passes is reported loudly), `green.txt` (the batch's tests on the
final tree), `check.txt` (`scripts/check.sh` with a packet capture: gofmt, vet,
six cross builds, docs, 25 packages, acceptance), `t5.txt` and `t5-negative.txt`
(T5 alone, and the fault control), `smoke.txt` (the built binary: the ceremony
seal, readiness, the answering-process headers, crash/clean-stop/refusal marker
behaviour).

## 1. A configuration refusal is terminal for the supervisor

launchd cannot skip one exit status, so `KeepAlive` with `SuccessfulExit=false`
restarted exit 78 like any crash, and the throttle only paced the loop. The unit
now keeps alive by **path state** on a marker the daemon owns,
`<data-dir>/run/keepalive`:

- `service install` writes it before the first bootstrap, so the first start is
  restartable too;
- the daemon writes it at every start that gets both listeners up;
- the daemon removes it on a requested stop (exit 0) **and on a configuration
  refusal (exit 78)**, and leaves it after a crash or a kill.

So the supervisor restarts exactly what it should: crashes, not decisions. The
systemd counterpart keeps `Restart=on-failure` with `RestartPreventExitStatus=78`.
A refusal also records its reason in `run/config_refusal.json` (time, pid, exit,
reason), cleared by the next start that gets past its listeners; `service status`
prints `stopped after configuration refusal: <reason>` for such a unit instead of
"the service is not running". Two exits that are 78 are not refusals and do not
touch the marker: a fatal **after** the start was published is a crash the
supervisor must restart, and a start that found the lock held
(`config.ErrLocked`) left nothing to fix - the marker belongs to the daemon that
is running. `shouldRecordRefusal(err, served)` is the one predicate.

Tests: `TestLaunchdKeepAliveFollowsTheDaemonsRefusalMarker`,
`TestLaunchDaemonDoesNotRestartARequestedStop` (rewritten to the new contract: no
`SuccessfulExit` at all), `TestInstallCreatesTheRestartMarker`,
`TestSystemdStopsAfterAConfigurationRefusal`,
`TestStatusSaysStoppedAfterConfigurationRefusal`,
`TestStatusWithoutARefusalStillSaysNoProcess`, and (daemon)
`TestAConfigurationRefusalRemovesTheRestartMarkerAndRecordsWhy`,
`TestAFatalAfterServingIsNotAConfigurationRefusal`.

## 2. Install proves the process it started

`verifyRunning` compares three things and names the one that failed:

1. the unit file in effect - systemd must report a `FragmentPath` equal to the
   file just written (an **empty** one used to pass) and launchd must report the
   program;
2. a PID - `launchctl print` without a `pid =` line is a failed start, not a
   loaded one;
3. the process that PID is - asked directly with the run-record identity
   comparator: the pid exists, its start time does not move across the inspection
   (a recycled pid fails), its executable is the installed binary, and its
   `--data-dir` is the installed directory. `ExecStart` describes the file, not
   the process.

A staged install whose fake supervisor names a PID that is not a process on this
host skips only step 3 (there is nothing to ask); a PID that does exist is always
inspected, on a staged install too.

Tests: `TestInstallRefusesASupervisorAnswerWithNoUnitPath`,
`TestInstallRefusesALaunchdJobThatReportsNoPID`,
`TestInstallRefusesAPIDThatIsAnotherProcess`. The two batch-twenty-two install
tests keep their assertions; one fixture gained the `FragmentPath` a real systemd
answer always carries, so the data-directory comparison it is about is still the
one that fires.

## 3. The ceremony's children get an allow-listed environment

`startDaemon` and every signing subcommand now run with `PATH`, `HOME` and
`TMPDIR` only - never a copy of the operator's environment. `A2A_FAULT_THIRD_PARTY`
stops arming a real outbound dial in the daemons the ceremony starts, and
`A2A_DATA_DIR` no longer reaches a child (batch twenty-seven already made every
signing subcommand name its directory). The ceremony is an experiment about a
loopback boundary; inheriting the shell let the experiment arrange its own result.

Tests: `TestCeremonyChildrenDoNotInheritTheParentEnvironment` (a shim records the
environment it was given), and the acceptance test
`TestCeremonyChildrenCannotDialOut`: the real binary runs the whole ceremony with
`A2A_FAULT_THIRD_PARTY=1` and a non-loopback observer address inherited from the
parent; the ceremony must pass, no daemon log may contain `test fault armed`, and
nothing may connect to the observer.

## 4. Cleanup never removes a workspace under a live child

`stopDaemons` keeps the handle of a child whose exit was not observed (never
clears it), and `removeWork` refuses to delete the run's directory while any
handle is still held, naming the pid. A stop that needed SIGKILL is a finding,
not a success. The batch-twenty-two test that asserted "a process that had to be
killed was reported as a problem: none" was asserting the opposite of this
ruling; it now requires exactly one finding naming SIGKILL, and still asserts the
process is gone before `stopDaemons` returns.

Tests: `TestStopReportsAForcedKill`, `TestStopRetainsAnUnreapedChild`,
`TestWorkspaceIsKeptForAnUnreapedChild`, and the updated
`TestStopDaemonsWaitsForTheProcess`.

## 5. The successful-start records are published after both binds

The start record (`state/start.json`), the run record and its mirrors were
written before the peer listener was bound, so a bind failure replaced the
running daemon's evidence with a launch that never served, and left run files
describing a dead process. The daemon now binds the local API and the peer
listener first, then publishes the records together, then serves. A bind failure
closes the listener it opened and leaves nothing behind.

Test: `TestAFailedPeerBindLeavesTheStartRecordsOfTheRunningDaemon`.

## 6. Readiness is published after both listeners bind; the exit result is kept

`run/ready.json` carries the process identity (pid, start time), the API address
and the peer listener's address, and exists only while both listeners are bound
and serving; it is removed first on a clean stop. The ceremony waits for that
signal and checks it names the child it started (pid **and** start time), instead
of calling `GET /peers` "the daemon started". The child's exit result is retained
and reported: a forced SIGKILL and a non-zero exit are both ceremony failures.

Tests: `TestReadinessIsPublishedWithBothListenersBound` (the peer listener accepts
a connection at the moment the signal exists),
`TestReadinessMustNameThisChild`, `TestStopReportsAForcedKill`,
`TestStopReportsAChildThatExitedWithAnError`.

## 7. `service status` requires one process to answer both questions

Every local API response now carries `A2A-Pid` and `A2A-Started` (the answering
process and its start time, on refusals too), and `observe` fetches `/peers` from
**the data directory the unit names** rather than the plan's. `decide` requires
the answering pid - and, when both sides carry it, the start time - to equal the
supervised process, so a replacement daemon in the same directory can no longer
produce a healthy verdict for an exiting one. A daemon that predates the headers
cannot be compared; that is said in the report, not silently treated as a pass.

Tests: `TestLocalAPIReportsWhichProcessAnswered`,
`TestStatusRejectsAPeerAnswerFromAnotherProcess`,
`TestStatusAcceptsTheSupervisedProcessAnswering` (the positive control),
`TestStatusRejectsAnAnswerWithTheSupervisedPIDButAnotherStartTime`.

## 8. One absolute deadline for the whole delivery wait

`waitFor` computes the remaining budget **per request, at the moment it is made**,
against one absolute deadline, so a later item cannot finish after the deadline
and still be counted, and no delivery is reported after the deadline. The
diagnosis that a timeout carries has its own bounded budget
(`diagnoseBudget`, 5 s), instead of `remaining` - which was negative after the
deadline and silently became a fresh five seconds per request.

Tests: `TestWaitForUsesOneDeadlineAndABoundedDiagnosis` (two hanging receivers,
a 300 ms deadline: the old loop took 10.6 s because each request got its own
window), `TestWaitForDoesNotSucceedAfterItsDeadline`.

## What did not change

- The exit contract: 0 for a requested stop, 78 for a configuration error.
- The three facts of a run record (pid, process start time, an answering
  address) and the reader that checks them.
- `doctor`'s severity table: a stale run record is still WARN, never FAIL.
- `service status`'s three questions and its exit code; the peer-evidence rule
  (`no peer has been reachable since the last start`) is unchanged.
- The ceremony's seven steps and the record's binding (build, roster hash,
  expiry).

## Not verified here

- Real launchd behaviour. The unit is asserted as text (PathState on the marker,
  no `SuccessfulExit`), and the marker's write/remove is asserted through the real
  daemon binary; the macOS supervisor itself was not run on this host. launchd's
  `PathState` semantics (keep alive while the path exists) come from the
  `launchd.plist(5)` manual.
- Real systemd restart behaviour for 78; the unit text and the exit code are
  tested, the supervisor's reaction is not.
- The "recycled pid" arm of the process comparator: it needs a pid reused between
  two adjacent reads, which is not constructible; the comparator is the one
  batch twenty-five tests for the run record.
- The acceptance observer test skips on a host with no non-loopback IPv4
  address (this host has one, and the assertion was exercised).

## Counts

`git`-less tree; counts are from the final tree: 460 test functions, 219 Go files,
54,012 lines outside vendor. Code touched:
`internal/service/{service.go,refusal.go}`, `internal/daemon/{daemon.go,local.go,net.go}`,
`internal/localapi/localapi.go`, `internal/selftest/selftest.go`,
`internal/config/{os_unix.go,os_windows.go}`, `internal/cli/service.go`;
tests `internal/service/{batch29_test.go,unit_launchd_test.go,system_plist_test.go,service_test.go,batch22_test.go}`,
`internal/daemon/batch29_test.go`, `internal/selftest/{batch29_test.go,batch22_test.go}`,
`test/acceptance/batch29_test.go`; `scripts/{batch29-red.py,batch29-smoke.sh,check-docs.sh}`,
`docs/operations.md`, `SPEC.md`.
