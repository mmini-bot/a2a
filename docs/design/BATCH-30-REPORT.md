# BATCH THIRTY

A Windows service that is a service, not a scheduled task. `a2a service` was
Linux and macOS only and refused on Windows with "run the daemon under the
Windows scheduler until the SCM adapter exists". The adapter is built: three
cluster nodes are Windows, and "a resident A2A node" has to mean the same thing
there - starts at boot, restarts after a crash, and stops for good after a
configuration refusal.

**What was and was not exercised.** Nothing in this batch ran on a Windows
machine. Every SCM call sits behind `service.SCM`; the tests drive a fake
(`internal/service/servicetest`) and assert the transitions, and the boot
cross-compiles all six targets including `windows/amd64` and `windows/arm64`.
The real adapter (`internal/service/scm_windows.go`,
`internal/service/process_windows.go`, `internal/service/eventlog_windows.go`)
compiles and has not been run. The operator runs it on a Windows node and
reports back. This report does not claim otherwise anywhere.

Evidence is in `batch30/`: `item1-red.txt` .. `item7-red.txt`
(`scripts/batch30-red.py`: one rule reverted per item in a copy of the tree and
the item's tests must fail - 7 of 7, and a revert that still passes is reported
loudly), `green.txt` (the batch's 38 tests on the final tree), `check.txt`
(`scripts/check.sh` with a packet capture: gofmt, vet, six cross builds, docs,
every package, acceptance - now with `-count=1`, see item 8), `t5.txt` and
`t5-negative.txt` (T5 alone, and the fault control that must fail), `smoke.txt`
(the built binary: the ceremony seal, a real node's readiness and clean stop,
`daemon --service` refusing by name, the console refusal still exit 78, a staged
`service status`).

## 1. Registration

`a2a service install --system --data-dir <dir>` on Windows creates a service
named `a2a`:

- `StartType=auto` (boot), one machine-wide domain - there is no per-user
  Windows service, so an install without `--system` is refused with that
  sentence before anything is asked of the SCM;
- the image path is exactly `"<exe>" daemon --data-dir "<dir>" --service`,
  rendered by `windowsImagePath` (always quoted, backslashes doubled where they
  precede a quote) and written to the SCM verbatim through
  `windows.CreateService`, not through `mgr`'s own argument escaping, so what
  the SCM runs is what the definition names;
- a description ("a2a node daemon (data directory <dir>)");
- recovery actions: restart after 5 s for each of the first three failures,
  failure count reset after 24 h. Beyond its list the SCM repeats the last
  action (documented by Microsoft), so a fourth failure is restarted again -
  stated in the code and here rather than implied;
- no dependencies, no account (LocalSystem), no service SID.

It also writes `%ProgramData%\a2a\a2a.service` (a readable definition: service,
image, start, description, failure actions, log directory) and the same
`<definition>.json` registration the other platforms write, so a command with no
`--data-dir` resolves the node through the unchanged batch-twenty-four order
(record, then the unit's arguments). `TestWindowsInstallCreatesAServiceThatStartsAtBoot`,
`TestWindowsImagePathSurvivesQuotingAndParsing`,
`TestWindowsInstallRefusesAServiceForAnotherDataDirectory`,
`TestWindowsInstallInsistsOnSystem`, `TestWindowsRecordIsWhatResolutionReads`,
`TestWindowsDefinitionShowsWhatWasInstalled`.

Install then starts the service, waits for the SCM to report a running process,
and verifies: start type `auto`, the command line the SCM holds (binary and
`--data-dir`), and the executable the running process actually is. A start that
ends stopped is not waited out - the refusal record's reason is printed.

## 2. Service mode

`a2a daemon --service` runs the node under the dispatcher
(`internal/service/servicemode.go`, wired in `internal/daemon/servicemode.go`):

- `SERVICE_START_PENDING` immediately, `SERVICE_RUNNING` only after both
  listeners are bound and the start records are published (the daemon grew
  `RunWithReady`, and `Run` is `RunWithReady(..., nil)`, so nothing else
  changed);
- `Stop` and `Shutdown` cancel the same context a console SIGTERM does - the
  orderly stop console mode performs - after reporting `SERVICE_STOP_PENDING`;
- `Interrogate` re-reports running;
- the exit code is service-specific: 0 for a requested stop, 78 for a
  configuration refusal, and for a crash after serving the process exits
  **without reporting a stop** (`os.Exit(1)` in the handler), because the SCM's
  recovery actions only run for a service that terminates without
  `SERVICE_STOPPED`.

Console mode is untouched: `runDaemon` branches on the flag before it touches
anything, and `TestConsoleDaemonNeverAsksTheServiceManager` asserts zero SCM
calls on the console path while `TestServiceDaemonFormAsksTheServiceManager`
asserts the dispatch on the other.

## 3. A refusal must not become a restart loop

The SCM has no `RestartPreventExitStatus` and its recovery actions cannot skip
one code, so the mechanism is both halves at once:

- the service reports `SERVICE_STOPPED` **with service-specific exit code 78**.
  A clean stop does not run recovery actions at all (`RecoveryActionsOnNonCrash-
  Failures` is set to false explicitly), so the refusal is not restarted;
- before exiting, the daemon **disables the service** (`SetStartType disabled`).
  A start after the refusal fails at once. The record says so.

`run/config_refusal.json` keeps the daemon's reason and gains `service`, `code`
and `loop` ("the service was disabled, so it will not start again until it is
enabled"); `service status` prints
`stopped after configuration refusal: <reason> (service exit code 78; the
service was disabled ...)`, and the same sentence goes to the Windows Event Log
under the source `a2a`. Enabling the service again (`sc config a2a start= auto`)
or re-running `a2a service install` for the same data directory is the way back.

A crash is the opposite, and never disables the service: a fatal after the start was
published is `ErrConfig` in the daemon but `served=true`, so
`shouldRecordRefusal` says crash, the loop reports nothing, the process exits
and the recovery actions restart it. A start that found the lock held is not a
refusal either: it reports exit code 1 and leaves the service alone.

Tests: `TestServiceModeRefusalReportsTheCodeAndDisablesTheService` (code, state
sequence, disable, record fields, and that the next dispatch fails),
`TestServiceModeRefusalDisablesTheServiceOnARealNode` (a real `daemon.Run`
refusing an empty directory),
`TestServiceModeRefusalWithoutARecordStillStopsTheLoop`,
`TestServiceModeCrashAfterServingIsNotReportedAsAStop`,
`TestServiceModeLockHeldIsNotARefusal`,
`TestWindowsStatusQuotesTheRefusalAndItsServiceExitCode`.

## 4. Status reads back what is running

`observeWindows` asks the SCM for state, pid, the command line it holds, the
start type and the executable the process actually is (`QueryFullProcessImageName`),
then compares three statements: the SCM's command line, the definition file, and
the registration - plus the running process. A service that is `RUNNING` with a
data directory other than the installed one is a failure naming both, and the
process line is printed from what answered, not from the unit.

A definition file with no service behind it is not "not installed" and not "not
loaded": it is a stated problem naming the file and the SCM.

Tests: `TestWindowsStatusNamesBothDataDirectoriesOfARunningService`,
`TestWindowsStatusSaysWhenTheSCMHasNoServiceBehindTheDefinition`,
`TestWindowsStatusQuotesTheRefusalAndItsServiceExitCode`.

## 5. Uninstall

Stops the service, waits up to the contract's 10 s for the SCM to report it
stopped, escalates to `TerminateProcess` only when it did not, and **prints the
kill as a warning** (the CLI prints uninstall warnings now; it did not before,
and a recorded finding that is never shown is not recorded). Then deletes the
service and waits for it to leave the SCM's database, removes the definition and
the registration, and leaves the data directory alone. Every step that failed is
named and makes uninstall non-zero.

Tests: `TestWindowsUninstallStopsDeletesAndLeavesTheDataDirectory`,
`TestWindowsUninstallRecordsAForcedKill`,
`TestWindowsUninstallFailsWhenTheServiceWillNotStop`.

## 6. Durability and paths

- **Rename over an open file.** `fsutil.WriteFileAtomic` now replaces through
  `renameOver`: twelve attempts with a growing delay (about 1.7 s), because
  Windows fails a rename over a file another process holds open and the window
  is short. Every write that matters at start - `state/start.json`,
  `run/instance.json`, `run/ready.json`, `run/api.addr`, `run/data_dir`,
  `run/keepalive` - goes through it.
- **"Landed, not proven durable" is not "failed".** Windows returns
  `fsutil.ErrDirSyncUnsupported` after the bytes and the rename are in place.
  Writing that answer as a failure would have made every Windows node report
  `run_record_error` forever. `fsutil.Landed(err)` is the distinction, and the
  run record, the registration, the refusal record, `start.json`, `ready.json`
  and the mirrors use it. The store's `ErrNotDurable` behaviour is unchanged.
- **A run record is evidence on Windows now.** Batch twenty-five said the
  process start time "cannot be read" there and fell back to the registration.
  It is readable: `GetProcessTimes` (`internal/service/process_windows.go`), so
  the same three-fact check applies and a Windows node's record is evidence of a
  live process instead of a warning on every command. This changes a batch-25
  statement; it is a deliberate change, not an oversight. `inspectProcess`
  returns the executable only - the command line lives in the target's PEB, and
  every Windows caller uses the SCM's image path instead.
- The POSIX helper fixture in `internal/service/helper_process_test.go` skips on
  Windows by name now, because the script cannot start there; the reader has its
  own Windows-only test.

Tests: `TestWriteFileAtomicRetriesARenameBlockedByAnOpenFile`,
`TestWriteFileAtomicGivesUpAndKeepsTheOldFile`,
`TestLandedTreatsTheWindowsDurabilityAnswerAsWritten`.

## 7. Logs

`a2a daemon --service` redirects the process's standard streams to
`log\a2a.out.log` and `log\a2a.err.log` in the data directory before it connects
to the dispatcher (a service has no console; the node's own `log/a2a.log` is
opened by the daemon as before). A fatal refusal is also written to the Windows
Event Log under the service name: `service install` registers `a2a` as a source
against the system's `EventCreate.exe` message file (so the text renders), and
the refusal path writes one error entry with the same sentence `service status`
prints. Test: `TestServiceModeWritesItsOutputToTheLogFiles`. The Event Log half
is compile-checked only.

## 8. The gate that was lying

`scripts/check.sh` ran `go test ./...` without `-count=1`. The acceptance suite
builds its binary from source at run time, which the test cache cannot see, so
the second run of the gate printed `ok a2a/test/acceptance (cached)` about a tree
whose daemon had just changed. That is the same class of fault this batch is
about, so it is fixed: the gate now runs `-count=1`, and `check.txt` records a
real 281 s acceptance run.

## Decisions worth arguing with

- **Refusal exit code is 78**, reported as a service-specific error, to match
  `RestartPreventExitStatus=78` in the systemd unit. It is not a Windows error
  number and does not pretend to be one.
- **Disabling is the loop-stopper.** Microsoft's own lever for "do not restart"
  is the recovery-action flag; that flag cannot skip one code, and the SCM
  cannot be told "except 78". A disabled service is a decision an operator
  reverses, and the refusal file says the reversal is needed.
- **Three recovery actions, not four.** The SCM repeats the last one beyond the
  list; a fourth action is therefore not expressible as "stop trying" without
  also removing the third restart.
- **`install` requires `--system`.** A Windows service is machine-wide; silently
  accepting a per-user request and installing a machine-wide service would be
  the kind of quiet substitution this project keeps removing.
- **The definition file is written, and the SCM does not read it.** It is the
  operator's record and the resolver's source; `service status` compares it with
  the SCM so a hand-edit shows up as a mismatch instead of as truth.

## Open questions for the operator's Windows run

1. Does the SCM actually leave a refused (clean-stop-with-code) service
   un-restarted with these recovery settings? The flag is set explicitly, but
   only a real node can confirm it.
2. `svc.Run` is called from the main goroutine; Windows documents
   `StartServiceCtrlDispatcher` as a main-thread call and Go may migrate the
   goroutine. Standard Go services do this, but it is unverified here.
3. A disabled service that the operator re-enables keeps its failure count; a
   crash loop after re-enabling restarts three times and then keeps restarting
   (the repeat rule). Worth watching on a real node.
4. `DeleteService` leaves the entry marked for deletion until every handle
   closes; uninstall waits 2 s for it to go and only then reports a problem.
5. Event Log entries have no message table of their own; the text renders through
   `EventCreate.exe`'s. A numbered message of our own is packaging work.
