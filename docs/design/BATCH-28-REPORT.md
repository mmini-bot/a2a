# BATCH TWENTY-EIGHT

The run record was specified, and never written - in the one shape that matters, and the
failure was reported as a timeout.

Batch twenty-five settled what a run record means (pid, process start time, an answering
address; all three required) and taught `doctor` and resolution to read it. It was never
true that the daemon wrote nothing: on a data directory `a2a init` had created, the writer
ran, and batch twenty-five's smoke showed it. What was true is worse than a missing feature,
because it was invisible:

- **A start in a data directory with no `run/` died before the writer.** `daemon.Run` takes
  its lock at `run/daemon.lock`, and `config.AcquireLock` opens that path without creating
  the directory. `a2a init` makes `run/`, so every fixture and every fresh node had it - but
  a directory restored from a backup, or one whose `run/` was removed because a previous
  daemon would not stop, does not. The daemon refused to start at all, as a configuration
  error, and the only visible symptom was `the daemon wrote no run record naming pid N`.
- **A record that could not be written stopped the daemon** and said nothing. `startLocalAPI`
  returned the writer's error, which exits the process; nothing recorded why, and `doctor`
  printed "no run record in ..." - a confident sentence about a directory in which a daemon
  had tried to run.
- **The record did not carry when it was written.** A stale record said when its process
  started, never how old the file itself was.

And a fourth thing, found while reproducing the two red tests: **every CLI fixture shared
`127.0.0.1:7442`.** `buildDoctorFixture` initialised its node without `--api`, so all of
them bound the default port. A leftover daemon or a second `go test ./internal/cli` on the
same host made the fixture's daemon fail to bind - and the test then failed with exactly
`the daemon wrote no run record naming pid N`, about a daemon that never started. That is
reproduced here by running two CLI suites at once, and the fixtures now take a free port.

Evidence is in `batch28/`:

- `item1-red.txt` .. `item5-red.txt` - `scripts/batch28-red.py`: one rule reverted per run,
  and the test that must fail does (5 of 5). Item 1 is the restored-data-directory case
  (`the daemon exited before writing a run record`); item 3 is the fatal write; item 5 is
  the same rule seen through the built binary.
- `green.txt` - the batch's tests on the final tree: 3 PASS (2 in `internal/cli`, 1 in
  `test/acceptance`).
- `smoke.txt` - the real binary: record with `written_at` and `binary`, live PASS, `kill -9`
  then stale WARN naming the pid, restart with a new pid, clean stop leaves no run files,
  and a start after `rm -rf run/` creates the directory and writes the record.
- `check.txt` - `scripts/check.sh` with a packet capture: gofmt clean, vet clean, six cross
  builds, docs check, 25 packages ok, acceptance 288.7 s, exit 0.
- `t5.txt`, `t5-negative.txt`, `t5.pcap` - T5 alone (27.3 s, PASS) and the negative control
  (`A2A_FAULT_THIRD_PARTY=1`), which fails naming the observer's 4-tuple. The 737 MB
  full-run capture was deleted.

## 1. `run/` is created by the daemon itself

`daemon.Run` makes `run/` (0700) after loading the config and before taking the lock. A
data directory that lost `run/` is now a node that starts, not a configuration error. The
CLI's own path already did this before acquiring the lock in the re-baseline command; the
in-process/daemon path is what was missing.

## 2. The record carries when it was written

`RunRecord` gained `written_at` (RFC 3339, UTC). It is written with the rest of the record,
replaced atomically at every start, and is not used by the reader: the three facts are still
the pid, the process start time and the address. `written_at` is there so an operator can
tell a record written minutes ago from one written three hours ago when the process it names
is gone.

## 3. An unwritable record is one warning, not an exit

`writeRunFiles` attempts the record, then both mirrors, and returns the first error. The
mirrors are still written when the record fails - the address is how an operator reaches a
node whose record is missing. `startLocalAPI` logs **one** warning naming the path and the
error and keeps serving:

```
"level":"WARN","msg":"the run record could not be written; the daemon is serving, but a
command without --data-dir cannot find it from the record", ... "path": ".../run/instance.json"
```

When the record's write fails the daemon also leaves `state/run_record_error.json` (pid,
path, error, time). It is removed by the next record that is written and by a clean stop; a
note left after a stop would make doctor describe every cleanly stopped node as unavailable.

## 4. `doctor`: unavailable is `unknown`, not "no record"

`stale_run_record` gains one case, and only when the record is not live: if the daemon left
a note that it could not write the record, the row is **unknown**, naming the pid, the path,
the time and the error - "the run record is unavailable". `InspectRun` is not changed, and
the severity table is not changed: a stale record is still WARN, a live one PASS, and
neither is ever FAIL; unknown does not close the deployment gate either (the test asserts
`Fail == 0` and exit 0 with the row present).

## 5. The fixtures no longer share one loopback port

`buildDoctorFixture`'s `init` now passes `--api <free loopback address>` (`freeAPIAddr`).
Two CLI suites run at once - or one leftover daemon - no longer make a fixture's daemon fail
to bind and then report it as a missing record.

## What did not change

- The reader: `InspectRun` and the three facts. `LiveDataDir`, resolution and their warnings
  are untouched.
- The severity table: `stale_run_record` is WARN for a crashed daemon and never FAIL; the
  new unavailable case is UNKNOWN.
- The removal order on a clean stop: `data_dir`, `instance.json`, `api.addr` (the note under
  `state/` is cleared after them).
- The fields the reader compares: pid, the process start time, the address.

## Not verified here

- The macOS and Windows paths for process start times were not exercised on this host;
  the cross builds and `go vet` for those targets pass, and this batch does not change them.
- The unavailable note lives under `state/`, which a root daemon does not hand to the
  operator's account. As with `state/start.json` and `state/selftest.json`, `doctor` reads it
  through the running daemon; an operator running `doctor` after the daemon is gone gets the
  same permission wall those files already produce.

## Counts

435 test functions, 214 Go files, 52,320 lines outside vendor. Code touched:
`internal/daemon/{daemon.go,local.go}`, `internal/service/runrecord.go`,
`internal/doctor/runrecord.go`, `internal/cli/doctor_test.go` (the shared fixture);
tests `internal/cli/batch28_test.go`, `test/acceptance/batch28_test.go`;
`scripts/batch28-red.py`, `scripts/batch28-smoke.sh`, `docs/operations.md`, `SPEC.md`.
