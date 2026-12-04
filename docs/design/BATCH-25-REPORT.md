# BATCH TWENTY-FIVE

Stale evidence is not evidence. The operator of the longest-running node was right: batch
twenty-four's fix introduced a way to believe something false. A record a daemon leaves at
startup survives `SIGKILL`, a power cut and a panic, and twenty-four believed it as soon as
something answered on the loopback address beside it - so a command could say, with
confidence, `using the running instance at /srv/a2a` about a directory with no daemon in it.
That is the same fault as the two from the day before: a fact reported that was never
established.

Note on order: this batch is numbered twenty-five and was applied to a tree that already
carries twenty-six and twenty-seven. Nothing in those areas was touched: the `--json` stream
rule, the self-test binding, the ceremony's own workspace, roster, delegation and the gate
code are as they were.

Evidence is in `batch25/`:

- `pre-item1-red.txt` .. `pre-item5-red.txt` - the new tests on the tree as you had it
  (before this batch). All five fail, and the first one fails by printing
  `using the running instance at ...` for a record whose process was killed - the defect
  itself, not a compile error.
- `itemR1-red.txt` .. `itemR8-red.txt` - `scripts/batch25-red.py`: one rule reverted per run,
  and the test that must fail does (8 of 8).
- `green.txt` - the batch's tests on the final tree, 13 PASS.
- `check.txt` - `scripts/check.sh` with a packet capture: gofmt clean, vet clean, six cross
  builds, docs check, 25 packages ok, acceptance 250.2 s, exit 0.
- `acceptance.txt` - the whole acceptance suite for this batch's tree: 30 top-level tests,
  `PASS`, 253.0 s.
- `t5.txt`, `t5-negative.txt`, `t5.pcap` - T5 alone (16.2 s, PASS) and the negative control
  (`A2A_FAULT_THIRD_PARTY=1`), which fails naming the observer's 4-tuple.
- `smoke.txt` - the real binary: live record PASS, `kill -9`, stale WARN naming pid and start
  time, restart replaces it with a new pid, `SIGTERM` leaves no record.

The two full-run captures (766 MB and 700 MB) were deleted; the T5-only capture (1.3 MB) is
kept.

## What twenty-four already had, and what it did not

Already there, and kept:

- `run/data_dir` and `run/api.addr`, written atomically at start, removed on a clean exit.
- The precedence in `service.Resolve`: the running daemon's record, then the registration
  beside the unit, then the unit's arguments, then the OS default; `no installed instance
  found` as one line and exit 6; the resolution note on stderr; `--data-dir` still wins.
- `LiveDataDir`, which read the record and dialled the address - the right question, answered
  by one fact out of three.

Not there:

- The record carried no process identity, so a crash could not be told from a healthy node.
- `doctor` had no row for it: a crashed daemon was an unexplained silence.
- Nothing said why the answer came from further down the order.

One twenty-four test asserted the wrong rule, and it is replaced rather than weakened:
`TestLiveDataDirNeedsAnAnsweringDaemon` proved that a *closed* port means not-live, and its
fixture wrote a record with no pid at all. It now leaves a record naming this test process
and its real start time, asserts that this is live, and then closes the port and asserts the
warning, naming the address. The case it never had - address answering, process gone - is
`TestARecordWhoseProcessWasKilledIsNotLive`.

## 1. A run record is evidence only while the run is alive

`internal/service/runrecord.go` (new). `RunRecord` is `pid`, `started` (RFC 3339, UTC),
`data_dir`, `binary`, `api_addr`. `InspectRun(dir)` returns `Present`, `Record`, `Live` and
`Why`. A record is live only if it parses and is complete (pid > 0, a start time that parses,
an absolute data directory, an address) **and** all three facts hold:

1. the pid exists;
2. that pid is the process the record names - its process start time equals the recorded one,
   so a recycled pid does not pass;
3. the recorded address accepts a TCP connection.

Any failure is `Live: false` with one reason: `no such process`, `pid 1 now belongs to a
process started ... (the pid was reused)`, `nothing answers on 127.0.0.1:7071`, or the
record's own gap.

Process start time, per OS (`internal/service/process_*.go`):

- Linux: `/proc/<pid>/stat` field 22 (`starttime`, counted from the last `)` because the
  command name may contain anything) plus `btime` from `/proc/stat`, at USER_HZ 100 - the
  same arithmetic `ps` does.
- macOS: `ps -o lstart= -p <pid>` with `LC_ALL=C`, local time converted to UTC.
- Windows and anything else: not readable, so a record there is never evidence; the command
  falls back to the registration and the record's reason says the platform cannot check it.

A record with no identity - only the plain mirror an earlier build wrote - is not live, and
its warning says the record carries no process identity.

## 2. When it is not live, fall back and say so

`Resolve` probes each candidate in the same order as before and collects a warning for every
record that was there and was not an answer, then returns the first live one or falls through
to the registration. The warning is one line, printed on stderr before the note that says
which instance was used:

```
stale run record from pid 4726 started 2026-12-01T19:36Z at /var/lib/a2a; no such process
stale run record from pid 1 started 2026-12-01T19:36Z at /var/lib/a2a; pid 1 now belongs to a process started 2026-11-29T22:05Z, not this one (the pid was reused)
stale run record from pid 4726 started 2026-12-01T19:36Z at /var/lib/a2a; nothing answers on 127.0.0.1:7071
```

`a2a doctor` prints the same lines, including on the path that ends in `no installed
instance found`: a crashed node is not an empty machine. Under `--json` they stay on stderr,
so stdout is still one document (batch twenty-six's rule).

## 3. The record carries its own identity

`run/instance.json` is written by the daemon at every start, atomically, before it logs
`daemon started`; a restart replaces it, so an older record cannot survive a start. It is
removed on a clean exit, in the order `data_dir`, `instance.json`, `api.addr`: an interrupted
stop leaves the file that can still be checked. `run/data_dir` remains as a plain mirror for
scripts written against the previous release; it carries no identity and nothing reads it as
evidence. `run/` is still handed to the account that owns the data directory, and
`instance.json` is in that list.

The record's data directory is written as an **absolute** path. The binary smoke found this:
a daemon started with `--data-dir a` wrote `"data_dir": "a"`, and no reader could verify
that. `filepath.Abs` at write time; recorded here because the unit tests all stage absolute
paths and would not have caught it.

## 4. `doctor` gains `stale_run_record`

`internal/doctor/runrecord.go`. PASS when there is no record (a daemon that is not running is
normal) and PASS when the record is live, naming pid, start time and address. **WARN** when a
record exists and its process is gone, naming pid, start time, directory and the reason.
Never FAIL - a crash already shows up in `binary_version`, `endpoints` and whatever the node
stopped doing, and this row is the explanation, not a second alarm. The test asserts both the
row and the gate: `rep.Fail == 0` and exit 0 with the warning present.

## 5. Nothing deletes a stale record silently

Decision: no read path deletes it. `a2a doctor` is read-only by contract, and a resolution
path that deletes would be a write during argument parsing, before the warning it is supposed
to justify has been printed. Removal happens in exactly two places, both the daemon's own: a
clean stop (above) and the next start, which replaces the file atomically. Until one of those
happens the warning repeats, which is the honest behaviour: the record is the operator's
evidence that a node crashed.

## Behaviour changes an operator will see

- A daemon from a build *before* this one leaves only `run/data_dir`. Until it is restarted, a
  command with no `--data-dir` warns `run record ... is not evidence of a running daemon`
  and falls back to the registration. One restart clears it; nothing else is needed.
- A hand-started daemon whose data directory no unit names is still not discoverable (batch
  twenty-four's limit, unchanged).
- On a platform that cannot read process start times (Windows), the record is never evidence,
  so resolution always falls back there. Fail closed, not a guess.

## Not verified here

- The macOS `ps -o lstart=` path is not exercised on this host (Linux). The layout is the
  documented one, `LC_ALL=C` pins the day and month names, `GOOS=darwin` vet passes for both
  arches and both cross builds succeed; this batch does not claim a macOS run.
- Running `go test ./...` on darwin: same reason, unchanged from earlier batches.
- Observed and not touched: `a2a status` against an installed instance whose `run/api.addr`
  exists and `run/api.token` does not prints `a2a status: <nil> (the bearer token: no usable
  daemon (...))` and exits 1. That wording comes from the local-API client path and predates
  this batch; it is recorded here rather than fixed under cover of this requirement.

## Counts

432 test functions, 212 Go files, 51,727 lines outside vendor. Code touched:
`internal/service/{runrecord.go,instance.go,process_linux.go,process_darwin.go,process_unsupported.go}`,
`internal/daemon/{daemon.go,local.go}`, `internal/cli/{commands.go,doctor.go}`,
`internal/doctor/{runrecord.go,doctor.go}`; tests `internal/{service,cli,daemon}/batch25_test.go`
plus the two twenty-four fixtures that wrote a record without a process;
`docs/operations.md`, `SPEC.md`, `scripts/check-docs.sh`, `scripts/batch25-red.py`,
`scripts/batch25-smoke.sh`.
