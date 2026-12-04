# BATCH TWENTY-SIX

Three defects from batch twenty-four, fixed in the order you asked: the data stream
first, then which source answers, then the severity rule. Everything else in
twenty-four is untouched.

Evidence is in `batch26/`. Each item has the failing run on the tree as you had it
(`itemN-red.txt`) and the same run on this tree (`itemN-green.txt`).

## 1. `--json` is one JSON document on stdout

The rule, written into the docs and enforced by tests: with `--json`, stdout carries
one JSON document and nothing else; every note, warning, fallback line and human
sentence goes to stderr. A command with no document to print (an error, or no
installed instance) leaves stdout empty and carries the outcome in its exit code.

Two things were wrong, and only one of them was where you looked.

- Your diagnosis was one step off: the instance-resolution note was already written
  to stderr. `newFlags` points the flag set's output at stderr, and `parse` prints the
  note there. What broke the acceptance test was the helper: `runAudit` did
  `return so + se` and then `json.Unmarshal` on the joined string. On your host there
  is an installed instance, so the note printed, and the helper glued it to the JSON.
  The fix is in `test/acceptance/t10_t11_test.go`: the helper returns the two streams
  apart, and every failure message prints both.
- One command really did put a sentence on stdout: `a2a doctor --json` with no
  installed instance printed `no installed instance found` to stdout and exited 6.
  Under `--json` that sentence now goes to stderr. That was the only product-side
  violation in the eight commands you named.

Tests, one per command. Each one stages an installed instance in another directory,
so the resolved-instance note is guaranteed on stderr during the run, and then parses
stdout anyway - a note in the data stream fails the test with the same message your
gate printed:

- `internal/cli/batch26_test.go`, table `TestJSONCommandsKeepStdoutASingleDocument`:
  `audit verify`, `keys retained`, `peers`, `inbox`, `doctor`, `service status`,
  `delegation show`. It also asserts the resolution note is on stderr, so the test
  cannot pass by having no note at all.
- `test/acceptance/selftest_test.go`, `TestSelftestJSONIsOneDocument`: the ceremony
  starts three daemons and needs the real binary, so its test lives with the other
  ceremony test. It parses stdout and checks the document describes the run.
- `TestDoctorJSONKeepsTheNoInstanceSentenceOffStdout` covers the doctor fix above.

The notes are kept: `using the running instance at ...`, the file-fallback note, and
warnings are all still printed - on stderr.

What is not a JSON command and was left alone: `init`, `daemon`, `health`,
`roster keygen|sign|install|verify|rebaseline|derive`, `service install|uninstall`.
They print a value (a public key, a message id) or a sentence, and have no document.
The shared parser accepts `--json` there and it does nothing. If you would rather it
be refused than ignored, that is a small change, and I did not make it unasked.

## 2. `keys retained`: the daemon is the authority, and the note says which source answered

The rule is now stated once, in `daemonFirst` and in `keys.go`: the API is tried
first, a successful answer ends the command, and the files are read only when there
is no answer to be had from the daemon. The note names the source and the reason:

```
note: the daemon did not answer this question (no usable daemon (/dir/run/api.addr: ...));
      this answer was read from the files in /dir directly
```

Silence means the daemon answered. There is no other way to see a fallback.

Reasons the files are read, all named in that line: no daemon record, no socket,
connection refused, or a daemon that predates the endpoint (a plain 404). That last
one is the only case where a running process and a file read can disagree; it is
still allowed, because there is no answer to get from a daemon that does not serve
the endpoint, and batch twenty-two's doctor tests rest on that path. If you want a
404 to be a hard error instead, it is one line in `daemonFirst` - say so.

Both branches are tested:

- `TestKeysRetainedTakesTheDaemonsAnswerAndDoesNotReadTheFiles`: a real node whose
  files hold one key history, then a fake daemon in the same directory answering a
  different one. The printed answer is the daemon's, it differs from the file answer,
  and no fallback note is printed.
- `TestKeysRetainedFallsBackToTheFilesAndSaysWhy`: no daemon at all; the files answer,
  the note says so and says why, and under `--json` stdout still parses.
- `TestReadOnlyCommandsReadTheFilesPastAnOlderDaemon`: a daemon that 404s the
  endpoint; the note names that reason.
- `TestKeysRetainedAsksTheDaemon` (from twenty-four) is now hermetic: it stages
  resolution, so a host with a real installed instance can no longer make it fail on
  a note that has nothing to do with the fallback. That was the failure your gate
  hit at `daemon_api_test.go:83`.

## 3. One severity rule, one table

`doctor.SelfTestVerdict(record, version, rosterSeq, now)` is now the only place the
rule is written. `checkSelftest` reads the record, then calls it; the tests assert the
table:

| record | severity |
|---|---|
| none at all | WARN `no ceremony self-test is recorded` |
| unreadable or unparseable | WARN, with the read error |
| FAILED under this build and this roster | FAIL, with step and error |
| a pass or a failure under another build | WARN `a record for build X, this node runs Y` |
| a pass or a failure against another roster | WARN `a record for roster seq X, this node holds Y` |
| no build, no roster, or the node has no roster | WARN, naming which |
| a pass with no expiry, or an expiry that does not parse | WARN |
| a pass that expired | WARN `... passed at ... but expired on ...` |
| a pass bound to this build and roster, inside its expiry | PASS |

`TestSelfTestVerdictIsOneTable` walks every row with a fixed clock, so the table cannot
rot the way the old test did; `TestSelfTestCheckReadsTheRecordIntoTheTable` covers the
record layer (missing, unparseable, and a good record reaching the check).

The one judgment call, stated rather than made quietly: **a failure for this build and
this roster is FAIL even after its expiry passes.** Your two bullets overlap on that
row - the row your gate failed on - and I read the failure bullet as the stronger one.
The argument: expiry answers "is this still evidence that the deployment works", so it
takes the value out of a pass. It does not turn a recorded failure into an unknown;
the build and the roster are the same, so the failure is still about what is running.
A pass that expired is WARN, exactly as you ruled. If you meant expiry to override
even a failure, flip that block in `SelfTestVerdict` and the row of the table; nothing
else moves.

## Evidence

- `batch26/item1-red.txt` / `item1-green.txt`: T11, the JSON parse. Red and green were
  both run with a staged installed instance (`HOME` pointing at a directory with a
  unit and its record), which is the state of your gate host and not of this build
  host; without that staging neither run fails, which is exactly why the defect
  survived to your gate.
- `batch26/item2-red.txt` / `item2-green.txt`: the `daemon_api_test.go:83` row and the
  branch tests.
- `batch26/item3-red.txt` / `item3-green.txt`: the self-test table.
- `batch26/acceptance.txt`: the full acceptance suite under a root loopback capture,
  28 top-level tests and 4 subtests PASS, exit 0, 203.0 s, T5 green (5 A2A tuples,
  851 unrelated flows listed) and the new `TestSelftestJSONIsOneDocument` inside it
  (41.0 s).
- `batch26/t5-negative.txt`: the negative control with `A2A_FAULT_THIRD_PARTY=1`, exit
  1, naming the observer 4-tuple. `batch26/t5.pcap` is the capture it used.
- `batch26/unit.txt`: 28 internal packages, all ok.
- Also clean: `gofmt -l` empty, `go vet ./...`, `GOOS=darwin go vet ./...`, six cross
  builds (linux/darwin/windows x amd64/arm64), `-race` on `internal/cli` and
  `internal/doctor`, and `scripts/check-docs.sh`.

Docs: `docs/operations.md` states the `--json` contract and the new fallback wording,
and says that a failure is evidence whether or not its seven days have passed.
`scripts/check-docs.sh` now checks both sentences, so the manual cannot drift back.

## Not changed

- The Windows `go vet` failure in `internal/daemon/idemclaim_test.go` (`rowOnDisk`) is
  still there: pre-existing, test only.
- The darwin `ps -o args=` question from twenty-three is still open.
- Nothing in the roster, delegation, pairing or daemon code was touched.
- Batch twenty-five's liveness work is not in this tree; nothing here depends on it.

## Files

Changed: `internal/doctor/doctor.go`, `internal/doctor/selftest_test.go`,
`internal/cli/daemonfirst.go`, `internal/cli/keys.go`, `internal/cli/doctor.go`,
`internal/cli/daemon_api_test.go`, `test/acceptance/t10_t11_test.go`,
`test/acceptance/selftest_test.go`, `docs/operations.md`, `scripts/check-docs.sh`.
Added: `internal/cli/batch26_test.go`.
