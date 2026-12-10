# BATCH THIRTY-FOUR

The ceremony self-test line asked two questions at once and answered neither:
"did this build prove itself" and "is this node running the roster it thinks it
is". The first cannot depend on the deployment's roster - the ceremony is
hermetic and builds its own chain - and the second has nothing to do with the
ceremony. One line that mixed them printed a warning no node could ever clear,
which is the failure mode the project already named: a check that can never
pass is a check people stop reading.

## What was actually wrong

In this tree the record's `roster_hash` was the deployment's roster *at the
time of the run* (`internal/cli/selftest.go: nodeRosterHash`), and doctor
compared it with the node's current roster. So:

- every roster change after a ceremony - the normal operation of a fleet -
  turned every node's `ceremony_selftest` into `WARN no valid self-test for
  this deployment: a record for roster <old>, this node holds <new>`, forever,
  until someone re-ran the ceremony on each node;
- a ceremony run on a node that had not yet joined a chain recorded no roster
  at all, so that node was `WARN ... bound to no roster` even after it joined;
- the opposite defect was invisible: a daemon serving a roster that is no
  longer the one on disk (`roster install` carried out of band, a record left
  from another directory) produced no line at all. The batch's premise - that
  the record is bound to the ceremony's own roster - describes the shape the
  check would have if it had ever compared the ceremony's chain; either way,
  the one line could not answer the two questions, and the roster question was
  the one nobody could see.

## What changed

### 1. `ceremony_selftest` asks only whether this build proved itself

`doctor.SelfTestVerdict` no longer looks at any roster. The table, in one
place with its tests:

| the record says | verdict |
| --- | --- |
| nothing at all | WARN (no ceremony has been run) |
| no binary build | WARN (cannot be tied to what runs now) |
| another build | WARN, naming both builds |
| this build, FAILED | **FAIL**, with the step and the error |
| this build, passed, no expiry / unparseable expiry / expired | WARN, saying which |
| this build, passed, fresh | PASS: the age, the ceremony's own roster, the deployment it ran beside, and when the evidence ends |

A `PASS` reads, verbatim from the seal run:

```
PASS ceremony_selftest the last ceremony self-test passed at 2026-12-03T22:27:55Z (26.8 s) under binary 0.1.0-slice1; the ceremony's own roster sha256:8d7393a6...; it ran beside deployment roster sha256:932f8aba...; this node holds sha256:932f8aba... (no roster comparison: this says the build works); it is evidence until 2026-12-10T22:27:55Z
```

Batch twenty-six's severities stand: a recorded failure of this build is FAIL
whether or not its seven days have passed; expiry only takes the value out of
a pass.

### 2. `deployment_roster` is the node's own question, with its own evidence

The daemon records the identity of the roster it loaded in `state/start.json`
(`roster_hash` beside `roster_seq`). Doctor's new line compares it with the
hash of `roster/current.json` on disk:

- equal -> PASS, naming the hash and the time of the start;
- differ -> **FAIL**, naming both hashes: the node is serving a roster that is
  no longer installed, and a restart is the fix;
- no roster on the node -> PASS, `no roster installed (the node has not joined
  a chain)`;
- no start record, or one written by an older build (no `roster_hash`) ->
  UNKNOWN, saying which, because nothing can compare without it;
- a `current.json` that is present but does not verify -> UNKNOWN, pointing at
  `pinned_keys` for the reason (that check already fails).

Measured on the built binary (all three states, `batch34/ceremony-seal.txt`):

```
PASS deployment_roster the running daemon loaded sha256:932f8aba..., the roster file on disk, at 2026-12-03T22:28:34.870Z
FAIL deployment_roster the daemon loaded roster sha256:932f8aba... but the roster file on disk is sha256:1d6542b3...: the node is serving a roster that is no longer installed; restart it
PASS deployment_roster no roster installed (the node has not joined a chain)
```

### 3. The record observes the deployment without binding to it

`state/selftest.json` now carries:

- `roster_hash`: **the ceremony's own roster** - the fleet it built and
  rotated, or the first document of its chain when the run stopped earlier.
  Shown in the PASS line as "the ceremony's own", never compared.
- `deployment_roster_at_run`: the hash of the roster the receiving data
  directory held when the run started, or `none`. An observation: a record
  whose observation no longer matches the node still PASSes for the build, and
  the line shows what it saw.

The ceremony still signs nothing, installs nothing and writes nothing outside
its work directory; the digest test from batch twenty-seven
(`TestCeremonyIsHermeticAgainstADeploymentAtAnySeq`) still passes and now also
asserts that the record's roster is **not** the deployment's while
`deployment_roster_at_run` **is**.

### 4. The start record follows a roster installed while the daemon runs

This is one step past the letter of the batch, taken for the reason the batch
itself is about. `a2a roster install` on a node with a live daemon carries the
document to `roster/incoming/` and the daemon installs it; the daemon then
serves the new roster while `state/start.json` still named the old one, and
`deployment_roster` would FAIL a healthy node after an ordinary, supported
operation - exactly the "check that fires on legal states" defect. `Node.
installRoster` now calls `refreshStartRecord()`, which rewrites only the roster
fields and keeps the process's (build, start time, pid). Measured: the smoke
run's `roster install` printed `daemon running: carried to
data/roster/incoming/roster-2.json` and doctor kept PASSing.

## Tests

Every new test is in `internal/doctor/batch34_test.go`,
`internal/cli/batch34_test.go`, `internal/daemon/batch34_test.go`, and the
restated ceremony tests in `test/acceptance/{selftest_test.go,batch27_test.go}`.

| test | what it pins |
| --- | --- |
| `TestCeremonySelftestPassesForABuildThatPassedBesideAnotherRoster` | a fresh pass for this build is PASS although the record's roster is not the node's; the line names both hashes and attaches "ceremony's own" to the record's |
| `TestCeremonySelftestNamesBothBuildsWhenTheRecordIsForAnotherOne` | another build is WARN, naming both |
| `TestCeremonySelftestFailsForThisBuildWhoeverElseItRanBeside` | a FAILED record of this build is FAIL regardless of the roster and of expiry |
| `TestACeremonyRecordObservesTheDeploymentWithoutBindingToIt` | a record written as raw JSON with a `deployment_roster_at_run` that is *not* the node's still PASSes, and the observation is shown |
| `TestABareNodeHasNoDeploymentRosterToCompare` | `doctor.Run` on a data directory with no roster: `deployment_roster` PASS with `no roster installed (the node has not joined a chain)` |
| `TestDeploymentRosterComparesWhatTheDaemonLoadedWithTheFile` (cli) | a hand-written start record equal to the file -> PASS; a successor installed on disk with the record unchanged -> FAIL naming both, and doctor's exit is non-zero |
| `TestALiveRosterInstallMovesTheStartRecordWithIt` (daemon) | the housekeeping install path rewrites `roster_hash`/`roster_seq`, keeps `version`/`at` |
| `TestCeremonySelftest`, `TestSelftestJSONIsOneDocument`, `TestCeremonyIsHermeticAgainstADeploymentAtAnySeq`, `TestCeremonyWithoutARosterSaysItSawNone` (acceptance) | the real binary: the record's roster is the ceremony's own, `deployment_roster_at_run` is the deployment's (or `none`), and doctor's PASS names both |

Test-first evidence, all under `batch34/`:

- `item1-red.txt`, `item2a-red.txt`, `item2b-red.txt`, `item3-red.txt` -
  `scripts/batch34-red.py` reverts one rule at a time and requires the test to
  fail (it reports `all reds are red and all greens are green`);
- `pre-change-tests.txt` - every rule reverted at once: the new tests on a
  tree without the fix;
- `item*-green.txt`, `item3-acceptance-green.txt` - the same tests on this tree;
- `item2-pre-change-red.txt`, `item3-pre-change-daemon-red.txt`,
  `item3-pre-change-acceptance-red.txt` - the new tests run on the tree as it
  was before the change, captured first (the acceptance one is the real
  binary: "the record's roster is <hash>; it must be the ceremony's own and not
  the deployment's (<same hash>)").

## Verification

- `gofmt -l internal cmd test` - nothing; `go vet ./...` - clean;
  `GOOS=darwin go vet ./...` - clean (the test files type-check for the other
  gate).
- Six cross-builds: linux/amd64 11921496, linux/arm64 11262733, darwin/amd64
  11987088, darwin/arm64 11373010, windows/amd64 12446720, windows/arm64
  11596288 bytes (`batch34/crossbuild.txt`).
- `sh ./scripts/check.sh` with a capture (`batch34/check.txt`): gofmt, vet,
  six builds, `check-docs.sh` and `go test -count=1 ./...` all green except
  **T9**, which missed its 1.2x socket budget by 39 KB in the whole-suite run
  (`pushed 62784668, limit 62914560`) - the documented knife-edge. T9 alone
  passes twice (`batch34/t9-alone.txt`, 43.5 s and 59.1 s).
- T5 with a capture: PASS (`batch34/t5.txt`); the negative control
  `A2A_FAULT_THIRD_PARTY=1` FAILS naming the observer's 4-tuple and the
  unexpected `127.0.0.1:<port> -> 127.0.0.1:<observer>` packet
  (`batch34/t5-fault.txt`).
- Ceremony seal on the built binary in a fresh data directory: seven steps
  PASS, verdict line names the ceremony's own roster and the deployment it ran
  beside, doctor then reports `PASS ceremony_selftest` and
  `UNKNOWN deployment_roster` (no daemon had started there yet). With the
  daemon started, `deployment_roster` PASSes; after the record and the file
  were made to disagree, it FAILs naming both; on a bare directory it PASSes
  with the "not joined a chain" sentence (`batch34/ceremony-seal.txt`).

## Behaviour changes an operator will see

- A node whose deployment roster has moved since its last ceremony now reports
  `ceremony_selftest` as PASS (the build did prove itself) instead of WARN
  forever. The deployment it ran beside is in the line as an observation.
- `deployment_roster` is a new line. On a node that has not been restarted with
  this build it is UNKNOWN ("the start record names no roster hash"), never a
  FAIL: the record predates the field. It becomes PASS/FAIL on the next start.
- A daemon that serves a roster nobody installed any more is now a FAIL with
  both hashes. The ordinary operator path (`a2a roster install` while the
  daemon runs) does not produce it: the install is carried to the daemon's
  inbox and the record is refreshed.

## Decisions recorded

- **The record's field keeps its name.** `roster_hash` now means the ceremony's
  own roster, and `deployment_roster_at_run` is the observation. A record
  written by batches twenty-seven to thirty-three carried the deployment's hash
  in `roster_hash`; doctor no longer compares that field, so such a record is
  judged on its build and expiry only, and its `deployment_roster_at_run` is
  empty, which the PASS line says plainly ("the record does not say which
  deployment it ran beside"). Records expire after seven days anyway.
- **No roster comparison was replaced by another condition.** The build
  question is answered by the build and the clock; nothing else gates it.
  Nothing about the ceremony's isolation changed.
- **`deployment_roster` is FAIL, not WARN.** It is a definite disagreement
  between two files that both exist, and the fix (restart) is in the operator's
  hands. The three "cannot answer" states are UNKNOWN.

## On the real node here

`/var/lib/a2a` holds a node at seq 4 with a live daemon of the *previous* build.
The installed binary reports exactly the line this batch quotes:

```
WARN ceremony_selftest no valid self-test for this deployment: a record for roster sha256:a74e05f6..., this node holds sha256:9e264a6f...
```

and this batch's binary, asking the same node, prints the same line - because
`a2a doctor` asks the running daemon (`GET /local/v1/doctor`) and that daemon
is the old build; its answer is the answer. So the new lines appear on a
deployed node only after the daemon there is restarted with this build. That is
the ordinary deploy order (stop, replace, start, doctor) and the reason
`deployment_roster` is UNKNOWN rather than PASS before that restart. Nothing
was restarted on this machine: the coding-host's own daemon is not the batch's subject
and a restart here is the operator's call.

## Open question for the reviewer

The batch describes the record as "always bound to the ceremony's internal
roster". In this tree it was bound to the deployment's roster *as read at run
time*; the same line could not pass after any later roster change, which is the
structural warning the batch names, but the mechanism differed. If the
intended pre-state was the ceremony's own hash in `roster_hash`, the change
here is still the one the batch asks for - the field is now exactly that - and
no behaviour depends on the difference.
