# BATCH TWENTY-SEVEN

The ceremony is hermetic. Two acceptance tests were red for one reason, and the reason was
a policy I was applying without saying it: the ceremony signed *on top of* whatever roster
the machine had installed. Fixed as a rule, not as a patch, in the order you gave.

Evidence is in `batch27/`:

- `item1-red.txt` - the four ceremony tests on the tree as you had it. All four fail.
- `itemH1-red.txt`, `itemG1-red.txt`, `itemB1-red.txt` - `scripts/batch27-red.py`: one
  rule reverted per run, and the test that must fail does.
- `acceptance.txt` - the whole acceptance suite (with a packet capture), `PASS`, 261.8 s.
- `check.txt` - `scripts/check.sh` (gofmt, vet, six cross builds, docs check, `go test ./...`):
  exit 0, every package ok, acceptance 283.1 s, 421 test functions in the module. The two
  captures (760 MB and 742 MB) were deleted after the runs, as usual.

## What was actually wrong

`roster sign --prepare` fills `seq`, `prev` and `issued_at` from `--prev`, which defaults to
`--data-dir`'s `roster/current.json`. Since batch twenty-four every command with a
`--data-dir` flag resolves one when the flag is not stated: a live daemon's record, the
registration beside the unit, the unit's own arguments, then the OS default. The ceremony's
signing steps named no data directory, so on a machine where that resolution found a roster
the ceremony prepared **seq N+1 with `prev` = that roster's hash** and signed it. Your host
was at seq 2, so the step landed at seq 3; my reproduction node was at seq 3 and it landed at
seq 4. On a machine with nothing installed it found nothing and the step passed - which is why
it passed on my smoke run and failed on yours.

That is the worst shape a self-test can have: it passes or fails because of what the machine
did before, and the failure message blames the ceremony.

## 1. The ceremony generates its own chain, at seq 1, in its own workspace

- `internal/selftest/selftest.go`: `signingDir()` is a directory inside the run's work
  directory holding no roster. `runSigning()` runs `roster sign --prepare` and both
  `--partial` invocations there with `--data-dir` **stated**, so resolution cannot reach the
  deployment or the host's default. `--combine` already named the ceremony's own node.
  Every other subcommand the ceremony runs (`roster install`, `daemon`, `doctor`) already
  named its data directory.
- `serve-after-rotation` is unchanged in what it does and is hermetic by construction: all
  three rotated nodes are started from scratch with explicit `--data-dir`s and must serve.
- Nothing writes outside the work directory except the record; the acceptance test asserts it
  by digesting every file of the deployment before and after, allowing exactly
  `state/selftest.json`.

## 2. The assertion is the rule, not a number

The step now checks what "the ceremony's own chain" means, and reads the rule off the
protocol rather than off a literal:

```
const genesisSeq uint64 = 1        // the ceremony's own chain starts here, on every machine
wantEpoch := roster.NextEpoch(nil, pair)   // the epoch of a first roster
if cur.Seq != genesisSeq || cur.Prev != "" || cur.Epoch != wantEpoch { ... }
```

`cur.Prev != ""` is the part the old assertion could not express: a document signed on top of
something has a parent, and that is precisely the defect. The evidence line now says it in
words an operator can read: `prepared seq 1 with no parent in the ceremony's own workspace`,
`combined and verified: seq 1, no parent, epoch 0, signers captain+mate`, and, when the record
is bound, `the deployment's roster (sha256:...) was not extended`.

The same assertion runs against a node at seq 1 (`TestCeremonySelftest`), a node at seq 3 with
the host's resolution staged to point at it (`TestCeremonyIsHermeticAgainstADeploymentAtAnySeq`)
and a data directory with no roster at all (`TestCeremonyWithoutARosterIsBoundToNone`). Three
different machines, same first step - that is the property.

## 3. The record binds to the roster, not to a sequence

`state/selftest.json` now carries `version` and `roster_hash`; `roster_seq` is gone.
Doctor compares the hash of the node's current roster with the record's, through the same
`rosterIdentity` reader that produces it once. `SelfTestVerdict` keeps its table and its
severities exactly as batch twenty-six left them; only the identity it matches on changed,
because a sequence cannot distinguish two different rosters and the ceremony must not care
which sequence the deployment is at.

Behaviour change worth knowing: a record written by a build before this one has
`roster_seq` and no `roster_hash`, so doctor reports it once as
`no valid self-test for this deployment: the record is bound to no roster (...)`. Run the
ceremony once after deploying and it is a pass again. I did not keep reading `roster_seq` as
a fallback: a record that names only a sequence cannot tell a re-signed roster apart.

A data directory with no roster is not a failure: the ceremony passes, the record is written
with no binding, the terminal says `not bound to a deployment roster`, and doctor reports a
WARN that says what is missing rather than a pass it cannot support.

## Tests

New, in `test/acceptance/batch27_test.go` (typed against the built binary, because the defect
is in the argument resolution a real invocation performs - a library-level test would not have
seen it):

- `TestCeremonyIsHermeticAgainstADeploymentAtAnySeq`: deployment at seq 3, `A2A_DATA_DIR`
  staged to point at it (so any invocation that forgets its own `--data-dir` inherits it).
  Asserts exit 0, all seven steps, the step reports the ceremony's own seq 1 with no parent,
  every file of the deployment byte-identical afterwards except the record, nothing new
  written outside the record, and `roster_hash` equal to the deployment's roster hash as
  `roster show` reports it before and after.
- `TestCeremonyWithoutARosterIsBoundToNone`: empty data directory, asserts the ceremony
  passes, the record carries no binding, and doctor's `ceremony_selftest` is a WARN naming
  the missing binding.

Updated:

- `test/acceptance/selftest_test.go`: the two tests you named now assert `roster_hash`
  against `roster show --json`, and assert the same first step at seq 1.
  `nodeWithRosterAtSeq` builds a deployment at any depth.
- `internal/doctor/selftest_test.go`: the same table, with the roster's hash as the identity;
  every row and every severity unchanged. Two rows renamed to say what they now assert
  (`a record bound to no roster`, `a node with no roster to compare against`).

Red evidence: `scripts/batch27-red.py` reverts one rule at a time - `runSigning` back to a
bare `run` (the test fails with `seq 4 with parent sha256:...`), `genesisSeq` to 2 (fails
naming the rule), and the record's binding to empty (fails on the binding). `item1-red.txt`
is the stronger form: all four ceremony tests, unchanged tree.

## Scope

Untouched: CLI precedence and `noInstanceResolution`, the backlog check and its thresholds,
and the doctor severity table (its rows and severities are as batch twenty-six wrote them).
Docs: `a2a/docs/operations.md` section 4c now states the hermetic rule and the hash binding.
