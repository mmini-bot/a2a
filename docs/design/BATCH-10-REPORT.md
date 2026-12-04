# BATCH 10 REPORT — doctor and the daemon disagreed about the same chain

## Verdict

**Doctor was wrong; the daemon was right.** No roster needs correcting and no
new signature from you is needed.

The daemon accepted seq 7 (mate + offline recovery, `recovery:true`, epoch 1)
because that is exactly the recovery rule: a roster the offline key signs raises
the epoch by one. It accepted seq 8 (captain + mate, epoch 1) because the routine
pair leaves the epoch alone. Both decisions are correct.

Doctor classified seq 7 as "a roster signed by the routine pair" because of how
it read the bytes, not because of what the bytes say. `roster.Parse` decodes a
document without verifying it, and the set of keys that signed a roster lives in
an in-memory field (`Signers`, `json:"-"`) that only the verifier fills. Doctor
walked the stored history by parsing each file (no verification, `Signers`
empty) and then asked the shared rule "did the recovery key sign this?" against
that empty field. Every v2 candidate therefore looked like the routine pair, and
seq 7's epoch bump tripped the routine-pair branch. The installer always passed
a verified roster, so the same function answered correctly there. One function,
two different inputs: that is why the defect was invisible until a real host had
a real history.

## The fix: one rule, one input shape

The decision was already shared (`checkTransition`, exposed as
`TransitionProblem`). The bug was that it depended on a caller-filled
annotation. It now reads the signer set from the **signed document** (`Sigs`),
which every caller has:

- `internal/roster/roster.go`: `hasSigner(cand, KeyRecovery)` (read `Signers`)
  is replaced by `signerIDs(cand)[KeyRecovery]` (reads `Sigs`). `signerIDs`
  and the `TransitionProblem`/`checkTransition` comments now state why.
- The daemon path is unchanged in behaviour: a verified roster's `Sigs` and
  `Signers` name the same keys, so Install/commit/InstallSegment decide exactly
  as before.
- Doctor keeps calling `roster.TransitionProblem`; it now gets the same answer
  the installer gave, and only the wording of the report differs.

No roster format change. No change to the rule itself. Nothing became more
permissive: the same tests prove a routine pair raising the epoch, a recovery
replay, and a wrong signer set are all still refused (below, including a
negative control with the epoch rule deliberately weakened).

## Item 3: the `binary_version` UNKNOWN message

Behaviour is unchanged (no `state/start.json` => `unknown`, exit still 0). The
message now says what to do:

```
UNKNOWN binary_version no successful start is recorded (state/start.json is absent), so there is nothing to compare 0.1.0-slice1 with; restart the daemon once with this binary to record a successful start
```

`SPEC.md` and `docs/operations.md` were updated to say the chain check is the
installer's own rule and that `unknown` is not a pass.

## Red-before / green-after

Logs: `batch10/roster-red.txt`, `batch10/roster-green.txt`,
`batch10/doctor-red.txt`, `batch10/doctor-green.txt`,
`batch10/rule-neutered-red.txt`.

### 1. The exact chain (seq 6 routine / seq 7 recovery / seq 8 routine) makes doctor exit 0

Before (current code):

```
fail roster_chain: seq 7 does not follow seq 6: roster seq 7: a roster signed by the routine pair carries epoch 1, but this node holds epoch 0; only the offline recovery key may raise the epoch
--- FAIL: TestDoctorAcceptsTheRecoveryChainTheDaemonAccepted
```

After:

```
pass roster_chain: seq 8, epoch 1, roster_v 2, 3 authenticated version(s), prev chain intact
--- PASS: TestDoctorAcceptsTheRecoveryChainTheDaemonAccepted
```

### 2. A routine pair (captain + mate) that raises the epoch is refused by the daemon and reported by doctor

The daemon's part (`Store.Install`, the acceptance path) and the doctor's part
(both the report and the parsed-bytes decision) are asserted in one test. This
guard passed before the fix and must keep passing, so its red-before is a
negative control: with only the epoch rule disabled in a copy of the code it
fails, proving the test bites the rule and not the signer-classification bug.

Negative control:

```
--- FAIL: TestStoreRefusesRoutinePairRaisingTheEpoch
    transition_doc_test.go:70: the store accepted a routine-pair roster that raised the epoch
```

After (fix in place):

```
pass   ... (installing seq 6 succeeds, bad seq 7 refused by the store)
fail roster_chain: seq 7 does not follow seq 6: roster seq 7: a roster signed by the routine pair carries epoch 1, but this node holds epoch 0; only the offline recovery key may raise the epoch
--- PASS: TestDoctorAndDaemonRefuseARoutinePairRaisingTheEpoch
--- PASS: TestStoreRefusesRoutinePairRaisingTheEpoch
```

### 3. A recovery roster (mate + recovery, `recovery:true`) is accepted once and its replay refused

Negative control with the recovery branch weakened to accept an equal epoch:

```
--- FAIL: TestRecoveryRosterIsAcceptedOnceAndItsReplayRefused
    transition_doc_test.go:104: a replayed recovery roster was accepted
```

After (fix in place):

```
PASS: TestRecoveryRosterIsAcceptedOnceAndItsReplayRefused
  (first recovery roster accepted, seq=2 epoch=1; replay at epoch 1 refused with "not greater")
```

### 4. Two chains that differ only in the signer set

Same seq numbers (6/7/8), same epochs (0/1/1), same recovery flag; only the keys
that signed seq 7 differ. The mate+recovery chain passes doctor; the
captain+mate one fails.

Negative control (rule weakened):

```
--- FAIL: TestOnlyTheSignerSetDecidesTheChain
    transition_doc_test.go:160: the parsed-bytes decision accepted the bad chain
```

Before the fix, the good chain failed for the wrong reason:

```
transition_doc_test.go:157: the parsed-bytes decision refused the good chain: roster seq 2: a roster signed by the routine pair carries epoch 1, ...
```

After:

```
pass roster_chain: seq 8, epoch 1, roster_v 2, 3 authenticated version(s), prev chain intact   (good chain)
fail roster_chain: the roster history is broken: roster seq 7 is not signed by the pinned coordinator ...   (bad chain)
PASS: TestDoctorFollowsTheSignerSetNotTheSequenceNumbers
PASS: TestOnlyTheSignerSetDecidesTheChain
```

## Real-binary smoke on the exact reproduction

Built `/tmp/a2a`, generated three keys, `init`, signed seq 6/7/8 with the real
`roster sign` command (seq 7: `--mate-key --offline-key`, which computed
`epoch=1 recovery=true signers=mate,recovery`), laid them down as history +
current, then ran the binary:

```
PASS    config         node a, data directory is the one it was initialised on
PASS    pinned_keys    pinned captain+mate+recovery; roster seq 8 signed by captain+mate; every signer is a pinned key
PASS    node_identity  signing key, TLS pin and encryption key match roster seq 8
PASS    roster_chain   seq 8, epoch 1, roster_v 2, 3 authenticated version(s), prev chain intact
PASS    endpoints      no node advertises an endpoint (a pull-only fleet)
PASS    durability     "full", which is what linux can provide
PASS    store_index    index (rebuilt from the rows) consistent with 0 outbox and 0 inbox row(s)
PASS    disk           free 72.5 GiB, queued and retained data 0 KiB
UNKNOWN binary_version no successful start is recorded ...; restart the daemon once with this binary to record a successful start
exit=0
```

## Verification

- `gofmt -l internal cmd test`: clean.
- `go vet ./...`: clean.
- `go test ./internal/... -count=1`: all 15 test packages ok, no failures
  (`batch10/full-final.txt`).
- `go test -race ./internal/roster ./internal/cli ./internal/doctor`: ok
  (`batch10/race.txt`).
- Six cross builds (linux/amd64, linux/arm64, darwin/amd64, darwin/arm64,
  windows/amd64, windows/arm64): all succeed.
- Acceptance suite not re-run: this change does not touch the wire format or the
  roster format, and batch nine's acceptance stands.

## Files changed

- `a2a/internal/roster/roster.go` — `signerIDs` from `Sigs`; `checkTransition`
  uses it; comments state the one-decision invariant.
- `a2a/internal/doctor/doctor.go` — `binary_version` UNKNOWN message now says
  what to do.
- `a2a/internal/roster/transition_doc_test.go` — new: the shared decision over
  parsed bytes, daemon refusal of a routine-pair epoch raise, accept-once replay,
  signer-set-only chain.
- `a2a/internal/cli/doctor_chain_test.go` — new: the exact seq 6/7/8 chain,
  daemon+doctor agreement on the bad chain, signer-set-only comparison.
- `a2a/internal/cli/doctor_test.go` — `TestDoctorSaysUnknownWhenItCannotKnow`
  asserts the message tells the operator to restart the daemon.
- `SPEC.md`, `a2a/docs/operations.md` — the chain check is the installer's rule;
  `unknown` is not a pass and says how to clear it.

New tests: 7 test functions (`TestTransitionProblemClassifiesSignersFromTheDocument`,
`TestStoreRefusesRoutinePairRaisingTheEpoch`,
`TestRecoveryRosterIsAcceptedOnceAndItsReplayRefused`,
`TestOnlyTheSignerSetDecidesTheChain`,
`TestDoctorAcceptsTheRecoveryChainTheDaemonAccepted`,
`TestDoctorAndDaemonRefuseARoutinePairRaisingTheEpoch`,
`TestDoctorFollowsTheSignerSetNotTheSequenceNumbers`) plus one extended.
