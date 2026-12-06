# ARCH-341 S5 report — acceptance tests for gaps 1–6

> S5b (`impl/a2a-v0.2-s5b`) closes D1–D3 and settles O1–O3; see
> `ARCH-341-S5b-REPORT.md`. The results and open-gap statements below describe
> S5 as committed at `12c104f` and are kept as its history.

Status: tests written, reviewed twice, and committed. **Three production
defects exposed and left red**; no production file changed; no merge, no
deployment.
Branch `impl/a2a-v0.2-s5`, base `c266e43` (`impl/a2a-v0.2-s4`).
Go 1.27.4, Python 3.13, `CGO_ENABLED=0`.

Branch head: `b0e1808`, 10 commits, pushed to origin.

## 1. What this slice adds

| Gap | Test | File |
|---|---|---|
| G1 | `TestHumanPrincipalSignatureMatrix` | `internal/daemon/principal_test.go` |
| G2 | `TestAmbiguousPrincipalIsAudited` | `internal/daemon/principal_test.go` |
| G3 | `TestCompletePreClaimTakenRow` | `internal/daemon/claim_test.go` |
| G4a | `TestStatusIdemIsScopedToTheBearer` | `internal/daemon/gap4_test.go` |
| G4b | `TestMalformedEnvelopeCorpus` | `internal/daemon/gap4_test.go` |
| G5 | `FoundMatrixTests.test_found_matrix` | `tools/responder/test_a2a_responder.py` |
| G6 | `DoctorCLITests.test_doctor_cli` | `tools/responder/test_doctor.py` |

No production file is touched by this branch. The one named test not
implemented here is `TestCrashAfterSendUsesStatusPath`, which the design places
on the acceptance bench (§3.2 G5); the bench harness is S7 work (§6.2). The seam
it protects is covered from both sides meanwhile: the G5 matrix, and G4a's
assertions that `/local/v1/status` returns `msg_id` and `reply_to`, which
`found()` depends on.

### How the tests reach production

- G1/G2: two real TLS listeners, a seq-2 roster signed with the routine key pair
  and installed through `roster.Sign`/`Install` (the operator path), one signed
  envelope through `POST /v1/sync`, answers read from the receiver's committed
  result. Accepted rows are acknowledged through the local API and the processed
  receipt is decrypted and checked (stage, `for`). Refusals are checked against
  the operator's inbox projection, the whole receipt queue, the stored
  non-rejected row count and the peer `msgs_rx`.
- G3: the local API handler on a real node and token store.
- G4a: `localapi.ResponderStatus` with the real bearer store and a lookup that
  applies the daemon's own rule (`apiStatus`: a non-operator sees only rows it
  sent; hidden as 404, not 403), plus the same keys through
  `/local/v1/status`. Foreign and unknown keys are compared byte for byte on
  both surfaces, and the hand-supplied-foreign-row path pins the handler's own
  403.
- G4b: the daemon's ingress commit path (`acceptInbound`), with a positive
  control, an at-limit control and a structurally-valid oversized fixture.
- G5: the responder's `found()` against the existing fake IO, which already
  refuses subcommands `a2a_mem.build_parser()` does not define.
- G6: the deployed CLI entry point as a subprocess, with a stub `a2a` on PATH
  that answers `whoami`/`inbox` in the shapes the daemon emits.

## 2. Results

```
# focused
go test ./internal/daemon -count=1 -timeout 300s \
  -run 'TestHumanPrincipalSignatureMatrix|TestAmbiguousPrincipalIsAudited|TestCompletePreClaimTakenRow|TestStatusIdemIsScopedToTheBearer|TestMalformedEnvelopeCorpus'
  --- FAIL: TestCompletePreClaimTakenRow/second-complete-is-idempotent   (G3, D2)
  --- FAIL: TestMalformedEnvelopeCorpus/oversized-body                     (G4b, D3)
  --- FAIL: TestAmbiguousPrincipalIsAudited                               (G2, D1)
  G1 six/six rows PASS; G4a sixteen subtests PASS

# full package set (HEAD b0e1808)
go test ./internal/... -count=1 -timeout 900s
  27 packages ok; internal/daemon fails only on the three subtests above

# responder
cd tools/responder && python3 -m unittest test_a2a_responder test_doctor
  Ran 51 tests — OK
```

### 2.1 Acceptance package (pre-existing bench, not S5 evidence)

```
go test ./test/acceptance -count=1 -timeout 900s
  --- FAIL: TestT5NoThirdParty   (A2A_PCAP unset; needs root to capture)
  FAIL github.com/mmini-bot/a2a/test/acceptance 334.693s
```

Every other scenario passes, including `TestCeremonyWithoutARosterSaysItSawNone`.
That test failed once earlier while the unit suites ran concurrently: its own
cleanup asked a daemon to stop and it was still running 5 s later
(`batch27_test.go:191`), which kept the workspace. Rerun alone it passed in
28.856 s; the failure was contention, not a code difference, and is recorded
rather than hidden.

## 3. Production defects exposed (not fixed, not weakened)

### D1 — G2: the refusal audit omits the key id
Test: `TestAmbiguousPrincipalIsAudited` (`principal_test.go:322`).
Expected (design §3.2 G2): audit record with peer, key id, reason.
Actual: `{"side":"receiver","event":"rejected","msg_id":…,"peer":"a","reason":"ambiguous_principal"}`.
`sync.go:586-590` adds `key_id` only for the undeliverable case (`v.keyID`),
although `e.KeyID` is known there.
Impact: the operator cannot tell which credential claimed the human's identity
without the envelope, which the audit deliberately does not store.
Suggested fix: carry `e.KeyID` into the rejection event, or return it in the
verdict for signature refusals. Not applied.

### D2 — G3: a second complete answers CONFLICT, not ALREADY_COMPLETED
Test: `TestCompletePreClaimTakenRow/second-complete-is-idempotent`
(`claim_test.go:150`).
Expected (design §3.2 G3): 409 `ALREADY_COMPLETED`, no second receipt.
Actual: 409 `CONFLICT` `"message … is COMPLETED, not TAKEN"` (`local.go:912-915`).
Impact: `a2a_responder.py:350-356` completes on `ALREADY_COMPLETED` and parks any
other 409 in `stuck`. A responder that finished a row and lost the response
therefore lands in STUCK on every retry; the dead branch is the evidence that
this was meant to be idempotent.
Suggested fix: answer `ALREADY_COMPLETED` when the row is already COMPLETED and
the presented claim matches (or the row is the caller's). Not applied.

### D3 — G4b: the receive path accepts an oversized inline payload
Test: `TestMalformedEnvelopeCorpus/oversized-body` (`gap4_test.go:404`).
Expected (design §3.2 G4b): `malformed_envelope` or a size refusal.
Actual: `accepted`. `MaxInlinePayload` (256 KiB, SPEC §5) is enforced on send
(`local.go:403`) and the sync body limit is 32 MiB, but `validateInbound` never
checks the decrypted size. The at-limit control (exactly 256 KiB) is accepted,
so the boundary — not a broken fixture or the body cap — is what the +1 row
tests.
Impact: a contract break and an unbounded decrypt/parse surface per envelope.
Suggested fix: refuse `len(plain) > envelope.MaxInlinePayload` in
`validateInbound` before the commit, as `payload_too_large`. Not applied.

## 4. Design gaps found while writing the tests

### O1 — the responder status handler is not routed
`localapi.ResponderStatus` (`responder_identity.go:47`) has no non-test caller.
The responder's live status call goes to `/local/v1/status` (`apiStatus`), whose
rules differ: a human bearer reading its own row gets 200, and both/neither
selectors let `idem` win instead of 400. So three of the design's G4a rows
(human 403, both 400, neither 400) exist only in an unrouted handler; they are
tested at the handler boundary with production auth and the daemon's lookup, and
the overlapping rows are cross-checked on the live door. Decision needed: wire
`ResponderStatus`, or restate the G4a rows for `apiStatus`.

### O2 — "no row" means no readable row
A refused envelope persists a `Rejected` row (the dedupe/answer record; deleting
it would change redelivery semantics). The tests assert what a consumer sees:
zero rows in `opview.InboxFilter`, and every stored row for the id is `Rejected`.
If the design means "nothing on disk", that is a different requirement.

### O3 — the G6 operator-kind row is not producible
The design's row is whoami `kind=operator` with a matching scope. The daemon
reports the operator's scope as the literal `operator`, and `config()`
(`a2a_responder.py:36-41`) refuses any `A2A_SCOPE` that is not
`agent:<node>/<name>`. An operator credential is therefore refused twice before
doctor can report a field: at config load (`invalid agent scope`, exit 1) and,
for a copied operator token, as a scope mismatch. Both are pinned. The missing
`kind` check in doctor's predicate is real but unreachable with today's whoami;
adding it is defence in depth, and the design should say so or drop the row.

## 5. Mutation record (gate §3.5)

Each mutation was applied locally, the named test run, and the file restored;
`git status` afterwards showed tests only.

| Test | Mutation | Result |
|---|---|---|
| G1 | drop the enrolled-human branch in `checkEnvelopeSignature` | `host-key-enrolled` fails |
| G3 main | force the owner check so the empty-owner branch is skipped | pre-claim row answers 409 |
| G4a daemon | drop the non-operator scope in the `apiStatus` idem lookup | `daemon-agent-foreign` answers 200 with B's row |
| G4a human | drop the operator/agent kind gate in `ResponderStatus` | `human-bearer` answers 404, and `human-cannot-read-an-own-row` answers 200 |
| G4a handler | drop the row-sender check in `ResponderStatus` | `handler-scope-check-403` answers 200 |
| G4b | parse with `encoding/json` instead of `jcs.Unmarshal` | duplicate/unknown member read as `bad_signature` |
| G5 | make `found()` accept any status row | `direct-mismatch`, `status-mismatch`, `status-200-no-reply-to` fail |
| G6 scope | make the identity field always `ok` | `scope-mismatch` fails |
| G6 job | swallow the job read error as `cron_disabled=True` | `job-unreadable`, `job-invalid-json` fail |

D1–D3 are already red, so no mutation is needed to prove those assertions.

## 6. Review

Both reviewers saw the diff and the design rows only (no repo, no production
code), so their points about production were checked against the source before
being acted on.

### Round 1

- **Codex — REJECT**, seven blockers. Adopted: a separate subtest pins the
  handler's 403; G4b gained a positive control, a parsing oversized fixture and
  a whole-queue receipt count; G5's non-200 rows carry a matching `reply_to` so
  only the status code can veto them; G6's unreadable-job row starts from a
  disabled job and then fails the read. Codex confirmed the four red
  expectations then held. Answered rather than changed: "no row" vs a persisted
  rejected row (O2), and the demand to drive the whole G4a matrix through the
  production route (O1 — the route does not exist).
- **Claude — REJECT**, twelve blockers. Adopted: the circular foreign row left
  the handler table; byte-identical answers for foreign vs unknown keys on both
  surfaces (added); the stage column is carried by the reason set plus the
  positive and at-limit controls, since the answer has no stage field; the
  stored-row check no longer depends on the answer naming an id; the oversized
  fixture is proven to parse and an at-limit control proves the boundary; the
  wrong-claim fixture uses well-formed ids; the extra owner-prose assertion is
  gone; G2 checks the stored row like G1. Answered: the operator-kind row is not
  producible (O3), so the reachable operator refusals are pinned instead.

### Round 2

Both reviewers rejected again, with mostly new points; all were adopted.

- **Claude 1 / Codex 1**: `countNonRejectedRows` read through `opview.InboxFilter`,
  which already drops rejected rows, so it could not see a hidden row. Fixed:
  the count now reads the store with a match-all predicate, and the same
  unfiltered count plus the whole receipt queue are used for G1 and G2 refusals.
- **Claude 2 / Codex 2**: the oracle rows compared a foreign key read by alpha
  with an unknown key read by the operator, so an agent-specific leak could
  pass. Fixed: both keys are read by alpha on both surfaces.
- **Claude 3**: the handler's success rows accepted any non-empty `msg_id`.
  Fixed: the exact id is asserted.
- **Claude 4 / Codex 3**: G5 replaced reachable failure shapes with fabricated
  ones. Fixed: the reachable rows (404 with no fields, 200 without `reply_to`,
  200 with an empty `reply_to`) sit beside the probes, plus a 200 whose
  `msg_id` differs but whose binding matches.
- **Claude 5 / Codex 5**: the selector check only looked at the last argument.
  Fixed: `--idem` and its value are both asserted.
- **Claude 4 (G3/G4a state)**: the refusal rows asserted only the status code.
  Fixed: the G3 controls now require the row to stay TAKEN with its owner, claim
  and empty outcome; the 403 body must not contain the foreign row or its
  binding.
- **Codex 6** (G2 must require a stored rejected row): not adopted. The design's
  G2 row says "no row"; requiring the dedupe row would assert the opposite. The
  test requires any stored row to be `Rejected` and the store to hold no
  non-rejected row, which is the strongest reading consistent with the design.

### Round 3

Again both rejected, converging on the same small set; all adopted.

- **Claude 1 / Codex 1**: the oracle equality did not require 404, so a handler
  answering 403 or 200 to every miss of a non-operator would pass. Fixed: both
  alpha answers must be 404 on both surfaces, and byte-identical.
- **Claude 2**: the human row asked for the operator's row, which an
  ownership-only check would also deny. Fixed: a separate subtest hands the
  handler a row the human sent and still requires 403.
- **Claude 3**: G3 receipt checks filtered on `ReceiptFor`. Fixed: every check
  uses the whole queue as a delta, the retry compares outcome, detail and
  timestamp against the pre-retry row, and the foreign refusal requires
  `TakenClaim` to stay empty.
- **Claude 4**: G2 had no receive-counter assertion. Fixed: `msgs_rx` must not
  move on the ambiguous refusal.
- **Claude 5 / Codex non-blocker**: `chmod(0)` does not stop root reading the
  job file. Fixed: a directory is placed at `jobs.json`, so `open()` raises
  `EISDIR` for any user.
- **Claude non-blocker**: the report's file:line references were stale; they now
  point at the current lines.

### Round 4

Rejected again on three test-strength points; all adopted.

- **Codex 1 / Claude 2**: G3's first completion (and G1's post-ack count) still
  counted receipts by `ReceiptFor`, so a second receipt under another id would
  pass. Both are now whole-queue deltas of exactly one, with the binding and
  outcome still verified on the single queued row.
- **Claude 1**: `human-cannot-read-an-own-row` built the row with a guessed
  sender, so an ownership-only handler might also refuse it. It now resolves the
  human identity through the handler's own auth and uses `who.Agent` as the row
  sender, and asserts the resolved kind is `human`. The gate-drop mutation now
  turns both human rows red (200 and 404-to-403 respectively).
- **Claude 3**: `invalid-base64-sig` accepted `unknown_key_id`, which a
  key-lookup regression would also produce. It now requires `bad_signature`
  alone; production answers `bad_signature`, so no new defect.

### Round 5

- **Claude — APPROVE.**
- **Codex — REJECT on two points.** G1's baseline: fixed, acceptance must queue
  zero receipts before the ack, which the test now asserts (it passes, so
  ingress does not pre-queue one). G4a's three live rows: not fixed; that is O1,
  the unrouted handler, and it needs a decision rather than a test that either
  pins the live route's different rules or invents a route that does not exist.

## 7. Limits of this slice

- No S6 (gap 7), no D2 work, no bench harness, no A1–A11, no merge, no deploy.
- The bench-only `TestCrashAfterSendUsesStatusPath` stays with S7 by design.
- O1 needs a decision before G4a can be called fully acceptance-tested against a
  live surface; O3 needs a design edit or a defensive `kind` check.
