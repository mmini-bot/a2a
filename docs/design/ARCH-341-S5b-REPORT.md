# ARCH-341 S5b report — defects closed, live status contract settled

Status: complete. Branch `impl/a2a-v0.2-s5b`, base `12c104f`
(`impl/a2a-v0.2-s5`), four commits; the branch head is what
`origin/impl/a2a-v0.2-s5b` names.
Go 1.27.4, Python 3.13, `CGO_ENABLED=0`.
Nothing merged, nothing deployed; S6/D2-by-design and the bench harness are not
started.

## 1. What changed

| Ruling | Change | Production files |
|---|---|---|
| D1 | `ambiguous_principal` refusals carry the signing `key_id` in the audit event | `internal/daemon/sync.go` |
| D2 | `ALREADY_COMPLETED` exists, maps to 409, and a caller entitled to a COMPLETED row gets it without a rewrite or a second receipt | `internal/localapi/localapi.go`, `internal/daemon/local.go`, `internal/cli/commands.go` |
| D3 | inbound inline payloads over `envelope.MaxInlinePayload` are refused `payload_too_large` before any commit | `internal/daemon/sync.go` |
| O1 | the unrouted `localapi.ResponderStatus` handler and its handler-only tests are removed; `apiStatus` is the only claimed status surface | `internal/localapi/responder_identity.go`, `internal/localapi/responder_test.go`, `internal/daemon/gap4_test.go` |
| O2 | "no row" is defined as no readable row; the persisted Rejected row is intentional | `internal/daemon/principal_test.go` (comment) |
| O3 | the operator-kind G6 row is recorded as not producible; the two reachable refusals are pinned and the missing kind check is defence in depth | `tools/responder/test_doctor.py` (comments) |

Design text updated: `docs/design/responder-go-wiring.md` (no `ResponderStatus`
wiring; `apiStatus` is the contract), `docs/design/responder-daemon.md` §5.2,
§5.3, §9 test list and A15 (idempotent complete semantics; 404 for a foreign
key; human own-row 200; `idem` wins).

### D1 — ambiguous principal key id

`validateInbound` attaches `e.KeyID` to the verdict only for
`ambiguous_principal`; every other signature refusal and the undeliverable
key-id path are unchanged. The audit event writes `key_id` when the verdict
carries one, which it now does for this refusal. The answer, its receipt and
the stored row are unchanged.

### D2 — second complete is idempotent

`localapi.CodeAlreadyCompleted = "ALREADY_COMPLETED"`, mapped to HTTP 409 in
`statusForCode`. In `apiComplete`, after the L3 marker check and before the
claim block, a COMPLETED row answered to an entitled caller returns
`ALREADY_COMPLETED`:

- entitled means the caller owns the row (`taken_by`), or the row records no
  claimant (the pre-claim migration form the take path already admits), and the
  presented claim is the one recorded (or none is recorded);
- a foreign owner or a wrong claim falls through to the existing checks and
  still answers 409 `CONFLICT`;
- the row is not mutated and no outcome receipt is queued.

The CLI's `complete --json` now prints `{"status":409,"code":"ALREADY_COMPLETED"}`
for that refusal, as it already did for `CONFLICT`/`NOT_FOUND`. Without that,
`a2a_responder.py` would read status 0 and park the row, so the responder's
existing `ALREADY_COMPLETED` branch is now live end to end. A CLI test pins the
mapping.

### D3 — receive inline payload cap

Checked in `validateInbound` after decryption and the payload-hash comparison,
before `acceptInbound` commits anything: `len(plain) > envelope.MaxInlinePayload`
answers `payload_too_large`. Exactly the limit is accepted; the HTTP body cap is
not consulted as the contract boundary.

### O1 — live status contract

`ResponderStatus`, `ResponderStatusRow`, `ResponderLookup` and
`ErrResponderStatusMissing` had no non-test caller and were removed, with the
handler-only rows (human 403, both/neither 400, hand-supplied foreign row 403)
and the now-unused test helpers. `TestStatusIdemIsScopedToTheBearer` now drives
the real `apiStatus` door only: operator-own and agent-own 200, foreign and
unknown byte-identical 404, human own-row 200 (as implemented), no existence
oracle. `ResponderWhoami` stays; it is the reference shape for the live
`/local/v1/whoami`.

## 2. Results

```
# focused (the five S5 gap tests)
go test ./internal/daemon -count=1 -timeout 300s \
  -run 'TestHumanPrincipalSignatureMatrix|TestAmbiguousPrincipalIsAudited|TestCompletePreClaimTakenRow|TestStatusIdemIsScopedToTheBearer|TestMalformedEnvelopeCorpus'
  ok  github.com/mmini-bot/a2a/internal/daemon  2.664s
  --- PASS: TestCompletePreClaimTakenRow (6 subtests)
  --- PASS: TestStatusIdemIsScopedToTheBearer (6 subtests)
  --- PASS: TestMalformedEnvelopeCorpus (8 subtests)
  --- PASS: TestHumanPrincipalSignatureMatrix (6 subtests)
  --- PASS: TestAmbiguousPrincipalIsAudited

# full package set
go test ./internal/... -count=1 -timeout 900s
  28 packages ok; five packages have no test files (ids, notimpl, peerview, probe, servicetest)

# the CLI half of the D2 chain
go test ./internal/cli -count=1 -run TestCompleteAlreadyCompletedReachesTheResponder
  PASS

# responder
cd tools/responder && python3 -m unittest test_a2a_responder test_doctor
  Ran 51 tests — OK

# format/vet
gofmt -l internal/daemon internal/localapi internal/cli
  internal/localapi/responder_claim.go     (pre-existing: one alignment column, not touched here)
go vet ./internal/daemon ./internal/localapi ./internal/cli
  VET-OK
```

One contention flake was seen once in `internal/cli` during a combined run
(`TestSendIdemFlagMergesRetries`, UNROUTABLE under parallel package load); it
passed alone immediately and in both full-package runs. Same class as the S5
report's noted contention.

## 3. Mutation record

| Mutation | Result |
|---|---|
| `completeAnsweredFor` returns true unconditionally | `foreign-completed-row-is-refused` and `wrong-claim-on-own-completed-row-is-refused` fail (409 CONFLICT expected) |
| D1 and D3 were red at `12c104f` before the change | `TestAmbiguousPrincipalIsAudited` (no `key_id`), `oversized-body` (accepted) — recorded in the S5 report, re-observed on this branch before the fix |

## 4. Not started

S6/gap 7, the bench harness and `TestCrashAfterSendUsesStatusPath` (S7), A1–A11,
any merge, any deployment. `internal/localapi/responder_claim.go`'s pre-existing
gofmt drift was left alone to keep this branch to the ruled-on changes.
