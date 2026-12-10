# ARCH-341 S5c report — review cleanup for S5b

Status: complete. Branch `impl/a2a-v0.2-s5c`, base `ad871d7`
(`impl/a2a-v0.2-s5b`). Nothing merged, nothing deployed, S6 not started.
Go 1.27.4 (from `~/sdk/go`; the Homebrew Go 1.22.2 in `/usr/local/go` cannot
link a test binary this OS will run), Python 3.13, `CGO_ENABLED=0`.

Grok Bot's S5b review: **APPROVE (conditional)**, five non-blocking items. All
five are closed here. One of them turned out to be a production ordering bug,
not a test-isolation problem.

## 1. Items and outcomes

| # | Item | Outcome | Files |
|---|---|---|---|
| 1 | `internal/localapi/responder_claim.go` may be test-only dead code | deleted, with its unit test; design text now points at the live inline implementation | `internal/localapi/responder_claim.go` (gone), `internal/localapi/responder_test.go`, `docs/design/responder-go-wiring.md`, `.github/workflows/responder.yml` |
| 2 | D2: prove a pre-claim migration row cannot be misused by a foreign claim | negative test added, four subtests | `internal/daemon/claim_test.go` |
| 3 | D3: pin exactly `MaxInlinePayload+1` | dedicated boundary test added | `internal/daemon/gap4_test.go` |
| 4 | `TestSendIdemFlagMergesRetries` flake | classified as a **real production ordering race**; fixed and re-verified under the same load | `internal/daemon/daemon.go` |
| 5 | no code/doc/CLI still references `ResponderStatus` | audited; no live reference remains | — |

### 1.1 The dead helper (item 1)

`grep -rn "ResponderAck\|ResponderComplete"` before the deletion found exactly
three non-`.git` call sites: the definitions, `responder_test.go`, and the
wiring text in `docs/design/responder-go-wiring.md`. Every other symbol in the
file (`ResponderClaimRow`, `ResponderFault`, `ResponderForceAudit`,
`responderFault`, `responderUUID`) was reachable only through those two
functions, so production had no caller and nothing could be wired without
introducing one. The file was deleted rather than wired:

- the live claim decisions are `takeClaim`/`take` and `completeAnsweredFor` in
  `internal/daemon/local.go`, inside the same durable write as the row move;
- `TestResponderClaim` went with it; `TestResponderWhoami` stays and now says
  why there is no claim helper;
- the pre-existing gofmt drift (one over-aligned column in
  `ResponderForceAudit`) disappeared with the file: `gofmt -l .` is now empty;
- `.github/workflows/responder.yml` ran `go test responder_claim.go
  responder_identity.go responder_test.go`; with the file gone that line would
  fail in CI, so it now runs the two remaining files;
- `docs/design/responder-go-wiring.md` no longer presents the helper as a patch
  to apply. It describes the live behaviour and records the deletion.

The deletion also removed a documented-vs-live divergence instead of freezing
it: the helper answered `ALREADY_TAKEN` with `taken_by`/`taken_claim`, while the
live ack path answers 409 `CONFLICT` with no such fields. The wiring doc now
says so; `docs/design/responder-daemon.md` §5.2 still names the helper's
vocabulary and is flagged there rather than rewritten (it is design history, not
wiring).

### 1.2 D2 migration row (item 2)

`TestPreClaimTakenRowIsNotSeizableByAForeignClaim` adds the negative case the
review asked for. It uses a second agent token and an ownerless row addressed to
no agent, so the caller really is foreign to the responder:

| Subtest | Pins |
|---|---|
| `ack-cannot-adopt-the-migration-row` | an ack with a claim (and with `claim_only`) is 409 and leaves `taken_by`/`taken_claim` empty: the migration branch is complete-only, ack cannot seize the row |
| `first-caller-completes-without-inventing-an-owner` | the first caller with a claim completes it (200), exactly one receipt, and the row is not retro-assigned an owner or claim |
| `second-different-claim-cannot-complete-it-again` | a different claim after that is 409 `ALREADY_COMPLETED`, zero receipts, outcome/detail/time unchanged |
| `unrelated-agent-cannot-reach-a-row-addressed-to-another` | the recipient check runs first: 403 `AGENT_SCOPE`, row untouched |

Why this is the intended behaviour and not a hole: a pre-claim TAKEN row has no
recorded owner because the columns did not exist when it was taken. Refusing
every caller would strand it forever, which is why the first caller that
presents a claim may finish it. What D2 must not allow is a *second* use of the
same door, and the third subtest shows there is none: once completed, the row
answers the idempotent refusal and is not rewritten. The test also pins that the
completion does not write an owner, which is what makes that refusal
`ALREADY_COMPLETED` rather than `CONFLICT`; a future change that records the
completer must change both together.

### 1.3 D3 boundary (item 3)

The corpus fixture at `gap4_test.go:193` was already exactly `limit+1`, but its
expected-reason list accepted three reasons, so it did not pin the cap. The new
`TestInlinePayloadOverLimitByOneIsRefused` builds `limit` and `limit+1` from the
same constant, parses and decrypts each fixture to prove the plaintext length,
then asserts: `limit` accepted, `limit+1` rejected for exactly
`payload_too_large`, and the refusal stores no readable row, queues no receipt
and leaves `msgs_rx` alone.

## 2. The flake (item 4) — a real race, fixed

### 2.1 Classification

Measured before any change:

```
# solo, no load
go test ./internal/cli -run TestSendIdemFlagMergesRetries -count=40
  ok      ...internal/cli        9.080s          (40/40 pass)

# race detector, solo
go test ./internal/cli -run TestSendIdemFlagMergesRetries -count=10 -race
  ok      ...internal/cli        3.602s          (10/10 pass, no race report)

# 20 busy loops + 8 parallel test processes x 15 runs
  104 of 120 runs failed, every one identically:
  idem_test.go:31: first send: exit 3
  a2a send: UNROUTABLE: no direct path between a and b: neither accepts
  inbound connections; this layer does not relay (SPEC 4, D1)
```

So it is not a data race (`-race` is clean, and the failure is a semantic
answer, not a corrupted one) and it is not test isolation between tests: it is
a start-up **ordering** race that only widens when the scheduler is starved.

### 2.2 Root cause

`internal/daemon/daemon.go` published the address before building peers:

```
publishStart(apiLn.Addr(), ...)   // writes run/api.addr, instance, ready marker
serveLocalAPI(apiLn, apiSrv)      // local API starts answering
...
n.ensurePeers()                   // peer records created here
```

`Mode(id)` answers `NoPathDeclared` when `n.peer(id)` is absent
(`daemon.go:693-700`), and `apiSend` turns `NoPathDeclared` into
`UNROUTABLE: ... neither accepts inbound connections` (`local.go:443-448`).
A client that finds the daemon the way the CLI does — read `run/api.addr` —
could therefore be told a roster peer has no path, when in truth the daemon had
not yet built the peer record. The message was also false on its face: `b` has
no listener, but `a` does, so "neither" was never right; the mode was
`TheyDial`, and the test's send would have queued.

### 2.3 Fix

`n.ensurePeers()` now runs before `publishStart`, with the reason in a comment:
the roster's peer records exist before the address that lets a client reach the
node does. Both per-peer loops sleep until `n.firstAt` (start + 0–30 s jitter),
so starting them microseconds before the listeners serve dials nothing early.

### 2.4 After the fix

```
# same load that produced 104/120 failures
16 busy loops + 8 parallel test processes x 10 runs
  0 of 80 failed

# solo and race, again
go test ./internal/cli -run TestSendIdemFlagMergesRetries -count=40   ok (9.584s)
go test ./internal/... -count=1 -timeout 900s                         ok (all 28)

# the S5b shape: full package set in one run, no separate cli pass
go test ./internal/... -count=1        internal/cli ok 21.912s, no flake
```

No further flake evidence remains to report: the same stress harness that
reproduced it at will now produces none.

## 3. `ResponderStatus` audit (item 5)

```
grep -rn "ResponderStatus" . | grep -v "^./.git/"
```

12 lines, classified:

| Where | Count | Live reference? |
|---|---|---|
| `internal/localapi/responder_test.go` | 1 | no — comment saying it was removed and `apiStatus` is the surface |
| `internal/daemon/gap4_test.go` | 1 | no — same, in the gap-4 header |
| `docs/design/responder-go-wiring.md` | 1 | no — "was never routed and has been removed (ARCH-341 O1)" |
| `docs/design/ARCH-341-S5b-REPORT.md` | 4 | no — the removal record itself |
| `docs/design/ARCH-341-S5-REPORT.md` | 5 | no — S5 history, already under a "S5b closes O1" banner at the top of the file |

No `.go` identifier, no CLI, no tool, no deploy config, no route table. The
same grep for the other removed symbols (`ResponderFault`, `ResponderClaimRow`,
`ResponderForceAudit`, `ResponderLookup`, `ErrResponderStatusMissing`,
`responderUUID`) returns only the S5b report's removal paragraph.

## 4. Results

```
# focused: the two new tests plus the ones they extend
go test ./internal/daemon -count=1 -timeout 300s \
  -run 'TestPreClaimTakenRowIsNotSeizableByAForeignClaim|TestCompletePreClaimTakenRow|TestInlinePayloadOverLimitByOneIsRefused'
  --- PASS: TestCompletePreClaimTakenRow (6 subtests)
  --- PASS: TestPreClaimTakenRowIsNotSeizableByAForeignClaim (4 subtests)
  --- PASS: TestInlinePayloadOverLimitByOneIsRefused (2 subtests)
  ok      github.com/mmini-bot/a2a/internal/daemon       0.793s

# the file-list invocation CI uses for the localapi reference files
cd internal/localapi && go test responder_identity.go responder_test.go
  ok      command-line-arguments  0.352s

# full package set
go test ./internal/... -count=1 -timeout 900s
  28 packages ok; the same five have no test files (ids, notimpl, peerview, probe, servicetest)
go test ./cmd/... -count=1
  ok      github.com/mmini-bot/a2a/cmd/a2a

# responder
cd tools/responder && python3 -m unittest test_a2a_responder test_doctor
  Ran 51 tests in 15.236s — OK

# format/vet
gofmt -l .            (no output: the S5b drift is gone with the file)
go vet ./...          clean
```

## 5. Mutation record

| Mutation | Result |
|---|---|
| D3 cap `>` becomes `>=` (`sync.go`) | `TestInlinePayloadOverLimitByOneIsRefused/at-limit` fails: exactly the limit is refused |
| `takeClaim` admits an ownerless TAKEN row (`local.go`) | `ack-cannot-adopt-the-migration-row` fails: HTTP 200 on an ack that must be 409 |
| `completeAnsweredFor` excludes the migration form (`local.go`) | `second-different-claim-cannot-complete-it-again` fails: 409 `CONFLICT` instead of `ALREADY_COMPLETED` |
| `ensurePeers` moved back after `publishStart` | flake returns: 104/120 under load (measured before the fix, same harness) |

## 6. Not started

S6/gap 7, the bench harness, `TestCrashAfterSendUsesStatusPath` (S7), A1–A11,
any merge, any deployment. `docs/design/responder-daemon.md` §5.2's
`ALREADY_TAKEN`/`CLAIM_MISMATCH` ack vocabulary is not reconciled with the live
`CONFLICT`; the wiring doc records the difference instead (a design ruling, not
a cleanup).
