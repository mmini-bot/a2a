# Round three: adjudication of CODEX-REVIEW-3, and the fixes that survived it

Reviewer: CODEX-REVIEW-3.md. This file rules on every finding it raises (22 from round
one, 5 from round two), then records the four fixes made in this batch. Line numbers are
in the tree as it stands after this batch; where a ruling is about code I did not touch,
the line number is the one the reviewer named, checked against this tree.

Method, so the rulings can be checked rather than believed:

- **CONFIRMED** - the code does what the reviewer says it does, and the consequence is
  real. I give the path.
- **WRONG** - the trigger cannot happen; I give the code or test that shows it.
- **HALF RIGHT** - the fact is right, the consequence or the mechanism is not.
- **TOO EXPENSIVE** - real, but it cannot be fixed inside this batch without a design
  decision I am not making alone. Deferred, named, not forgotten.

The reviewer saw the production bundle only, so its claims about tests carry no weight
either way; where a test is the evidence for a ruling I say which test.

## Round one

| # | Ruling | Code path / evidence |
|---|--------|----------------------|
| 1 | FIXED | `roster.Install` (`internal/roster/roster.go:697`) plans under the lock (`plan`), calls `fetch` with no lock held, re-takes it and publishes only if base and fork still match (`roster.go:532`). Tests: `internal/roster/install_test.go`. |
| 2 | CONFIRMED | Fixed in this batch. Was: claim file, then row file, two writes (`acceptInboundChecked`). See below. |
| 3 | CONFIRMED | Fixed in this batch. Was: `applyReceipt` answered `ErrNotDurable` with nil (`sync.go:708` in the reviewed tree), so the dedupe row cached `accepted` for an effect a crash could drop. |
| 4 | HALF RIGHT | `maybeFetchRoster` (`net.go:371`) only *triggers* on a higher seq; the roster it fetches goes through `roster.Install`, which verifies the pinned coordinator signature and the prev-hash chain, so no authority passes to the peer. What is real: a same-seq fork is never fetched (discovery never asks), and `adoptLocked` (`roster.go:615`) clears the fork record when a descendant of either branch is published. That is the fork-epoch design item, deferred. "Carried segments ignore versions at or below current" is documented behaviour (`InstallSegment`, `roster.go:634`) that removes a spurious-fork source; it grants nothing. |
| 5 | FIXED, one residual | Carriage is verified all-or-nothing against the pinned key and the chain (`InstallSegment`). Residual, named: `scanIncoming` (`daemon.go:660`) removes a dropped file even when its install failed, so the operator's copy is gone. Not fixed here (it cannot lose task state; the version is recoverable from the coordinator). |
| 6 | CONFIRMED, deferred | `admit` (`net.go:63`) takes an inbound slot before `readAuthed` reads the body, and there is no per-sender storage quota. Admission order is cheap to fix; quotas are a policy (per-sender limits) that needs your number. Deferred together. |
| 7 | CONFIRMED | Fixed in this batch (`markAttempt`, plus state re-checks inside the sweeper's and `apiComplete`'s writes). |
| 8 | CONFIRMED | Fixed in this batch. Was: state change, then receipt built and queued, two writes and a lost receipt in between. |
| 9 | CONFIRMED, deferred (design) | Membership is controlled by the pinned coordinator key alone (`roster.Verify`); no independent recovery key, no roster epoch. Deferred: recovery-key design. |
| 10 | HALF RIGHT | (a) A redelivery is answered from the row before `validateInbound` runs - correct: `msg_id` is the identity, and answering differently for a re-signed copy of the same ID would break idempotency. (b) "Conflicting keys suppress new work" - true and deliberate; the row records `duplicate_of` (`fillAccepted`), so the work is auditable, but the sender is not told "this is a duplicate of X". (c) Local lookup and `safe()` (`store.go:239`): `FindIn` returns the first sender's row for an ID, and two msg_ids that differ only in punctuation map to one file. Real, deferred: needs msg_id charset validation, which is a wire/spec change. |
| 11 | HALF RIGHT | The concrete failures the reviewer accepted as fixed are fixed. The residual is real: `Envelope` is decoded by `encoding/json` (`envelope.Parse`, `envelope.go:203`), which matches field names case-insensitively, while the duplicate-name check runs on the canonical form - so `msg_id` and `MSG_ID` in one document both decode. Deferred with round-two 1: it needs a strict field-name check, which belongs with the parser work. |
| 12 | FIXED | `roster.Verify`/`CheckEndpoints` (`roster.go:173`) require https origins; the one HTTP client (`net.go:174`) refuses redirects for every path, blob GET included (`CheckRedirect: noRedirect`). |
| 13 | HALF RIGHT | The named trigger is fixed (`callOnce` distinguishes refusal from dial failure and tries alternates). But streaming GET (`blobGet`, `blob.go:609`) and PUT still use their own endpoint loops and return on the first HTTP error. True, unchanged, deferred with the blob items. |
| 14 | CONFIRMED, deferred | `handleBlobGet` checks the grant once at admission; the stream loop has no deadline and no roster-revocation check; the session is keyed by peer and hash (`blob.go:314`, `:342`). Needs a decision on re-checking authorization mid-stream (cost per chunk vs. revocation latency). |
| 15 | CONFIRMED, deferred | `fetchBlob` (`blob.go:514`): a 404 renews the session with no attempt bound, a clean EOF with no progress loops again, and a session is opened before a complete local partial is noticed. Deferred: same file, same batch as 14/16, needs the retry policy decided once. |
| 16 | CONFIRMED, deferred | GET signs the path only (`blobGet` signs method+path, `blob.go:633`); the sender's pull counters are bytes written, and availability accepts `blob.Has` without the signed size. Deferred with 14/15; adding range/session to signed material is a wire change. |
| 17 | CONFIRMED, deferred | `stillSeen` (`auth.go:162`) is right for a clock that moves back, but a forward step beyond `NonceKeep` prunes the record (`pruneLocked`, `auth.go:254`); stepping back then makes a signed, purged request acceptable again inside `Skew`. Narrow, and the fix is a policy (monotonic clock source or a nonce floor), deferred. |
| 18 | CONFIRMED, deferred | `Store.Audit` (`store.go:663`) discards open/write errors and never syncs, and a malformed state file still aborts start-up. The audit trail is not task state, so it is outside this batch; the start-up behaviour needs a repair path rather than a fail-stop, which is a decision. |
| 19 | CONFIRMED, deferred (design) | Host signatures vouch for agent names; the local bearer token spans agents; start-up does not compare loaded keys and the TLS pin with the node's roster entry. Deferred: host-signature scope. |
| 20 | CONFIRMED, deferred (design) | Queued ciphertext targets the encryption key current when it was sealed (`makeEnvelope`), while blob grants follow the node ID and sessions wrap to the roster key of the moment. Deferred: key-rotation design. |
| 21 | CONFIRMED, deferred (design) | `SPEC.md:231`: the Keeper is handed the responder-encrypted envelope, and the durable redemption/result handoff is unspecified. Deferred: Keeper handoff wording. |
| 22 | CONFIRMED | The brief was wrong; fixed. `architecture.md` now says `UNROUTABLE` only when neither side declares a listener, and `WAITING_PATH` when a listener is declared but no path is measured, matching `apiSend` (`local.go:105`). |

## Round two

| # | Ruling | Code path / evidence |
|---|--------|----------------------|
| 1 | CONFIRMED | The concrete fixes landed. Residual: `checkNumber` (`jcs.go:150`) refuses any number without an exact binary64 value, so `0.1` is rejected - over-strict. `Parse`/`VerifyRaw` still decode case-insensitively. Both deferred: the numeric rule needs a decision on which fields are integers, and it fails closed (loudly), so it cannot lose data. |
| 2 | HALF RIGHT | The selectors half is right: GET signs method+path only and PUT leaves session/query offset outside signed material (`blob.go:633`, PUT reply region). The boundary half is **wrong**: `stillSeen` retires a nonce at `t+NonceKeep` (`auth.go:162`) and `NonceKeep` (30 min) is twice `Skew` (15 min), so a timestamp at the edge of the window is never paired with a pruned nonce; the inclusive/exclusive mismatch has no reachable case without a clock step, which is finding 17. Deferred with 14/15/16: adding range/session to signed material is a wire change. |
| 3 | CONFIRMED, deferred | `WriteFileAtomic` propagates directory-sync errors, but a retry after a failed attempt can skip the ancestor sync (`missingDirs` now sees the directory as existing), Windows directory sync is a no-op, and blob installation still ends at the rename. Deferred with the fsutil/blob batch. |
| 4 | CONFIRMED, deferred | `openPartial` extends short files, GET seals after a short read returning EOF, and the push-session opener loads and saves the sidecar outside the hash lock. Blob integrity, deferred with 14/15/16 above. |
| 5 | CONFIRMED, deferred | `audit.peerKeys` now draws from verified history; the verifier still misses a vanished outbox row and a `QUEUED` row carrying a valid outcome receipt. Deferred with 18: verifier scope, not task state. |

Counts, one ruling per finding: **CONFIRMED 19** (15 from round one, 4 from round two;
of these, four were fixed in code here and one more was a documentation error, so 14 stay
open with a name), **HALF RIGHT 5** (round one 4, 10, 11, 13; round two 2), **FIXED 3**,
**WRONG 0**, **TOO EXPENSIVE 0**.

Nothing was marked WRONG outright. The one claim I do call wrong is the boundary sentence
inside round-two 2, and that finding as a whole is still half right, so it is ruled that
way. I did not use TOO EXPENSIVE because nothing here is too expensive to fix; the
deferred items are too expensive to fix *inside this batch without a decision from you*,
and each says which decision it needs.

## What was fixed in this batch, and in what order

### 1. Acceptance and idempotency ownership are one durable commit (round one 2)

The claim now lives inside the inbox row (`store.Claim`, `InRecord.Claim`), and
`InboxTx.Put` (`store.go:490`) writes that one file with `writeChecked`, so the row and
its claim are one rename and one directory sync. The claim index is not a second source
of truth: it is rebuilt at start-up from the rows that carry a claim
(`indexClaimLocked`, `store.go:283`), which is what "an index rebuilt from committed
state" means here.

Two consequences the reviewer's "one change" letter is explicit about:

- The 30-day idempotency window is not shortened to the inbox retention window.
  `Store.Purge` (`store.go:637`) writes the claim out as a `Retained` record before it
  removes the row, and keeps the row if that write fails.
- A missing row is not treated as an orphan while its file is on disk: `claimOrphanLocked`
  (`store.go:176`) stats the path, so the post-rename window cannot be mistaken for an
  orphan and cannot hand the claim to a retry under a new message ID.

A commit whose rename landed but whose directory sync failed is *not acknowledged*: the
row stays in the store with its claim (so a retry finds it and makes no second task), its
answer says `retry`, and a redelivery re-commits the same row instead of rebuilding it -
reusing the row matters because an agent may already hold it.

### 2. A receipt is never acked before its effect is durable (round one 3)

`applyReceipt` (`sync.go:696`) now returns `ErrNotDurable` instead of success, so the
caller answers `retry` and writes no `accepted` dedupe row. A redelivery re-applies the
receipt, and re-applying an already-recorded receipt rewrites the row - which is how the
retry that follows an unacknowledged receipt gives the same effect a second chance at
being durable.

### 3. A local transition and the receipt it owes are one durable write (round one 8)

`InRecord.PendingReceipt` holds the signed receipt bytes. `take` (`local.go:271`),
`apiComplete` (`local.go:296`) and expiry in the sweeper (`daemon.go:570`) commit the
state change and the receipt in one write via `commitReceipt` (`sync.go:851`), then
promote the recorded receipt to an outbox row (`flushReceipts`, `sync.go:878`). Promotion
is idempotent by the receipt's own message ID; it runs at start-up before the listener
opens, on every housekeeping tick, and after each transition, so a crash between the two
steps costs one repeated promotion, not a receipt.

### 4. A late attempt cannot overwrite an advanced row (round one 7)

`markAttempt` (`sync.go:72`) still counts the attempt - the envelope did go on the wire -
but moves the state to `IN_FLIGHT` only from `IN_FLIGHT` or an undelivered state. The
sweeper and `apiComplete` now re-check state and deadline inside the write instead of
acting on the snapshot they listed.

### Also fixed: a documentation error (round one 22)

`architecture.md` described a declared-but-unmeasured peer as immediately `UNROUTABLE`,
which the code has not done since the declared/measured split.

## Test first

Written against the tree the reviewer saw, nothing in them referencing this batch's new
fields or functions except by reading JSON files as a restart would. Failing output from
the unmodified tree:

```
$ go test ./internal/daemon/ -run 'TestAcceptanceAndClaimAreOneCommit|TestReceiptEffectIsNotAckedUntilDurable|TestInboxCommitRecordsTheReceiptItOwes|TestLateAttemptDoesNotRegressAnAdvancedRow' -count=1 -v
=== RUN   TestAcceptanceAndClaimAreOneCommit
    durablecommit_test.go:95: a restart loads 2 runnable task(s) [01a2248f-ddd1-7d1e-8e7f-8e0092603db1(AVAILABLE) 01a2248f-ddf1-7bad-8e6f-98ea6c36f69c(AVAILABLE)] for one piece of work, want exactly 1
    durablecommit_test.go:97: after a restart 01a2248f-ddd1-7d1e-8e7f-8e0092603db1 is a runnable task with key "one-commit-7" but no claim of its own (claim found: true &{From:a Key:one-commit-7 MsgID:01a2248f-ddf1-7bad-8e6f-98ea6c36f69c ...})
--- FAIL: TestAcceptanceAndClaimAreOneCommit (0.22s)
=== RUN   TestReceiptEffectIsNotAckedUntilDurable
    durablecommit_test.go:134: receipt 01a2248f-dedf-73d5-a5d1-6b2da87b9dad was acknowledged as accepted although its effect is not proven durable
    durablecommit_test.go:134: receipt 01a2248f-def1-7013-97ee-11dc2cd67ef9 was acknowledged as accepted although its effect is not proven durable
    durablecommit_test.go:139: the dedupe row for receipt 01a2248f-dedf-73d5-a5d1-6b2da87b9dad says accepted, so a redelivery would be swallowed without effect
    durablecommit_test.go:139: the dedupe row for receipt 01a2248f-def1-7013-97ee-11dc2cd67ef9 says accepted, so a redelivery would be swallowed without effect
--- FAIL: TestReceiptEffectIsNotAckedUntilDurable (0.31s)
=== RUN   TestInboxCommitRecordsTheReceiptItOwes
    durablecommit_test.go:205: the completed row on disk does not record the receipt it owes; if the daemon stops now, the sender never learns the outcome
--- FAIL: TestInboxCommitRecordsTheReceiptItOwes (0.22s)
=== RUN   TestLateAttemptDoesNotRegressAnAdvancedRow
    durablecommit_test.go:244: a late attempt overwrote the state ACCEPTED with IN_FLIGHT
--- FAIL: TestLateAttemptDoesNotRegressAnAdvancedRow (0.21s)
FAIL
```

Passing output from the fixed tree:

```
$ go test ./internal/daemon/ -run 'TestAcceptanceAndClaimAreOneCommit|TestReceiptEffectIsNotAckedUntilDurable|TestInboxCommitRecordsTheReceiptItOwes|TestLateAttemptDoesNotRegressAnAdvancedRow' -count=1 -v
=== RUN   TestAcceptanceAndClaimAreOneCommit
--- PASS: TestAcceptanceAndClaimAreOneCommit (0.21s)
=== RUN   TestReceiptEffectIsNotAckedUntilDurable
--- PASS: TestReceiptEffectIsNotAckedUntilDurable (0.30s)
=== RUN   TestInboxCommitRecordsTheReceiptItOwes
--- PASS: TestInboxCommitRecordsTheReceiptItOwes (0.24s)
=== RUN   TestLateAttemptDoesNotRegressAnAdvancedRow
--- PASS: TestLateAttemptDoesNotRegressAnAdvancedRow (0.21s)
PASS
ok  	a2a/internal/daemon	0.968s
```

## Two existing tests I changed, and why

The reviewer could not see test bodies, so this is stated plainly rather than buried.

- `TestIdempotencyClaimAndRecordCommitTogether` blocked `state/idem/` to simulate a failed
  claim write. With one file per accepted message nothing is written there while a row is
  alive, so the test now blocks the commit itself (`state/inbox/`), which is the failure
  that can actually happen. Its assertions about answers, visibility, duplicate handling
  and the claim's owner are unchanged; the two assertions that counted claim *files* now
  expect zero and instead check that the row on disk carries its claim.
- `TestIdempotencyRowOnDiskButNotDurableKeepsItsClaim` asserted that the row is invisible
  to agents while unacknowledged. That is no longer the guarantee, deliberately: the row's
  file exists, a restart would load it, and hiding it in memory is exactly what let a retry
  take the claim over. The test now asserts the guarantee that replaces it - one piece of
  work is one task, in memory and after a restart, and the row carries its claim - plus the
  retry-later answer. The reason is in the test's header comment.

Both are stricter about the property that matters (no second task) and weaker about the
mechanism the reviewer had already rejected.

## New tests added

- `internal/daemon/durablecommit_test.go` - the four tests above.
- `internal/daemon/receiptflush_test.go` - a recorded receipt is promoted exactly once, a
  second flush changes nothing, and the receipt reaches the sender once.
- `internal/store/claim_test.go` - the claim index is rebuilt from committed rows; purge
  keeps the claim after the row and drops it after 30 days; a legacy claim with no row is
  an orphan.

## Verification on this host

```
$ gofmt -l .        (no output)
$ go vet ./...      (no output)
$ go test ./internal/... -count=1
ok  a2a/internal/audit 2.894s      ok  a2a/internal/cli 0.007s
ok  a2a/internal/auth 1.404s       ok  a2a/internal/config 0.003s
ok  a2a/internal/blob 0.017s       ok  a2a/internal/daemon 14.332s
ok  a2a/internal/envelope 0.005s   ok  a2a/internal/exchange 0.002s
ok  a2a/internal/fsutil 0.183s     ok  a2a/internal/jcs 0.003s
ok  a2a/internal/pairmode 0.002s   ok  a2a/internal/roster 1.878s
ok  a2a/internal/store 0.170s
$ go test -race ./internal/... -count=1
(all packages ok, daemon 21.3s)
$ go test ./test/acceptance -count=1 -parallel 8
--- FAIL: TestT5NoThirdParty (A2A_PCAP not set) - every other test passes
$ tcpdump -i lo -U -w /tmp/t5.pcap 'tcp or udp' & A2A_PCAP=/tmp/t5.pcap go test ./test/acceptance -run TestT5NoThirdParty
ok  	a2a/test/acceptance	19.6s
```

`scripts/check.sh` fails only on `TestT5NoThirdParty`, which needs a root-side capture;
run with a capture it passes (above). That is the same environment condition the previous
round recorded, not a regression.

## Still open, deliberately, for a later round

Design-level, not touched here: the coordinator recovery key and roster epoch (round one
9), per-sender quotas and admission order (6), Keeper handoff wording (21), host-signature
scope and the per-agent bearer (19), key rotation for queued ciphertext (20), fork-epoch
handling (part of 4).

Deferred for cost, not principle, all named above with a path: blob authorization and
transfer (14, 15, 16, round two 4), signed GET/PUT selectors (round two 2), nonce pruning
across clock steps (17), audit durability and the audit verifier (18, round two 5), the
strict JSON parser and the numeric rule (11, round two 1), the atomic-write retry and
Windows directory sync (round two 3), and one dropped roster file removed after a failed
install (5).
