# Batch five: the deferred items that affect a real deployment

Four groups, in the order asked. Each item was tested first, and the failing
output pasted here comes from the tree **before** that item's fix; the raw runs
are in `batch5/`. Where a fix changed the shape of a request, the specification
is updated in the same commit (sections 3 and 6).

Nothing design-level was touched: the coordinator recovery key, roster epoch,
per-sender quotas, Keeper handoff wording, host-signature scope and key
rotation stay parked exactly as adjudicated.

## 1. Signed selectors (round two, finding 2) - closed

**Was:** a request signature covered method and path only. `handleBlobGet`
trusted the Range header and the session header, and `handleBlobPut` trusted
the `offset` query, so a captured request could be re-pointed at other bytes.

**Now:** `A2A-Auth` carries an optional `sel` field, part of the signed string
(`auth.Selector("session", sid, "msg_id", id, "range", raw)`). A pull GET signs
its session, message id and the exact Range header; a PUT signs its session and
the exact offset query. The receiver rebuilds the string from the request as it
arrived (`readAuthedSel`, `VerifyRequestSelector`) and refuses anything the
sender did not sign; endpoints that take no selectors refuse a request that
carries one. The GET now names the message (`?msg_id=`, see item 2).

**Failing output before the fix** (`batch5/item1-fail.txt`):

    batch5_selectors_test.go:164: a GET signed for range 0 was served range 1048576 after the Range header was edited: HTTP 206
    batch5_selectors_test.go:223: a PUT signed for offset 0 was acted on at offset 1048576 after the query was edited: HTTP 200

**Tests:** `TestBlobGetRefusesACapturedRequestRepointedAtAnotherRange`,
`TestBlobPutRefusesACapturedRequestRepointedAtAnotherOffset`
(`internal/daemon/batch5_selectors_test.go`).

## 2. Blob authorization and transfer (round one 14, 15, 16; round two 4) - closed

Five changes, one test each:

- **Deadline on the stream.** Every chunk write is bounded by
  `blobServeWindow` through `http.ResponseController.SetWriteDeadline`; a peer
  that stops reading cannot hold the handler. (net/http clears the deadline
  after the response, so keep-alive reuse is unaffected.)
- **Revocation re-checked mid-stream.** Inside a response the grant is
  re-checked at most once a second: the message must still be unexpired and the
  peer still in the roster; otherwise the response stops.
- **The session belongs to one message.** A pull session records the message
  id it was opened for, the GET must name it, and authorization is per message
  (`mayServe(peer, msgID, hash)`), so a second message with the same hash
  cannot ride a session opened for another.
- **Availability checks the signed size.** `markAvailable` (and the fetch skip)
  require the stored file's length to equal the `payload_refs` entry; a
  mismatch leaves the row out of AVAILABLE and records the reason on it.
- **No zero-progress loop.** A clean end of stream that committed nothing fails
  the attempt with a named error; a sender that forgets the session is renewed
  at most three times per attempt.

**Failing output before the fix** (`batch5/item2-fail.txt`):

    batch5_blob_test.go:107: the blob stream was written with no write deadline set
    batch5_blob_test.go:151: the whole blob was served (2097312 bytes) after the message was revoked mid-stream
    batch5_blob_test.go:182: a session opened for msg-session-first served msg-session-second (HTTP 206) after the first message expired
    batch5_blob_test.go:209: a 1001-byte blob named for a 1000-byte reference was accepted as AVAILABLE
    batch5_blob_test.go:299: ... context deadline exceeded after 1.5s; want a no-progress error

**Tests:** `TestBlobGetSetsAWriteDeadlineBeforeStreaming`,
`TestBlobGetStopsWhenTheMessageIsRevokedMidStream`,
`TestBlobGetSessionCannotBeRiddenByAnotherMessage`,
`TestMarkAvailableRefusesABlobOfTheWrongSize`,
`TestBlobFetchCleanEOFWithoutProgressEndsTheAttempt`
(`internal/daemon/batch5_blob_test.go`). The revoked-mid-stream test holds the
first chunk for 1.2 s, which is how it lands a revocation between two chunks
without a test-only clock.

## 3. Audit durability (round one 18; the verifier part of round two 5) - closed

- **`Store.Audit` returns an error and syncs.** The line is written, the file is
  synced (`fsutil.SyncFile`), and a file created just now has its directory
  synced too. Daemon callers log a line that could not be made durable; the
  store's own callers treat it as secondary to the record write they just did.
- **A malformed state file is a reported fault, not a refusal to start.** The
  file is kept on disk, the store records why it could not be used
  (`Store.Problems`), writes one `state_unreadable` audit line naming it, and
  the daemon logs each problem at start-up.
- **The verifier reports a row it cannot find.** `store.EnqueuedIDs` reads the
  enqueue lines (written after the row file is in place), and `audit.Verify`
  reports every enqueued id with no outbox row as a row with a problem and
  counts it as a failure, instead of quietly auditing fewer messages.

**Failing output before the fix** (`batch5/item3a-fail.txt`,
`batch5/item3b-fail.txt`, `batch5/item3c-fail.txt`):

    batch5_state_test.go:28: start-up refused because one state file is malformed: invalid character 't' looking for beginning of object key string
    batch5_missing_test.go:41: the audit did not report the vanished row 01a2279b-... at all
    batch5_audit_test.go:27: st.Audit(map[string]any{...}) (no value) used as value

The third is a build failure on purpose: making the silence observable means
changing what `Audit` returns, and the test is written against that signature.

**Tests:** `TestMalformedStateFileIsReportedNotFatal`,
`TestAuditReportsALineItCouldNotSync`, `TestAuditReportsALogItCannotOpen`,
`TestAuditReportsAnEnqueuedRowThatIsGone`.

**One fixture changed, no assertion:** T11 plants a forged receipt row through
`store.PutOut` and later deletes it; with the enqueue cross-check the deleted
row is (correctly) a reported loss, and no real node deletes outbox rows. The
fixture now writes the row file directly, so it plants a row without inventing
an enqueue line. Every assertion in T11 is unchanged.

## 4. Nonce handling across clock steps (round one 17) - closed

**Decision:** the verification time is the later of the wall clock and a
monotonic floor - the highest time this node has observed - persisted in
`<data>/state/nonces.floor` before it is relied on and never lowered. The floor
moves on every request's local clock reading (accepted or not), and the prune
runs at the floor's time before the timestamp is judged, so a forward step
purges the records it makes useless and a step back cannot make one acceptable
again: the request's `ts` is then more than 15 min behind the floor.

**What a clock jump costs,** written into SPEC 3: after a jump the node fails
closed. Requests from a peer whose clock has not caught up with a forward step,
or whose timestamp is more than 15 min from the floor, are refused until the
clocks agree; a backward step of 15 min or less changes nothing; a floor a bad
clock set far ahead is cleared by the operator, daemon stopped, by fixing the
clock and deleting the floor file.

**Failing output, from the tree with the pre-fix auth path** (the rest of this
batch applied, so the test compiles) - `batch5/item4-fail.txt`:

    batch5_floor_test.go:61: after a forward step and a step back, a purged nonce was accepted again
    batch5_floor_test.go:84: after a restart, a forward clock step was forgotten and the nonce was accepted again

**Tests:** `TestForwardClockStepCannotReopenAPurgedNonce`,
`TestTheFloorSurvivesARestart`, `TestABackwardStepWithinSkewStillServes`
(`internal/auth/batch5_floor_test.go`).

**One existing subtest changed because the specified behaviour changed:** "a
nonce recorded outside NonceKeep is forgotten" used to sign with the real clock
and expect the stale request to be accepted once its nonce was pruned. It now
signs at the verifier's clock and expects the stale request refused; its nonce
assertions (record gone, not seen, file count) are unchanged.

## What is open in this batch

Nothing. All four groups are closed; every test above fails on the tree before
its fix and passes after. The design items named at the top stay parked.

## Suite run by me

Unit and integration packages, final tree:

    ok  	a2a/internal/audit	2.864s
    ok  	a2a/internal/auth	1.860s
    ok  	a2a/internal/blob	0.018s
    ok  	a2a/internal/cli	0.004s
    ok  	a2a/internal/config	0.004s
    ok  	a2a/internal/daemon	17.972s
    ok  	a2a/internal/envelope	0.004s
    ok  	a2a/internal/exchange	0.003s
    ok  	a2a/internal/fsutil	0.195s
    ok  	a2a/internal/jcs	0.003s
    ok  	a2a/internal/pairmode	0.003s
    ok  	a2a/internal/roster	2.006s
    ok  	a2a/internal/store	0.243s

Acceptance, 22 tests, no skips, with a real root `tcpdump` capture:

    --- PASS (22), --- FAIL (0), SKIP (0)
    ok  	a2a/test/acceptance	130.028s

T5's negative control (`A2A_FAULT_THIRD_PARTY=1`) fails and names the observer
4-tuple, as required.

**Flakiness, named rather than hidden.** The acceptance package runs its tests
with `t.Parallel` and every daemon shares loopback, so runs vary. Of four full
runs of the whole tree, one was completely green (`full-suite-3.txt`, exit 0);
the acceptance package run on its own was green with 22/22 (above); the other
runs each showed one harness artifact, never a product failure (the first had
no capture, which T5 reports by design; the rest are the timing ones below):

- **T5 false positive from ephemeral-port reuse.** Another test's connection
  used port X to a non-peer listener, its socket closed, the kernel gave port X
  to daemon a's next connection to b, and T5 then attributed the earlier flow
  to a. Seen directly in `full-suite-4.txt`: `47614 -> 26826` at 14:40:20,
  then daemon a opening `47614 -> b:25233` at 14:40:30. T5 run on its own passes
  every time; 21 other acceptance tests in parallel: `ok a2a/test/acceptance
  112.209s`; T5 alone with the capture: `ok a2a/test/acceptance 29.281s`.
- **T3 two-call sample.** The loop lists the inbox without AVAILABLE, then with
  it; between the two calls the message became AVAILABLE and the second call
  was asserted to say ACCEPTED.
- **T9 `waitMode(70s)`.** A sync outage backed the only endpoint off, the probe
  that produces dial-failure evidence was skipped, and the pair mode stayed
  DUPLEX past the wait. Passes alone in 50 s.

None of the three is in code this batch changed; the capture harness's port
attribution is worth a follow-up of its own.
