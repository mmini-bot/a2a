# Fix round 1 - review findings 13, 3, 2, 1, 5, 11, 12 and the bench wait

Reviewer: CODEX-REVIEW-1.md (independent model). All work below is responding to that file.
Every item was done test-first: the test was written first, run on the unmodified code and
pasted as a failure, then the fix was made and the same test was run again.

Order followed, as requested: 13, 3, 2, 1, 5, 11+12, housekeeping.

## 1. Finding 13 - reachability latches (highest)

Tests added: internal/daemon/reach_test.go
- TestReachDuplexWhenFirstEndpointIsBusyAndSecondWorks: first advertised endpoint answers
  503 with Retry-After, second serves. Failed on the old code with THEY_DIAL after one probe
  ("the busy first endpoint was hit 1 time(s) and the working second endpoint was never tried").
- TestReachRecoversToDuplexWhenWorkingEndpointIsAdded: dead endpoint plus a 401 endpoint, then
  a working endpoint is added to the signed roster. Failed on the old code ("did not return to
  DUPLEX within 2 probe rounds"). Bound: 2 x probe interval = 120 s, under the 150 s contact
  freshness window. The test steps probe rounds rather than waiting 120 s of wall clock,
  because probe.IntervalSec is a constant and there is no injectable clock.

Fix: internal/daemon/endpoints.go (new), net.go, daemon.go, pairmode.go, sync.go, local.go,
internal/localapi/localapi.go.
- Per-endpoint failure count, not-before and last-success, with backoff derived from
  exchange.Backoff, a 1 s floor, a 30 s cap and a 300 s cap when the endpoint sends Retry-After.
  Endpoints that answered most recently are tried first; a dead one no longer blocks the rest.
- Evidence now separates cannot-reach from service-refused (pairmode.Evidence.LastRefusedAgeS).
  A 503, a 401, a bad response signature or a redirect is a refusal, not a dial failure.
- Dial evidence is tied to the peer's current endpoint set: when the set changes, stale dial
  evidence is dropped so it cannot pin the pair at THEY_DIAL.
- A good probe resets the peer's sync backoff and wakes the sync loop, so pending work resumes
  with no restart.

## 2. Finding 3 - a receiver write failure permanently rejected a message

Tests added: internal/daemon/storefail_test.go, storefail_retry_test.go. Failures on the old
code: "the sender record is REJECTED (receiver_store_error); it must stay open for retry",
"receipt ... was acknowledged as accepted although its effect on the outbox is not durable".

Fix: a new answer status `retry` (store.AnswerRetry). The receiver returns it, writes no row,
and the sender keeps the record open with RetryCount and NextAttempt (both persisted),
next attempt from exchange.Backoff, clamped inside the message deadline. Receipts now apply
the effect, commit the dedupe row, then answer accepted; any failure answers retry. Receipt
application is idempotent. Genuine rejections stay terminal - a guard test pins that.

## 3. Finding 2 - inbox row and idempotency claim were two separate writes

Tests added: internal/daemon/idemclaim_test.go. Failure on the old code: "the receiver answered
accepted although it could not store the idempotency claim", "1 runnable record(s) exist ...
although the commit failed; an agent could take it".

Fix: claim first, then the row, inside one WithInbox transaction; the row is only written after
the claim succeeded. If the row fails, the claim is deleted in the same transaction; if that
delete fails, the claim is marked recoverable through a deadline field and is treated as an
orphan (never suppresses work, overwritten by the next arrival under that key) and removed at
start-up by Store.RepairClaims.

Declared trade-off: a sender that reuses a key for different work still gets a final accepted
answer and no second task. That is existing behaviour, kept. Finding 10 covers making it
distinguishable.

## 4. Finding 1 - roster Install held the mutex across the fetch

Tests added: internal/roster/install_test.go. All three failed on the old code:
- DEADLOCK: Install did not return within 3 s, the roster mutex still held.
- Current(), Seq() and Fork() blocked for over 1 s while a fetch was in flight.
- A second Install could not run while the first was fetching.

Fix: plan under the lock (local reads only), fetch and verify with no lock held, then re-take
the lock and publish only if the base roster and fork record are still the ones planned against.
A moved base retries against the new base, at most three attempts, then returns ErrBaseMoved
(daemon logs it at warn, the next probe offers the roster again). History is written before
current.json; a failed publish removes what it wrote.

## 5. Finding 5 - roster catch-up stalled on a one-way link

Tests added: internal/daemon/rostercarry_test.go. Failures on the old code: B stayed at seq 10
while A was at 12 and could not be dialled; the 30-version case never moved; after repairing a
tampered segment B never caught up.

Fix: exchange.Request and exchange.Response carry an optional RosterSegment (up to 8 versions,
32 KiB), attached in both directions, taken upward from the receiver's known base. Carriage is
not authority: InstallSegment verifies the whole run against the pinned coordinator key and the
prev-hash links, all or nothing, and ignores versions at or below current without raising a
fork. The dial-based path is unchanged and still tested. Older peers ignore the field.

## 6. Findings 11 and 12 - payload panic, http endpoints, redirects

Tests added: internal/daemon/wirecheck_test.go, internal/roster/endpoints_test.go. Failures on
the old code: the sync exchange died with EOF (a handler panic) and the message behind the bad
one was never accepted; a bad envelope with an empty content type was accepted and offered to
agents; a 307 was followed and the body was replayed to a second server (2000 bytes measured);
http://, ftp://, scheme-less and credential-bearing endpoints all verified and installed.

Fix: validateInbound rejects a missing payload and an empty content type before use
(missing_payload, bad_content_type); acceptInbound has a recover that turns any remaining panic
into a signed rejection (receiver_internal_error) so a poison envelope cannot block the queue;
the listener recovers handler panics into a clean 500. Roster verification requires https
origins (absolute, non-empty host, no credentials, no fragment) and names the offender; the
pinned client no longer follows redirects, and a redirect is classed as a refusal.

## 7. Housekeeping - acceptance bench startup wait

Changed: test/acceptance/harness.go plus a new test/acceptance/readiness package.
The fixed 50 s is replaced by a bound derived from the spec: start-up jitter 30 s + probe
interval 60 s + sync interval 30 s + 30 s load slack = 150 s, with the first three terms
enforced as a floor by a unit test. Progress is logged every 5 s with each side's mode and
evidence, the success path logs "bench ready after Ns (bound 2m30s)", and the timeout
diagnostic names the per-side mode, dial evidence, last error, roster seq, process state and
log tail. A daemon that has exited fails immediately.

Observed readiness on this host: 23.3 s to 28.4 s at twelve parallel tests, and the same range
under an extra eight CPU spinners. No run tripped the new bound. The 50 s limit was never the
thing that failed here, so the flake could not be reproduced; the wait is now bounded by the
spec numbers and it reports how close it runs every time.

## Regression found during verification and fixed

The first acceptance run after item A failed TestT6Dedupe with "sender attempts = 3, want 2"
in 4 of 8 runs, while the pre-review snapshot passed 8 of 8. Cause: syncOnce marked an attempt
before the call, and when every endpoint was backing off nothing was sent but the attempt had
already been counted. Fix: the attempt is recorded only for envelopes that went on the wire
(wrapForSend, then markAttempt after the call); a round where no endpoint is available counts
no attempt, changes no state and does not count as a peer failure against the endpoint layer.
Regression test: internal/daemon/attemptcount_test.go. TestT6Dedupe now passes 8 of 8.

Note for the next round: a record now stays QUEUED rather than IN_FLIGHT while its sync call
is in progress, so the attempt counter and the state machine no longer agree about "in flight".
Duplicate delivery is still prevented by the receiver's dedupe, and the whole acceptance suite
passes, but finding 7 (stale writer) should be fixed with this in mind.

## Verification on this host

- gofmt: clean. go vet ./...: clean.
- go test ./internal/...: all packages ok.
- go test -race ./internal/...: all packages ok.
- sh scripts/check.sh: gofmt, vet, cross-builds and tests pass; the only failure is
  TestT5NoThirdParty, which needs root packet capture (A2A_PCAP is not set in this
  environment) and fails the same way on the pre-review snapshot.
- go test ./test/acceptance -parallel 12: only TestT5NoThirdParty fails (same environment
  reason). TestT3File/200MiB also fails under an artificial eight-way CPU load on the
  pre-review snapshot, so that is pre-existing load sensitivity, not a regression.

## Pre-review snapshot

A copy of the tree as it stood before the review round was taken on 2026-11-27
and is kept outside the project directory; it is not part of the deliverables.
