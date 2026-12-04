# Batch thirteen report

All seven findings adjudicated (see BATCH-13-ADJUDICATION.md): none is wrong.
Applied in the order you gave: delegation (1,2,3), then 7, 5, 6, then 4. One
narrowing on item 2 is stated below.

## Wire format and API changes (say-exactly)

Signed-document (wire) changes:

1. `Grant` gains `dataset` (string) and `slice`:
   `{ "blobs": [...], "rows": [ {"dataset": ..., "from": ..., "to": ...} ], "clearance": ... }`.
   A grant must name a non-empty dataset and a non-empty slice; the first hop is
   bounded by it.
2. `RowRange` gains `dataset`. A row of a different dataset is never "inside"
   another range, whatever the numbers.
3. `Record.purpose` is now required (no longer omitted when empty) and must equal
   the grant's purpose exactly.
4. `Record.expires_at`, when omitted, now inherits the tightest of the grant and
   the whole parent ancestry, not the grant's later deadline.

Because the canonical signed form of grants and records changed, their ids
change too. Delegation documents are not in the roster `prev` chain, so this does
not touch roster history; a pre-existing delegation ledger written under the old
shape is not resumed (tests build their own fixtures, as they already do). Nothing
here touches live rosters or the rekey.

Go API changes:

- `delegation.Ledger.AddGrant(raw []byte, keeper string)` - the Keeper authority is
  an argument now.
- `delegation.Ledger.Delegate(raw []byte, dataLabel, workerClearance string)` - the
  message's authoritative label and the worker's clearance are arguments.
- `delegation.Ledger.SetClearance(ClearanceCheck)` - installs the one comparison
  function; with none, labelled data is refused.
- `delegation.Chain.Persist` replaced by `Chain.WorkerPersist`; `Chain.WorkerExpiresAt`
  and `Step.ExpiresAt` added. Nothing is OR'd.
- `enckeys.History.Prune(now) (removed []string, err error)` - errors are returned,
  not swallowed.

## 1. Keeper authority (delegation)

`AddGrant` takes the Keeper's identity. It refuses a grant that names any other
Keeper (`not_the_keeper`), a Keeper that is also the requester
(`keeper_is_requester`), and a call with no authority supplied. The signature is
then verified under the named Keeper's roster key, so a lookup that resolves any
member's key cannot, by itself, authorize a grant. The refusal message names the
authority problem, not a signature problem. Test:
`TestMemberCannotIssueAKeeperGrantNamingItself`.

## 2. Each hop bounded by the tightest of grant and parent (delegation)

Five clauses, each its own test:

- Child expiry <= min(grant, effective parent): `TestChildExpiryIsBoundedByParentAndGrant`.
- Parent already expired cannot delegate on: `TestExpiredParentCannotDelegateOnwards`.
- Slice containment at the first hop: `TestFirstHopSliceIsBoundedByTheGrant`.
- Purpose inherited exactly: `TestPurposeIsInheritedExactly`.
- Clearance uses the message label + roster clearance, refuses unknowns:
  `TestClearanceUsesTheMessagesLabelAndRefusesUnknowns`.

While implementing the parent bound I found a gap in the first cut: an omitted
expiry on an intermediate hop would have inherited from the grant rather than a
tighter grandparent. Fixed by walking the whole ancestry
(`Ledger.ancestryExpiry`). Test:
`TestInheritedExpiryPropagatesThroughAnIntermediateHop` (a hop three levels down
may not claim a longer expiry than its ancestor, and an omitted one inherits the
ancestor's).

Narrowing: the comparison policy is still undecided (SPEC 7). I implemented the
mechanism - the authoritative label and the worker's clearance are arguments, and
either unknown refuses - but did not invent the ladder. A labelled dataset is
refused until the one comparison function is supplied; what changed is that a
record that omits its label can no longer pass a dataset the message says is
labelled. This matches "the comparison is one function; wiring it is the
decision".

## 3. Persistence per hop, audit failure cancels (delegation)

`ChainOf` no longer ORs `persist`. Each `Step` carries its own value and
`Chain.WorkerPersist` is the final worker's alone. Test:
`TestWorkerPersistenceIsNotOredFromAnEarlierHop`.

`auditEvent` returns its error. A success whose audit line does not land rolls
back the file and the in-memory entry and returns the error; a refusal whose audit
line does not land also returns an error. Tests:
`TestAuditFailureCancelsTheGrantAndLeavesNoHalfState`,
`TestAuditFailureCancelsTheDelegationAndLeavesNoHalfState`.

## 7. Operator token permissions (agenttok)

`run/api.token` gets the same group/other-writability check as the agent token
files, before it is read. A world-writable or group-writable operator token is
refused, naming the file and why. Tests:
`TestOperatorTokenWorldWritableIsRefused`,
`TestOperatorTokenGroupWritableIsRefused`, `TestOperatorTokenPrivateLoads`.

## 5. Admission bucket edges (quota, daemon)

`Allow` reads the clock under the lock and clamps to the burst on every request,
not only when time has advanced. `SetLimits` clamps every existing bucket under
the same lock, so a lowered burst is spent at the same timestamp. `Prune`'s clock
is under the lock too. Tests drive the real listener: an unauthenticated request
spends no token (`TestUnauthenticatedRequestsSpendNoBudgetToken`) and a roster
that lowers the burst through the production install path takes effect at once
(`TestLoweredBurstFromTheRosterTakesEffectAtOnceThroughTheRoute`). Budget is no
longer applied by calling `applyRosterBudget` in the test; it goes through
`installRoster`, the route sync and start-up use.

Quota refusals: the counter increments on every refusal; the durable audit line
and the log line are emitted at most once per sender per minute; the per-refusal
log line is gone, so there is no per-refusal audit event.

## 6. Blob frame reader and partial ownership (blob)

`ReadFrame` reads through `readFullBounded`: a reader that returns `(0, nil)` for
more than a bounded number of reads fails with a message naming the stall instead
of spinning. Test: `TestStalledFrameReaderFailsInsteadOfSpinning`.

`LoadPartial` refuses a sidecar whose sender, message id, size or chunk size
differ, and refuses an offset that is negative, past the blob or off a chunk
boundary, returning a fresh state at 0 so the caller truncates and starts over.
Tests: `TestPartialIsOwnedByOneSenderAndMessage`,
`TestPartialOffsetOutOfBoundsIsRefused`, `TestOverlappingSendersNeverMixAPartial`.
The daemon's existing resume-point tests were updated: an invalid resume point is
now refused at load (saved offset 0) rather than carried to `commitFrames`.

## 4. Key retention (enckeys)

`Resolve` refuses a retained key past `retired_at + DedupWindow` whether or not
`Prune` has run. `Retain` and `Prune` take the same lock for the whole operation,
so a retain cannot lose a pair to a concurrent prune. `Prune` removes the private
key file first, then the record, deletes the in-memory entry only after both are
gone, and returns an error (joined) for any file it could not remove, keeping the
entry in that case. Tests: `TestExpiredKeyIsRefusedBeforePrune`,
`TestPruneFailureLeavesAConsistentStateAcrossRestart`,
`TestRetainPruneRaceLosesNothing`.

A message whose key is gone already reaches one audited terminal outcome:
`TestCiphertextWhoseKeyIsGoneIsReturnedAndAudited` (existing) pins the
`undeliverable` answer, the sender's FAILED_UNDELIVERED row and the receiver's
audit line naming the key id.

## Verification (real output, batch13/)

- `full-internal.txt` - `go test ./internal/...` : all 17 packages ok.
- `race.txt` - `go test -race` on daemon, cli, roster, delegation, store, enckeys,
  quota, blob, agenttok : all ok, no data race.
- `acceptance.txt` - full acceptance suite under tcpdump: 26 top-level tests PASS
  (including T1-T12, T5, T9, blob-waiting, roster v2, path recovery). Capture
  deleted after the run; no leaked daemons.
- Cross builds: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64,
  windows/amd64, windows/arm64 all built.
- `gofmt -l internal cmd test` prints nothing; `go vet ./...` clean.
- Binary smoke on an empty data dir: `doctor`, `delegation show`, `keys retained`
  all fail cleanly (no panic).
- Red/green: `itemN-red.txt` (guard reverted, its test fails for the stated
  reason) and `itemN-green.txt` (fixed, test passes) for items 1-7, plus
  `item2-inherited-red.txt` for the ancestry fix.

## Left as is

- The clearance comparison policy (item 2) is still the operator's decision; the
  mechanism is in place and fail-closed.
- Live rosters and the rekey were not touched. All fixtures are self-built; no
  test assumes any live roster sequence or key.
