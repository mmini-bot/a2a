BATCH TWENTY: ten findings from the outside review
===================================================

Date: 2026-12-01 (PST). Tree: <repo> (no git; the
batch-nineteen tree is kept at /tmp/a2a-pre20 for comparison while this batch
is open). Raw evidence: batch20/.

Scope note: the review covered the delegation code, the ledger journal and the
per-agent host keys. The roster transition rules and the service layer were
reviewed separately and are untouched here, as instructed.


What the numbers are
--------------------

- 348 top-level test functions (was 337 at batch nineteen), 183 .go files,
  44,543 lines across internal/ cmd/ test/.
- `go test ./internal/... ./test/... -count=1`: 344 top-level tests pass, 0
  skipped, 0 failed, with one exception that is environmental and named below.
- `go test -race` on daemon, delegation, identity, cli, roster: clean.
- Six cross-builds succeed (linux/amd64, linux/arm64, darwin/amd64,
  darwin/arm64, windows/amd64, windows/arm64).
- `gofmt -l internal cmd test`: empty. `go vet ./...`: clean.
- Acceptance: the full suite passed under the documented tcpdump command on the
  first run (exit 0, 146.8 s). On the verification re-run one subtest failed —
  `TestT3File/corrupt-control` — and passes in isolation; it is a pre-existing
  race in that test (it reads the inbox the moment the `blob hash mismatch` log
  line appears, before the message record carries the error), not in the blob
  path, which this batch does not touch. Named here rather than papered over; no
  blob code was changed to make it green. T5 alone passes with a capture
  (batch20/t5.txt, 1.2 MB at batch20/t5.pcap) and the negative control fails
  naming the observer (batch20/t5-negative.txt). Without A2A_PCAP the T5 test
  fails by design, and that is the one failure in an un-captured run.


How each finding is proved
--------------------------

Every item has a test that fails with that rule removed and nothing else
changed: a2a/scripts/batch20-red.py copies the tree, reverts exactly one rule,
runs that item's test, and writes batch20/itemN-red.txt. All ten fail that way.
The script exits non-zero if any item still passes with its rule removed, so the
evidence cannot rot silently. It was re-run after the last refactor of the
journal (see below) and still reds all ten.

1. The journal does not govern which documents confer authority.
   Rule: Open/OpenReadOnly load only the documents the journal commits; a
   readable file no entry names is recorded as a stray document, reported by
   `a2a delegation ledger`, the daemon log and Ledger.Uncommitted(), and a
   record resting on one is `unknown_grant`. A committed document whose file is
   missing, unreadable, or no longer hashes to its own name is `Damaged()` and
   is not loaded.
   Test: TestAStrayDocumentConfersNoAuthority (internal/delegation).
   Red: item1-red.txt — with the old directory scan, "a reopened ledger: a grant
   the journal never committed was loaded as authority".

2. The one-transit check races, and a retry looks like a fresh success.
   Rule: the single-use check, the audit of the intent, the document write and
   the journal append are one step under a write lock (Ledger.commit); a second
   root on the same grant is `grant_already_used`, and the byte-identical record
   offered again is `grant_replay` — a retry is named a replay, never answered
   with a second success.
   Test: TestConsumptionIsOneAtomicStep — two goroutines, the first held open at
   the real seam (inside the lock, after the check, before the write).
   Red: item2-red.txt — without the lock "the second transit was refused \"\"",
   i.e. it was accepted.

3. Publishing before auditing.
   Rule: the intent is audited first; nothing is written or visible before that
   line lands. A commit that fails afterwards is rolled back (file removed, map
   unchanged, journal not extended) and reported as `delegation_aborted`. An
   audit that cannot be written fails the operation.
   Test: TestIntentIsAuditedThenCommittedAndAFailedCommitLeavesNothing (asserts
   the grant is invisible at audit time, then damages the journal inside the
   seam and asserts no file, no map entry, no journal entry, one abort line, and
   no stray document afterwards).
   Red: item3-red.txt — with the batch-nineteen order, the grant is already in
   the ledger when its audit line is written.

4. Roster membership can revive an old approval; the caller supplies the
   authority decision.
   Rule: AddGrant no longer takes the Keeper as an argument. The authority is
   resolved from the roster at the sequence the grant names: that sequence must
   designate a Keeper (`role: keeper`), the grant must name that node, and the
   signature must verify against the key *that sequence pinned* (new
   RosterFacts.KeeperAt/KeyAt). At use, the current sequence must still
   designate the same Keeper.
   Tests: TestAuthorityIsResolvedFromTheRosterNotTheDocument, plus
   TestMemberCannotIssueAKeeperGrantNamingItself and the wire test.
   Red: item4-red.txt — with the document's own claim taken for the authority, a
   member naming itself Keeper is accepted.

5. Clearance from caller-supplied strings, two empties meaning "no restriction".
   Rule: Record carries `data_label` and `worker_clearance`, both required,
   both inside the signature; SignRecord refuses to build a record without them
   and Delegate refuses one that was signed anyway (`clearance_unbound`). A
   message label or roster clearance that disagrees with the signed values is
   refused rather than believed.
   Test: TestClearanceIsBoundIntoTheSignatureAndEmptiesAreRefused (tampering with
   `data_label` breaks the signature; empties are refused).
   Red: item5-red.txt — with the batch-nineteen body, a record with an empty
   label passes as unlabelled.

6. Loading an agent key does not establish binding.
   Rule: LoadAgentKey requires the record, requires the record to name the same
   agent, and requires the record's pinned public key to be the key in the file;
   every mismatch names both sides (ErrAgentKeyUnbound). The daemon remembers
   the failure per agent and refuses to sign for it — it does not fall back to
   the host key.
   Tests: TestAKeyWithoutItsRecordMayNotSign,
   TestAKeyMustBeTheOneItsRecordNames.
   Red: item6-red.txt — the old loader loads claude's key with no record at all.

7. Issue time not validated at admission.
   Rule: both ends of a document's window are validated when it is admitted:
   already expired -> `grant_expired` / `record_expired` naming issued/expires/
   now; dated in the future -> `bad_issue_time`. The at-use expiry check stays.
   Test: TestAdmissionRefusesAnAlreadyExpiredDocument.
   Red: item7-red.txt — an already-expired grant is admitted.

8. A nil audit callback silently succeeds; an audit failure replaces the reason.
   Rule: a ledger with no audit sink records nothing (`audit_failed`); a refusal
   whose own line cannot be written keeps its reason code and says the line is
   missing (ErrRefused.AuditFailed).
   Test: TestAnAuditFailureKeepsItsReasonCode.
   Red: item8-red.txt — the grant is recorded with no audit sink at all.

9. The journal head can silently lose its checkpoint.
   Rule: a lagging head is brought forward only when its tip is the hash of the
   entry it counts; otherwise the ledger is `broken`, the head file is not
   rewritten, and new entries are refused.
   Test: TestHeadCheckpointMustMatchTheEntryItCounts (also proves the legitimate
   lagging head is still repaired).
   Red: item9-red.txt — the bogus head is advanced and the report reads intact.

10. Key creation's no-overwrite guarantee is racy.
   Rule: the key file is created with fsutil.CreateFileExclusive (write to a
   temp file, hard-link into place); exactly one of two creators wins, the loser
   is told the key exists, and the record is written after the key (removing the
   key if the record write fails).
   Test: TestTwoCreatorsCannotBothCreateAKey (two goroutines released together;
   one success, one refusal, the survivor loads and matches its record).
   Red: item10-red.txt — two creators both pass the existence check ("2 creators
   succeeded and 0 were refused").


Rules of batch nineteen this batch deliberately supersedes
----------------------------------------------------------

These are behaviour changes, not test fixes, and they are called out because
each one reverses something batch nineteen stated:
- **A byte-identical record offered twice was accepted as idempotent; it is now
  `grant_replay`.** Finding 2 asks for a retry to be answered as a replay. The
  cost: a caller that retries after a network failure learns the transit already
  happened instead of getting "OK" again.
- **An already-expired grant was recorded and refused at use; it is now refused
  at admission.** Finding 7. The at-use check is kept for the grant that expires
  between admission and use, proved by moving the ledger's clock.
- **"Unlabelled data needs no comparison" is gone.** Finding 5 makes the label
  and the clearance required parts of every record, so there is no unlabelled
  delegation.
- **TestExpiryIsEnforcedAtUseAndNamesBothTimes, TestExpiredParentCannotDelegate
  Onwards and TestRefusalsAreNamedAndAudited were rewritten** to reach expiry by
  moving `Ledger.now` instead of by admitting a document that is already dead.


What the journal's contract now says (and why it changed under this batch)
--------------------------------------------------------------------------

While verifying item 3 I found that `Journal.Append` returned position 0 both
for "nothing appended" and for "the first entry was appended but the head file
could not be rewritten", so a caller that treated any error as "not recorded"
would delete a document the journal had committed. `Append` now returns **-1**
when nothing was appended and a real position with an error when only the head
write failed; the two callers distinguish them, and the committed case is
reported as "recorded, head not rewritten" rather than rolled back.

`Journal.Abort` is gone. It existed to undo an append whose audit line had not
landed; with the intent audited first there is nothing to undo, and a method that
deletes a line from an append-only log is a door this batch closes. Nothing calls
it. If a future change needs it back, that is a decision, not a refactor.

Decisions this batch needs from you (named, not chosen silently)
---------------------------------------------------------------
1. **Who is the Keeper.** The A2A roster has no `keeper` field (SPEC 2 puts the
   Keeper in the cluster roster, and the A2A node only carries `role`). I read
   the node whose `role` is `keeper` in the named sequence. That is one constant
   (`keeperRole` in internal/daemon/delegationapi.go) and one loop in
   rosterFactsAt.KeeperAt. If your cluster designates the Keeper some other way
   (a role string, a dedicated field, a signed block), say which and it changes
   in one place. Until then: **a roster with no `role: keeper` node makes every
   grant `keeper_not_designated`** — fail closed, not fail open.

2. **The clearance policy does not exist yet, so a running daemon now refuses
   every transit with `clearance_undecided`.** That follows from finding 5: no
   empty labels, no unlabelled delegations, and the ledger does not invent the
   comparison. `daemon.Run` installs no policy; the wire tests install a test
   policy the way an operator would. This makes the delegation endpoint
   fail-closed until you decide the ladder (ordered? compartments? signed rank?)
   and say where it is configured. Nothing else in the node depends on it.

3. **A stray document is reported, not deleted.** Finding 1 says "reported as
   such, not silently loaded"; I did not add a command that removes one. If you
   want `a2a delegation ledger --prune-strays` (with a confirmation), say so —
   deleting a file whose name matches a hash somebody claims is a decision, not
   a cleanup.

Neither #4's removal of the caller-supplied Keeper nor #5's required labels were
optional: both are what the findings ask for. What needs your word is the *value*
of the Keeper designation (#1) and the clearance policy (#2).


What was executed, and what was only asserted
---------------------------------------------

- **Executed on this host**: every unit, race, cross-build, acceptance and T5
  run quoted above is from this machine, on this tree. Red evidence is real runs
  of reverted copies, not reasoning about them.
- **Asserted only** (compiled, not executed):
  - **Windows**: the two windows/* builds compile. Nothing in this batch is
    build-tagged on Windows, and `fsutil.CreateFileExclusive` uses `os.Link`,
    which Windows supports; its directory-sync caveat (ErrDirSyncUnsupported) is
    the same one every other durable write already has.
  - **macOS**: darwin/amd64 and darwin/arm64 compile; nothing platform-specific
    is touched.
  - The roster `role: keeper` designation has not been through a real
    three-machine ceremony; it is exercised by the wire fixture and by unit
    facts, both on one host.


What this does not do (named, not hidden)
-----------------------------------------

- **No CLI writes grants or records**, and none writes a clearance policy or a
  `role: keeper` into a roster: the operator still does both by hand.
- **The keeper designation is not verified by roster install**: a roster with
  two `role: keeper` nodes resolves to the first in document order. That is a
  gap this batch does not close, and it belongs with the roster transition rules
  that are under separate review.
- **The journal is still a file**: a writer that dies between the file write and
  the append leaves a stray document. It is now reported rather than believed,
  which is the finding's requirement; it is not auto-removed.
- **Doctor does not read the delegation ledger**: a stray document or a damaged
  head is reported by `a2a delegation ledger` and by the daemon's log at start,
  not by `a2a doctor`. Adding it is a one-check change once the Keeper question
  (#1) is settled.
