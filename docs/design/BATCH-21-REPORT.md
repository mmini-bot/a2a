BATCH TWENTY-ONE: thirteen findings on the roster transition rules
===================================================================

Date: 2026-12-01 (PST). Tree: <repo> (no git). The
batch-twenty tree is kept at /tmp/red21 per item only as reverted copies; the
tree itself was never reverted. Raw evidence: batch21/.

Scope note: the review covered roster.go alone - the rules by which a document
becomes current, records a fork, and completes a rotation. The delegation and
service layers were not touched, as instructed.


What the numbers are
--------------------

- 363 top-level test functions (was 348 at batch twenty), 186 .go files,
  45,806 lines across internal/ cmd/ test/.
- `go test ./internal/... ./test/... -count=1`: every internal package passes;
  the acceptance package is reported below.
- `go test -race` on daemon, cli, roster, delegation, store: clean.
- Six cross-builds succeed (linux/amd64, linux/arm64, darwin/amd64,
  darwin/arm64, windows/amd64, windows/arm64).
- `gofmt -l internal cmd test`: empty. `go vet ./...`: clean.
- Acceptance: the full suite passed under the documented tcpdump command
  (exit 0, 126.76 s, 26 top-level tests), T5 included. The 710 MB capture was
  deleted; a T5-only capture (1.3 MB) and the negative control are kept.
- `a2a selftest --ceremony`: PASS in 19.4 s, including the captain rotation.
- Real binary smoke (scripts/batch21-smoke.sh): a fresh node refuses seq 2,
  takes it with `--bootstrap-seq 2`, writes roster/bootstrap.json, and
  `a2a doctor` passes on both nodes (roster_chain intact on each).


How each finding is proved
--------------------------

scripts/batch21-red.py copies the tree, reverts exactly that finding's rule,
runs that finding's test, and writes batch21/itemN-red.txt. It exits non-zero
if any test still passes with its rule removed; all thirteen fail that way.
The green runs are batch21/itemN-green.txt. Each log is a real run of the tree
in this directory.

BLOCK 1 - a roster can become current without the rule

1. A v1 roster can set the epoch that v2 inherits.
   Rule: verifySignature refuses a v1 document that carries an epoch or a
   recovery flag, and SignV1 clears both rather than writing one.
   Test: TestAV1RosterCarryingAnEpochIsRefused (signed v1 document at epoch 7:
   refused by Verify and by Install; SignV1 on a roster with epoch 3 writes 0).
   Red: item1-red.txt - "Verify accepted a v1 document carrying epoch 7".

2. Quorum counts role labels, not distinct key material.
   Rule: verifySignature records the key that verified each signature and
   refuses two labels that resolve to one public key, naming both.
   Test: TestAQuorumOfLabelsIsNotAQuorumOfKeys (one key pinned as captain and
   mate, signed twice with it: refused naming captain, mate and "same key").
   Red: item2-red.txt - accepted, because the labels counted as two.

3. Bootstrap checks the epoch against genesis and accepts an arbitrary position.
   Rule: a node with no roster names the sequence it bootstraps from (seq 1
   unless `--bootstrap-seq` says otherwise, session API `SetBootstrapSeq`),
   refuses a document at any other sequence, refuses a non-genesis document
   with an empty prev, and writes roster/bootstrap.json on the first install.
   Test: TestAFreshNodeRefusesAnArbitraryChainPosition (seq 3 refused, seq 3
   named is accepted and recorded, a rootless seq 2 refused).
   Red: item3-red.txt - "a fresh node installed a document at seq 3".

4. A signature-valid current.json is treated as proof of prior acceptance.
   Rule: both open paths require the version current.json names to be in
   roster/history/ at its sequence with the same identity; otherwise the open
   is refused and the file named an orphan. The baseline and bootstrap records
   are now read before current.json, because both are what a chain that starts
   mid-history or jumps is checked against.
   Test: TestACurrentFileThatWasNeverInstalledIsRefused (a hand-placed file
   refused by both opens; the same file installed opens).
   Red: item4-red.txt - "a current.json with no history copy opened".

BLOCK 2 - fork evidence

5. Fork legality uses the wrong base at the head, and an unauthenticated one below.
   Rule: legalityLocked compares a candidate against the base it names - the
   authenticated version at cand.Seq-1 (versionAtLocked) - and refuses a
   candidate whose prev is not that identity, or whose base is present but
   does not authenticate. Neither refusal leaves a fork marker.
   Test: TestForkLegalityComparesAgainstTheBaseTheCandidateNames (a same-seq
   candidate built on another root; a candidate built on a planted, foreign-key
   history file).
   Red: item5-red.txt - both recorded a fork against a document that could not
   legally sit there.

6. Detection depends on the arrival path and on the copy in history.
   Rule: assessLocked is the one entry point for "this could be a fork", called
   by Install's plan and by InstallSegment; heldLocked answers the current
   sequence from current.json (the document the node stands on), not from the
   history copy.
   Test: TestTheDocumentThisNodeHoldsIsNotAForkOnEitherPath (a disagreeing
   history copy: re-offering the held document is a no-op on both paths; a real
   competitor raises the same tips on both).
   Red: item6-red.txt - "re-offering the document this node holds" was a fork
   against itself.

7. The marker loses the competing document's position and signed bytes.
   Rule: ForkInfo carries competitor_seq, competitor_hash and the competitor's
   signed bytes; Adjudicate re-verifies them from the record alone; loadFork
   refuses a marker whose bytes no longer authenticate.
   Test: TestTheForkMarkerCarriesTheCompetitor (fields on disk, adjudication
   from the record, survives a reopen, damaged bytes refuse the start).
   Red: item7-red.txt - the marker named seq 0 and carried 0 bytes.

8. Resolution metadata can clear an unrelated fork, or explain an unrelated break.
   Rule: resolutionFor binds a record to the standing fork (same seq, epoch and
   both tips); explainedFork requires the resolving roster to carry that epoch,
   supersede exactly those tips and continue the tip the break sits on.
   Test: TestAResolutionClearsOnlyTheForkItResolves and
   TestAResolutionExplainsOnlyTheBreakItEnds.
   Red: item8-red.txt - a record for another fork cleared the marker, and a
   record for another break explained this one.

9. A baseline can become authoritative without proof that it was installed.
   Rule: Rebaseline reads the baseline roster back from history and current,
   requires both to hash to the signed identity, and records installed_hash and
   readback_hash; an install that did not become current is an error, not a
   recorded baseline.
   Test: TestABaselineIsAuthoritativeOnlyAfterTheReadback (history file removed
   after the publish: no baseline.json; unobstructed: both hashes present and
   equal).
   Red: item9-red.txt - rebaseline returned nil and recorded a baseline it could
   not confirm.

BLOCK 3 - rotation

10. Direct install can act on a stale rotation decision.
    Rule: commit re-runs candidateSignerProblem under the lock that publishes.
    Test: TestTheRotationWindowIsMeasuredAgainAtCommit (verified inside the
    window, the clock passes it during the fetch, refused).
    Red: item10-red.txt - published after the window had run out.

11. Catch-up can skip the retirement event.
    Rule: publishLocked runs every version in the run through the rotation
    accounting, so an intermediate rotation is recorded at the sequence where
    it happened (Roster.KeyOf records the key that signed each version); a
    version above a retirement signed by the retired key is refused.
    Test: TestACatchUpAccountsForTheRotationItPassesThrough (record at seq 2, not
    3; the same run with seq 3 under the old key refused).
    Red: item11-red.txt - the record was written at seq 3, and the run that
    signed above its own rotation was accepted.

12. Publication can succeed while retirement is lost.
    Rule: rotation.json is written durably before the history and current.json;
    a write that fails means nothing is published, and a publication that does
    not take effect rolls the record back.
    Test: TestAPublicationWhoseRetirementCannotBeWrittenDoesNotHappen (seq stays
    1, no history file, no rotation.json; the same install works once writable).
    Red: item12-red.txt - published, with the retirement lost.

13. A future start time extends the window, and incomplete pin states go unrecorded.
    Rule: a key_rotation_start after the clock is refused (clock skew is not an
    extension); a successor pinned with no key it replaces refuses the
    publication instead of skipping the record.
    Test: TestAFutureRotationStartIsNotAnExtension and
    TestARotationThatCannotBeRecordedIsRefused.
    Red: item13-red.txt - both accepted.


Two decisions this batch took, which are yours to reverse
---------------------------------------------------------

1. **How a node names the sequence it bootstraps from (finding 3).** The rule
   needed an operator statement that does not exist in the tool yet. I added
   `a2a roster install --bootstrap-seq N` and a `roster/bootstrap.json` record.
   The default is seq 1, so nothing changes for a node that starts a fleet.
   Consequences to know: a fresh node joining an existing chain must be told its
   sequence, and `--bootstrap-seq` is refused while a daemon runs in that data
   directory (the daemon has no channel for it), so the first install of a
   joining node is done with the daemon stopped. If you would rather the daemon
   take the sequence from a config key, that is a different shape and a small
   change; say which you want.

2. **What "does not chain" means at open (finding 4).** I refuse a current.json
   that has no copy at its sequence in history, or whose copy is a different
   document - the file that was never installed. I did **not** also refuse a
   current.json that is in history but whose prev does not match the stored
   predecessor: that is exactly the in-place-upgrade shape, and refusing it at
   open would make `a2a roster rebaseline` impossible (it needs the store to
   open) and make `a2a doctor` unable to report the break it exists to report.
   The link mismatch stays an unexplained history problem naming both hashes.
   If you want the stricter reading, rebaseline needs a way in (a
   `--salvage` open), which is a decision about the repair path, not the check.

3. **Item 11's "a gap in the record is a refusal"** is implemented as: every
   version in a run is accounted for, and a version above a retirement signed
   by the key that retirement retired is refused. I did not add a scan of
   history at open time for gaps in rotation.json; the record is checked against
   the chain as it is installed and walked, which is where the disagreement is
   visible. Say if you want the open-time sweep as well.


Files changed
-------------

- `internal/roster/roster.go` - the thirteen rules, in the places named above.
- `internal/roster/batch21_block1_test.go`, `batch21_block2_test.go`,
  `batch21_block3_test.go` - fifteen tests for thirteen findings (items 8 and 13
  have two each).
- `internal/cli/commands.go` - `--bootstrap-seq` on `roster install`.
- `internal/cli/doctor_chain_test.go`, `internal/doctor/agentkeys_test.go` -
  fixtures made honest: a fixture that installs at seq 6 now names it, and a
  fixture that wrote only current.json now writes its history copy. No assertion
  was weakened; both fixtures were building states no node can be in.
- `scripts/batch21-red.py`, `scripts/batch21-smoke.sh` - evidence tools.
- `SPEC.md` (bootstrap, distinct key material, signature-is-not-acceptance, v1
  carries neither field, fork base/marker/resolution binding, rotation window,
  read-back baseline) and `a2a/docs/operations.md` (the same, as operator
  instructions, plus how to recover a node that lost its history file).


What was executed, and what was only asserted
---------------------------------------------

- **Executed on this host**: every unit, race, cross-build, acceptance, T5,
  ceremony and smoke run quoted above is from this machine, on this tree. Red
  evidence is real runs of reverted copies, not reasoning about them.
- **Asserted only** (compiled, not executed): the windows/* builds compile; the
  two fixture changes are exercised by the tests that use them. Nothing in this
  batch is build-tagged per platform.
- **Not exercised end to end**: `--bootstrap-seq` against a running daemon is
  refused, not exercised (there is no way to name it to a running daemon); a
  real three-machine join at a mid-chain sequence has not been run.


What this does not do (named, not hidden)
-----------------------------------------

- **`a2a doctor` still does not read fork.json or rotation.json**. A marker
  whose evidence is damaged refuses the start, but a doctor run reports the
  chain, not the records; adding those checks is a separate item.
- **The bootstrap record is written, not yet used by anything except the
  sequence rule** (it stops the node being told again where it began). It is not
  what item 4 compares against; that check is the history copy.
- **A v1 document is still accepted on a v1 node** (the transition exception is
  unchanged); this batch only removed the epoch and recovery fields from the
  path.
- **Nothing here changes the wire**: no new endpoint, no new field on a signed
  document except `omitempty` additions (`agent_keys` was the previous batch's;
  this batch adds none).
