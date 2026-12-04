BATCH ELEVEN - REPORT
=====================

Tree: <repo> (no git; the module is a2a/)
Evidence for every item, red before the change and green after, is in
batch11/itemN-red.txt and batch11/itemN-green.txt. The full acceptance suite
is batch11/acceptance-full.txt.

Everything below was run, not reasoned about: `go test ./internal/...` and
`go test ./test/acceptance/` (with A2A_PCAP, see section 8) are green on the
tree as it stands.


1. ADJUDICATION
===============

Six findings were sent. I confirm all six as defects. Two of them (5 and 6) are
the "two paths disagree" cases; both are real and both were reproduced. Nothing
in the batch was refused. Where my ruling departs from the reviewer's framing it
is noted under the item.

--- Finding 1: one signature can install membership on a fresh node ---
CONFIRMED. verifySignature accepts `case 0, RosterV1` on the pinned captain key
alone (roster.go, verifySignature), and checkTransition returned nil for a v1
candidate whenever `baseV < RosterV2` - which includes "no base at all". The
content of a v1 roster is otherwise unconstrained, so a single captain signature
could install any node list, including another node's signing key, TLS pin and
endpoints.

Evidence (item1-red.txt): on an empty data directory,
`a fresh node installed a v1 roster signed by one key: ok=true err=<nil>`.

Applied as ruled: a v1 roster is accepted only when the base is a v1 roster.
No bootstrap path in this tree needs the old behaviour, so no opt-in flag exists
and none was added: admitting a node means signing a v2 roster, and a fleet
still on v1 keeps moving with the successors it already accepts. Named here
because the ruling asked for it.

--- Finding 2: the fork hash is not the hash of what was signed ---
CONFIRMED, with one correction to the framing. The reviewer says "changing an
unused envelope field" changes the hash. In this document the signature covers
everything except `sig` and `sigs`, so the only "unused" fields are those two:
the concrete reproduction is the leftover v1 `sig` member that a v2 roster's
envelope still carries (and any content of `sigs` that did not verify). Hash ran
over `jcs.Transform(raw)`, the whole document; canonicalForSignature strips
`sig` and `sigs`. Two copies of one membership therefore had two identities.

Evidence (item2-red.txt): `the same membership has two hashes:
sha256:c73c...e8e1 and sha256:72b7...67b0`.

Applied as ruled: one canonical form for signing and hashing. Consequences are
in section 3 (wire) and in the fixtures (section 5).

--- Finding 3: the fork stop can vanish, or survive when it should not ---
CONFIRMED, all three points, with one addition.

  a. plan discarded the marker write's error (`_ = fsutil.WriteJSONAtomic(...)`)
     after already setting s.fork in memory. A node that could not write the
     record went on as if it had written it, and a restart lost the fork.
  b. OpenStore and OpenStoreReadOnly read the marker with
     `if fsutil.ReadJSON(...) == nil { s.fork = &f }`: an unreadable file was
     indistinguishable from no file.
  c. publishResolutionLocked wrote current.json, then fork-resolved.json, then
     let adoptLocked remove the marker with `os.Remove` and no error check. A
     failure there left a node that had resolved and still refused every roster.

Addition beyond the reviewer's framing, named as such: the resolution record was
also written *after* current.json, so a crash between the two left a current
roster that had jumped branches with no record explaining the jump - a history
the walk would report as damage. The record is now written before current.json
(a record naming a roster that never became current is ignored, because its
history hash does not match), and the marker is removed last.

--- Finding 4: fork resolution bypasses the epoch rule ---
CONFIRMED. resolvesFork required `cand.Epoch == f.Epoch`, and the resolution
branch in plan returned before checkTransition - so checkTransition never ran for
a resolution, in plan, commit, or InstallSegment. A mate + recovery resolution
changed membership at an unchanged epoch.

Evidence (item4-red.txt): `a recovery-signed resolution at the recorded epoch was
accepted: ok=true err=<nil>`.

Applied as ruled, which required one change to the reviewer's "must be at the
recorded epoch" sentence: a recovery-signed resolution has to *raise* the epoch,
so resolvesFork now accepts the recorded epoch (routine pair) or the recorded
epoch plus one (offline key signed), and plan runs the same checkTransition the
installer runs for every other roster. The specification now states the rule
next to the epoch rule (section 2), so the two cannot drift apart silently.

--- Finding 5: carried rosters are validated less than directly installed ones ---
CONFIRMED, both halves.

  a. InstallSegment called only CheckEndpoints on the top version. A roster
     assigning one agent to two nodes, or carrying an unusable limits block, was
     refused by Install (through Verify) and accepted inside a segment.
  b. InstallSegment filtered `if r.Seq > s.cur.Seq` before comparing anything,
     so a competing roster at the current sequence raised a fork when offered as
     a file and was silently dropped when carried.

Evidence (item5-red.txt): `the same roster was installed when it arrived inside a
segment`; `a carried competing version gave 0, <nil>; want ErrFork`.

Note: internal/roster/segment_test.go had a subtest named "versions at or below
current are ignored and raise no fork" that encoded (b) as intended behaviour.
It is now "a competing version at or below current is recorded as a fork"; the
ruling overrides the old test, and the old test was the defect written down.

--- Finding 6: doctor must not disagree with the daemon ---
CONFIRMED, both cases.

  a. doctor's retained-key check treated any usable retained key as a warning,
     whatever its age; the daemon refuses a start once the key was retired
     >= 24h ago (daemon.RotationWindow).
  b. doctor had no counterpart to the start-up scope check at all: its checks
     were config, pinned_keys, node_identity, roster_chain, endpoints,
     durability, store_index, disk, binary_version.

Evidence (item6-red.txt): doctor says `warn` for a key retired 25h ago, and
`bearer_scope` does not exist.

Applied as ruled: both decisions live in one new package, internal/startcheck,
and both callers call it. The sentences live there too, which is what makes "the
same words" checkable rather than aspirational.

--- A defect found on the way (not one of the six) ---
internal/audit pinned the roster Keyring to the captain key alone
(`roster.Keyring{Captain: coord}`), so `a2a audit verify` could not read any v2
roster at all: `a roster/current.json: a signature names key "mate", which this
node does not pin`. It only stayed hidden because every fixture in the tree
installed v1 rosters. It surfaced the moment the fixtures moved to v2. Fixed to
`cfg.Keyring()` - the audit pins what the node pins. Named here because it is a
change outside the six items and the scope note said not to quietly widen the
batch: it is one line, it was blocking, and it is the same family as item 6.


2. THE FIXES, IN THE ORDER GIVEN
================================

1. Fresh node refuses v1 (internal/roster/roster.go, checkTransition)
   - base == nil and a v1 candidate: refused, naming the rule ("a fresh node
     accepts nothing on one signature; install a v2 roster signed by two keys").
   - base v1: a v1 successor is still accepted (test proves the deployment does
     not break).
   - Wire: nothing changes. The refusal is a local decision on a document that
     already exists.
   - Tests: TestEmptyDataDirectoryRefusesAV1Roster,
     TestAV1DataDirectoryAcceptsAV1Successor, TestEmptyDataDirectoryAcceptsAV2Roster
     (internal/roster/fresh_v1_test.go).

2. One canonical form for signing and hashing (roster.go, Hash)
   - Hash now hashes canonicalForSignature(raw): the canonical document without
     `sig` and `sigs`, i.e. exactly what a signature covers.
   - Test: TestAnUnusedEnvelopeFieldDoesNotChangeARosterIdentity
     (internal/roster/identity_test.go) proves (a) signatures still verify,
     (b) the hash is unchanged, (c) no fork is recorded when the second copy
     arrives, (d) two nodes given different copies both accept the same
     successor and agree on `prev`.

3. Fail closed, reconcile on open (roster.go: recordForkLocked, loadFork,
   publishResolutionLocked, clearForkMarkerLocked, adoptLocked)
   - The marker write failing refuses the install with an ErrFork-wrapped error
     naming roster/fork.json, and the fork stays in memory so the node keeps
     refusing.
   - Open reads the marker explicitly: missing with a current roster is normal;
     unreadable or not a fork record is a refused start naming the file (both
     OpenStore and OpenStoreReadOnly).
   - A resolution writes archive, history, resolution record, current.json, then
     removes the marker last. A removal that fails returns ErrNotDurable (the
     resolution is in effect, the marker is stale) and the next open removes it,
     because the current roster is the one the resolution record names.
   - A test seam (writeFile/writeJSON/removeFile in package roster) makes those
     writes and removals fail on demand: a root-owned test cannot make a file
     unwritable.
   - Tests: TestAForkMarkerThatCannotBeWrittenRefusesTheRoster,
     TestAnUnreadableForkMarkerRefusesTheStart,
     TestAResolutionWhoseMarkerRemovalFailsCompletesOnTheNextOpen
     (internal/roster/fork_durability_test.go).

4. The signer policy governs resolutions (roster.go: resolvesFork, plan;
   InstallSegment; SPEC 2)
   - resolvesFork: routine pair at the recorded epoch; offline key at recorded
     epoch + 1.
   - plan runs checkTransition(s.cur, cand) for a resolving candidate: the same
     function as every other roster, compared against the epoch the node holds
     (which is the epoch the fork was recorded at, since nothing installs while
     a fork stands).
   - A recovery-signed resolution is accepted once; its replay is refused by the
     same "epoch is not greater" rule as any recovery roster's.
   - SPEC: the rule now sits next to the epoch rule, and the hard-stop paragraph
     states it.
   - Tests: TestAResolutionAtTheRecordedEpochNeedsTheRoutinePair,
     TestAResolutionAtTheRecordedEpochSignedByTheRoutinePairIsAccepted,
     TestARecoveryResolutionRaisesTheEpochAndIsAcceptedOnce,
     TestARoutineResolutionMayNotRaiseTheEpoch
     (internal/roster/fork_epoch_test.go).

5. One validation, one fork comparison (roster.go: checkDocument,
   sameAsHeldLocked, forkOnSameSeqLocked; InstallSegment)
   - Verify is now verifySignature + checkDocument; checkDocument is the one
     function holding the endpoint, limits and agent rules, and InstallSegment
     calls it for the version that becomes current (and Verify through Install
     for a candidate).
   - The at-or-below-current comparison is one pair of functions used by plan and
     by InstallSegment: same version is nothing to do, different version is the
     same fork record, recorded against the version the node holds.
   - The segment path's resolution branch now calls Verify (all document rules)
     and checkTransition, matching plan.
   - Tests: TestASegmentIsHeldToTheSameAgentRuleAsADirectInstall,
     TestASegmentIsHeldToTheSameLimitsRuleAsADirectInstall,
     TestACompetingRosterAtTheCurrentSeqIsAForkWhicheverWayItArrives
     (internal/roster/segment_validation_test.go). The two "same error" tests
     compare the sentences character for character, not just the outcome.

6. Doctor calls the daemon's decision (internal/startcheck, internal/doctor,
   internal/daemon/selfcheck.go, internal/agenttok)
   - New package internal/startcheck holds RotationWindow, DecideRotation
     (encryption key vs what the node holds), OutOfScope and UnspokenFor (bearer
     scopes vs the roster's agents), and the sentences for all of them.
   - The daemon builds startcheck.KeyState from its own key history and calls
     DecideRotation; its rotation_pending status is unchanged on the wire.
   - doctor builds the same KeyState from enckeys.Inspect and calls
     DecideRotation; it fails where the verdict is fatal and warns with
     Warning where the rotation is pending.
   - New doctor check `bearer_scope`: fails on a token scoped outside the
     roster with the daemon's sentence, warns on a roster agent with no token
     (the daemon's other direction), passes otherwise.
   - doctor reads tokens through the new agenttok.List, which never creates,
     repairs or writes: doctor still never changes the node it inspects.
   - Tests (internal/cli/doctor_test.go):
     TestDoctorAndDaemonBothRefuseAKeyRetiredPastTheWindow (daemon.Run refuses
     with ErrConfig and the same sentence the doctor printed),
     TestDoctorWarnsWhereTheDaemonIsOnlyPending,
     TestDoctorAndDaemonBothRefuseABearerOutsideTheRoster.


3. WIRE FORMAT
==============

No field is added, removed or renamed on the wire, by this batch, for any of the
six items. What does change is one *value* and one *record*:

- `prev` now names the signature-free canonical document (item 2). Every roster
  signed before this build has a different identity, so a chain signed by an
  older build does not link to a chain signed by this one. No fleet is live (the
  third node is not admitted), so no migration is needed; if a v1 deployment is
  upgraded in place it must sign and install one fresh roster rather than mix
  identities.
- roster/fork.json, roster/fork-resolved.json and roster/superseded/ hold hashes
  under the same rule. These are local records, not wire objects.
- Item 1 changes no document: the refusal is a local decision. Item 6 changes no
  document: it is reporting.


4. A NOTE ON THE RECORD ORDER (a decision I took, not a given)
==============================================================

The ruling said the marker's removal comes last. It did not say where the
resolution record goes. I put it before current.json, because the failure the
ruling worries about - a node that resolved and still refuses - has a mirror
image: a node that resolved and cannot say why, which the history walk would
report as an unauthenticated jump. With the record first, a crash leaves either
"the record names a version that never became current" (ignored, harmless, and
the record is rewritten identically when the resolution is offered again) or the
finished state. The next open reconciles the marker in both cases.


5. TEST FIXTURES: WHAT CHANGED AND WHY
======================================

Item 1 makes "a v1 roster on a fresh node" impossible by design, so any fixture
that used one had to change. Two ways, depending on what the fixture is:

- Fixtures that are about roster behaviour now run on v2 (the production
  envelope): internal/audit, internal/cli/delegation_test, and the acceptance
  bench. The bench signs captain + mate by default now
  (test/acceptance/harness.go: PairOptions.V2 became PairOptions.V1, and nothing
  asks for V1); TestRosterV2EndToEnd keeps meaning what it meant.
- Fixtures that are specifically about the v1 path (install/get/segment/fork
  tests in package roster, the daemon's publish helper, the daemon's
  identity-mismatch test) seed the store the way a real v1 node holds it: the
  files already on disk. seedStore (internal/roster/seed_test.go) and the
  daemon's seedRoster (internal/daemon/reach_test.go) write current.json and the
  history file and open the store over them. It is the honest simulation: a node
  is a v1 node only because it already was one, which is exactly what the new
  rule says.

No fixture was weakened: the tests that used to prove "v1 installs work" now
prove "v1 successors still install on a v1 node", and the fresh-node rule has
its own tests.


6. TESTS ADDED
==============

internal/roster/fresh_v1_test.go          3 tests   item 1
internal/roster/identity_test.go          1 test    item 2
internal/roster/fork_durability_test.go   3 tests   item 3
internal/roster/fork_epoch_test.go        4 tests   item 4
internal/roster/segment_validation_test.go 3 tests  item 5
internal/cli/doctor_test.go               3 tests   item 6
internal/roster/seed_test.go              helpers   fixtures

Every item was written test-first and run red against the pre-change tree; the
red output is in batch11/itemN-red.txt. Two of the red runs are worth reading:
item2-red shows two hashes for one membership, item6-red shows doctor calling a
key retired 25h ago a warning.


7. WHAT THIS BATCH DOES NOT CLAIM
=================================

- Admission, delegation and key-eviction code was not reviewed here and not
  re-reviewed here (scope note). Item 6 touches the doctor's view of the key
  history, which is a reader of that code, not the code itself.
- A fork marker that could not be written is kept in memory yet is not on disk:
  if the process stops before it can write the record, the fork is lost. That is
  the limit of what a node can do without a write; the refusal, not the record,
  is what this batch guarantees.
- Nothing here protects against a node that holds the captain key and writes a v2
  roster with a forged mate signature: it cannot, because the mate signature is
  checked against the pinned mate key. That was already true.


8. HOW TO REPRODUCE
===================

    cd <repo>
    export GOCACHE=<design-workspace>/.gocache GOFLAGS=-mod=vendor

    go test ./internal/...
    # T5 analyses a capture an operator took as root; without it the test fails
    # on purpose rather than passing silently.
    tcpdump -i lo -s 0 -w /tmp/t5.pcap 'tcp' &
    A2A_PCAP=/tmp/t5.pcap go test ./test/acceptance/
    kill %1

Last full run on this tree: internal packages green; acceptance green
(batch11/acceptance-full.txt, 122s).
