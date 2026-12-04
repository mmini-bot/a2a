# Batch seven: the Windows decision, the T3 fix, and the roster's second key

Three items, in the order you gave them. Raw output quoted below is from the runs of
2026-11-29; the logs are in `batch7/` next to this file (`acceptance-final.txt` is the
green acceptance run, `unit-all.txt` the unit tree, `t5.pcap` the capture T5 analysed).

After the batch: 105 Go files and 23,056 lines of our own code (non-vendor; 172 files
and 26,974 lines counting `a2a/vendor`), gofmt clean, `go vet ./...` clean, six cross
builds, unit tree green, acceptance 26 top-level tests green with a real root `tcpdump`
capture, T3 green with the single-sample fix, the v2 roster end to end.

---

## 1. Windows durability: a per-peer journal, and the guarantee said out loud

### Not the three options, and why that is right

Your ruling is implemented as written. The NTFS journal is not treated as a basis
(nothing in user space can force or observe it, so a guarantee resting on it would be an
assertion); Windows nodes are not excluded; and "honest failure" no longer means a
Windows node cannot accept anything.

On Windows the records that matter are made durable by a mechanism Windows actually
sells: `state/journal/<peer>.jsonl`, opened `O_APPEND`, one record per line, flushed with
`FlushFileBuffers` (this is `fsutil.SyncFile`, the same seam the audit log uses) before
anything is acknowledged. The journal is the authority for three records: the inbox
acceptance, the idempotency claim that travels inside it, and the receipt this node owes.
The JSON row stays and is what agents read, but it is a view:

- `InboxTx.Put` appends the row to the journal first; only if that append fails does the
  acceptance fail (`retry` to the sender, nothing recorded - exactly today's behaviour).
  The row file is then written as the view; a view write that cannot be proven durable
  (the normal Windows answer) or fails outright no longer refuses anything, because the
  acceptance is already durable.
- `UpdateIn` appends to the journal whenever the receipt owed changes (set or promoted),
  before the transition is reported as done.
- At start-up the journal is replayed in peer-name order before the claim index is built.
  A row whose file never landed is re-created from the journal; a row file that is newer
  keeps its later state, and only the journal's own fields (existence, claim, accepted
  answer, receipt owed) are repaired onto it. A row already past its inbox retention is
  not resurrected - its claim is indexed as retained instead, so the 30-day idempotency
  window is not shortened.
- A torn tail line (half a record, no newline) is discarded with a warning stored on the
  store and logged by the daemon as `durability journal`; start-up continues. A line that
  fails to decode in the middle also stops the replay there, with a warning - everything
  after a bad record would be unverified anyway.
- `durability` is `full` on Unix (unchanged: no journal file is even created - a test
  asserts the directory does not exist) and `journal-only` on Windows. It appears in the
  peers JSON (one field per `PathInfo`, set from the store, and a DURABILITY column in
  `a2a peers`) and in the receiver's audit line for every acceptance.

### What a crash can still lose, and what it cannot protect

Written into SPEC section 5, one paragraph, in the terms you asked for:

- Nothing that has been acknowledged is lost, by construction: nothing is acknowledged
  before its record is in a flushed journal append.
- A torn tail is dropped, so a message whose append was cut short was never acknowledged
  and needs re-delivery. That is the unprotected case, and it is the honest one.
- One limit I want on the record in plain words: the journal *file's own creation* is
  covered only by the NTFS metadata journal, because no directory sync exists on Windows.
  A crash in the same session that created a peer's journal file could lose the file with
  the records in it. Every append after that is protected by `FlushFileBuffers`. There is
  no user-space call that closes this; the alternative is refusing Windows, which you
  ruled out.
- The journal is append-only and no compaction pass is built. It grows with the
  acceptances and receipts it records; a compaction design is future work, and I did not
  invent one.

### Tests (test-first, red on the tree before the code)

`internal/store/journal_test.go`, no build tag so it compiles for Windows as well:
`DurabilityIsFullWithoutAJournalAndJournalOnlyWithOne`,
`JournalRebuildsAnAcceptanceWhoseRowFileIsGone`,
`JournalAcceptanceStandsWhenTheRowWriteFails` (the temporary file's sync fails, so no row
file exists at all: still accepted, still there after a restart),
`JournalAppendFailureRefusesTheAcceptance` (append fails -> `Put` returns the failure and
the running store does not hold the row), `JournalKeepsTheReceiptOwed`,
`JournalDropsATornTailWithAWarning`, `JournalWritesOneCompleteRecordPerLine`.

One honest note. The last acceptance test started out asserting that no row exists after
a restart; it failed, because a failed *flush* still left the bytes in the file. That is
the correct behaviour of the system and the wrong assertion: what matters is that nothing
was acknowledged, so the test now asserts the running store has no row and says why in a
comment.

The Windows path is compiled and vetted (`GOOS=windows go test -c ./internal/store`
compiles the tests; `GOOS=windows go build ./...` is part of the six builds) but not
executed: this machine is Linux. The daemon wiring (`n.st.Durability()` into the audit
line and `PathInfo`) is shared code and is exercised on Linux with `full`.

---

## 2. The T3 two-call sample

Fixed, in the shape you approved: the loop now reads the inbox once per sample
(`findMsg(t, b.B, id, true)`), branches on that one state, and asserts only from what it
read - `ACCEPTED` with a partial transfer on disk keeps counting samples, `AVAILABLE`
checks the blob and stops, anything else still fails with the same message.

The assertion is not relaxed, and it gains one: once a sample says `AVAILABLE`, the agent
view (`a2a inbox`, AVAILABLE only) is read *afterwards* and must list the message - safe,
because AVAILABLE is stable from there on. What is gone is only the racy second listing:
"not listed for agents before AVAILABLE" is now true by construction from the single
snapshot instead of being observed by a call that could overtake the state change. The
things this test exists to catch - AVAILABLE before verification, AVAILABLE without the
blob, a state outside {ACCEPTED, AVAILABLE} - are all still caught.

Green, with the rest of the suite: `T3 PASS: 209715200 bytes, source sha256:5ee262...
= B store = exported copy; ACCEPTED 16:07:57.744Z, blob verified 16:08:02.674Z,
AVAILABLE 16:08:02.684Z (78 samples read as ACCEPTED mid-transfer in one read each; every
AVAILABLE read was also listed for agents); send->AVAILABLE 5.439s`.

---

## 3. Roster v2

### The wire format

`roster_v: 2`, `epoch`, `recovery`, and `sigs: [{key_id, sig}]`. The key ids are
`captain`, `mate`, `recovery`. Signatures cover the canonical document with **both**
signature members removed (`sig` from v1, `sigs` from v2) - `envelope.CanonicalRaw` only
drops `sig`, so the roster package has its own `canonicalForSignature`, and a signature
never covers a signature. Signatures are written in key-id order.

A v1 roster is unchanged on the wire and still verifies byte for byte: the envelope's
`sig` member is kept and the canonical form is the one the old code produced. That is why
an existing deployment can keep signing while it upgrades.

### The rules, as implemented

- Two or more valid signatures from **distinct** keys of the set. One signature is
  refused; two signatures from one key are refused; a signature naming a key this node
  does not pin is refused, not skipped. `Sign` refuses to produce any of those documents,
  so a tool cannot make one by accident.
- `captain + mate` = routine: epoch unchanged, `recovery` false.
- `mate + recovery` = recovery, `captain + recovery` = emergency: epoch exactly one
  greater, `recovery: true`. The flag is checked both ways - the offline key's presence
  must equal the flag - so a routine roster cannot claim a recovery and a recovery cannot
  hide.
- A recovery roster is accepted once: the epoch the node holds is what the next version
  is measured against, and a replay (a new `seq`, same epoch) is refused because the epoch
  is not greater. The check runs on every adjacent pair of a carried chain, so a segment
  cannot walk the epoch backwards or skip a bump.
- Fewer than two keys: nothing can change. There is no fallback and no force flag. The
  CLI refuses to sign at all with one key unless that key is the captain's, and then it
  signs a **v1** roster with a DEPRECATED warning (below).
- The verifier records the signers on the roster (`Signers`), `a2a roster verify` prints
  them with the epoch and `roster_v`, and the daemon logs `current roster`, `roster
  installed` and `roster advanced by a carried segment` with `roster_v`, `epoch`,
  `recovery` and `signers`.

### The v1 transition rule (in the spec, not left in the code)

A node accepts a v1 roster only while its own roster is v1 or absent, and must log a
deprecation warning naming the sequence. Once it holds a v2 roster it refuses v1. That
ends the exception node by node as the fleet upgrades, which is the only reading that is
locally enforceable: no node can know what the others hold. A v1 node refuses a v2
document outright (unknown field), so the direction is the same: nothing is accepted on
one signature once v2 is in force. SPEC section 2 carries the paragraph.

`a2a roster sign` with one key still produces a v1 roster and prints
`DEPRECATED: signing a v1 roster (one coordinator signature); every node refuses one once
it holds a v2 roster, so sign with two of the three keys`. The bench harness uses that
path, which is why the existing tests are unchanged and still prove the v1 chain works.

### Decisions I had to make; two I want you to confirm

1. **Where the recovery public key lives.** It is pinned in each node's config
   (`recovery_key`), alongside `coordinator_key` (captain) and `mate_key` - i.e. in the
   node's roster of trusted keys, set by `a2a init --recovery-key`. It is not a field
   inside the signed roster document: a key carried inside the document it signs would be
   self-certifying, and anyone holding a stolen Mate key could mint a recovery key and
   sign a "recovery" roster with it. If you meant the key to travel in the envelope, say
   so and it is a small change - but I do not think you did.
2. **All three signatures.** The set {captain, mate, recovery} is a superset of a
   permitted pair; I accept it, and because the offline key is in it, it is subject to the
   recovery rule (epoch + 1, `recovery: true`). An alternative would be to refuse three
   signatures as unspecified; I chose the superset reading because it cannot produce a
   roster that a pair could not, and it keeps `at least two` true in the ordinary sense.
3. **`captain + recovery` also carries `recovery: true`.** Your instruction says "same
   epoch rule" for the emergency path; I applied the flag as well, because a roster the
   offline key signed that did *not* say so would be indistinguishable from a routine one
   in the audit and could not be checked both ways. Both offline paths are recovery
   rosters.
4. The older `failover` note is optional in v2 and the CLI does not emit it (it has no
   input for the three fields); the authoritative markers are `epoch` and `recovery`. If
   you want the narrative note kept for the recovery path, it needs three flags from you
   or a default (`signed_on: <mate id>`, `captain_last_seen`, `reason`).

None of these blocked the work; each is one line to change if you disagree.

### Tests

Each of the six you asked for, and the mutation check that it bites - removing the rule
turns the test red (recorded by re-running the test with the rule disabled, then
restoring):

| test | what it pins | red when removed |
|---|---|---|
| `TestV2RefusesASingleSignatureEvenFromTheCaptain` | one signature, even the Captain's, is not enough | `if len(r.Sigs) < 2` -> `< 1`: FAIL "was accepted" |
| `TestV2RefusesTwoSignaturesFromTheSameKey` | one key twice is one key | duplicate-key check removed: FAIL "was accepted" |
| `TestV2RoutinePairIsAcceptedAndKeepsTheEpoch` | captain+mate accepted, epoch unchanged, signers recorded; it may not raise the epoch | routine epoch check removed: FAIL "a roster signed by the routine pair raised the epoch" |
| `TestV2RecoveryNeedsEpochPlusOne` | mate+recovery only with +1 and the flag; no bump, +2, flag without key, key without flag all refused | plan+chain epoch check removed: FAIL "a recovery roster that did not raise the epoch was accepted" |
| `TestV2ReplayOfAnAcceptedRecoveryRosterIsRefused` | a second recovery at the stored epoch is refused because it is not greater | same mutation: FAIL |
| `TestV2EmergencyCaptainAndOfflineFollowsTheEpochRule` | captain+recovery, same rule | same mutation: FAIL "the emergency pair without the epoch bump was accepted" |
| `TestV1IsAcceptedOnlyUntilTheNodeHoldsV2` | the transition rule, both halves | `if baseV >= RosterV2` -> `>= 99`: FAIL "a v1 roster was accepted after this node held a v2 roster" |

Four more pin decisions above rather than your list: `TestV2ThreeKeysIsRecovery`,
`TestV2RefusesAKeyThisNodeDoesNotPin`, `TestV2EpochIsCheckedAlongTheWholeChain` (a
base -> recovery -> routine chain, fetched through `Install`, and a carried segment that
jumps the epoch refused whole).

And one end-to-end acceptance test, `TestRosterV2EndToEnd`, on a bench that pins all
three keys and signs v2: the installed roster is `roster_v 2` with signers
`[captain mate]`, epoch 0; a message is accepted across it; `a2a peers` and the
receiver's audit line both report `durability: full`; and a v1 successor is refused with
`the v1 exception is over` while the current roster stays put.

    rosterv_two_test.go:121: v2 PASS: roster_v=2 signers=[captain mate] epoch=0; message
        01a2280f-... accepted; durability=full in peers and audit; v1 successor refused

---

## Verification

    gofmt -l internal cmd test          (nothing)
    go vet ./...                        VET-OK
    GOOS/CGO builds of ./cmd/a2a: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
                     windows/amd64 windows/arm64      all ok
    GOOS=windows go test -c ./internal/store ./internal/fsutil   compile ok
    go test ./... -count=1              unit tree green; acceptance fails only T5,
                                        which is by design without A2A_PCAP
    A2A_PCAP=<real tcpdump capture> go test ./test/acceptance -count=1 -v
                                        ok a2a/test/acceptance 120.623s, 26 top-level
                                        tests, 0 skips, 0 failures
    T5 PASS: 5 A2A 4-tuples, each between one daemon's listener and the other daemon's
             recorded client port on 127.0.0.1; every daemon-recorded connection found
             in the capture; no daemon endpoint reached a third address or DNS

One pre-existing build check I did not fix, and it is not from this batch:
`GOOS=windows go vet ./internal/daemon/` fails to compile `idemclaim_test.go` because it
uses a helper from `durablecommit_test.go`, which is `//go:build !windows`. It was there
before batch seven; the production code vets and builds for Windows. Worth a one-line
fix in a later batch (`go test -c` is the check that matters, and the daemon's tests are
Unix-only by design).

## Files touched

    a2a/internal/store/journal.go            new: per-peer append-only journal, replay, torn tail
    a2a/internal/store/store.go              jr/warnings fields; openWith/OpenJournaled; Put and UpdateIn journal first
    a2a/internal/store/journal_test.go       new: 7 tests, no build tag
    a2a/internal/localapi/localapi.go        PathInfo.Durability
    a2a/internal/daemon/local.go             durability on every path row
    a2a/internal/daemon/sync.go              durability in the acceptance audit line
    a2a/internal/daemon/daemon.go            journal warnings logged; keyring; roster signers/epoch logged; v1 deprecation
    a2a/internal/daemon/rostersegment.go     signers/epoch on carried segments
    a2a/internal/cli/commands.go             init pins three keys; roster sign takes two of three (or v1 with a warning); verify prints signers/epoch; peers prints DURABILITY
    a2a/internal/config/config.go            mate_key, recovery_key; Config.Keyring()
    a2a/internal/roster/roster.go            Sig/Keyring/Signer; Sign (v2) and SignV1; multi-signature verification; NextEpoch; checkTransition (v1 rule, epoch rule); OpenStore takes a Keyring
    a2a/internal/roster/v2_test.go           new: 10 tests
    a2a/internal/roster/*_test.go            call sites moved to SignV1 / Keyring{Captain}
    a2a/internal/audit/audit.go              keyring from config
    a2a/test/acceptance/harness.go           PairOptions.V2 (three keys pinned, v2 signed)
    a2a/test/acceptance/rosterv_two_test.go  new: the v2 end-to-end test
    a2a/test/acceptance/blobs_test.go        T3 single-sample read
    a2a/test/acceptance/readiness/readiness.go  Durability mirror field
    SPEC.md                                  sections 1, 2 and 5: three keys and the two-signature rule, the epoch and recovery rules, the v1 transition rule, the Windows journal and its limits; superseded 33-35

## Stopped

Stopped after item 3 as instructed. Delegation records, per-sender quotas, per-agent
host signatures and key_id rotation are not started; all four now have the epoch and
`roster_v: 2` to build on. The two decisions I would like confirmed are the two-keyring
placement and the three-signature reading in section 3 above; neither blocks the next
batch, both are one line.
