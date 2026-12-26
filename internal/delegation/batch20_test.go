package delegation

// Batch twenty: an outside review of the authority code found ten ways to get
// authority the roster did not grant. Each test below states one of them and
// fails on the batch-nineteen code:
//
//	1. the journal, not the directory, decides what is authority;
//	2. consumption is one atomic step, and a retry is named a replay;
//	3. the intent is audited before anything is committed, and a commit that
//	   fails is rolled back;
//	4. the authority is resolved from the roster, not from the document;
//	5. the clearance is inside the signature and empty values are refused;
//	7. an already-expired document is refused at admission, with the time;
//	8. an audit that cannot be written keeps its reason code;
//	9. a head that recovers forward must match the entry it counts.
//
// Items 6 and 10 are in internal/identity/batch20_agentkeys_test.go.

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// ---- item 1: the journal is the only source of truth ----

// A grant written into grants/ by hand, which the journal never committed, must
// not confer authority: it is reported as a stray document, and a record that
// names it is refused as an unknown grant.
func TestAStrayDocumentConfersNoAuthority(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	honest := grantTo(t, l, keys, "keeper", "steward", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	// A well-formed, correctly signed grant that was never offered to the
	// ledger: the file is real, the signature is real, the order is not.
	stray := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "unrecorded", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour(), Redelegate: true, Allow: []string{"worker"}}
	strayRaw, err := SignGrant(stray, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	strayID, err := idOf(strayRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "grants", strings.TrimPrefix(strayID, "sha256:")+".json"), strayRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// The writer that opened before the file appeared does not know it, and a
	// writer that opens after it must not believe it either.
	for _, name := range []string{"a reopened ledger", "the operator's reader"} {
		var got *Ledger
		if name == "a reopened ledger" {
			got, err = Open(dataDir, keys.lookup, sink.sink)
		} else {
			got, err = OpenReadOnly(dataDir)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, ok := got.GrantRaw(strayID); ok {
			t.Fatalf("%s: a grant the journal never committed was loaded as authority", name)
		}
		if got := got.Grants(); len(got) != 1 || got[0] != honest {
			t.Fatalf("%s: the ledger holds %v, want only the committed grant", name, got)
		}
		if u := got.Uncommitted(); len(u) != 1 || u[0].ID != strayID {
			t.Fatalf("%s: the stray document is not reported: %+v", name, u)
		}
	}

	// A record that rests on the stray grant is refused as an unknown grant.
	rec := signedRecord(t, keys, "steward", &Record{Grant: strayID, Worker: "worker", Slice: recordSlice()})
	if _, err := delegate(t, l, rec); Refused(err) != ReasonUnknownGrant {
		t.Fatalf("a record resting on a document the journal does not name was refused %q (%v), want %q",
			Refused(err), err, ReasonUnknownGrant)
	}

	// And the operator's report says so in words, without calling the ledger
	// broken: a stray file is a finding, not damage to the order.
	rep, err := InspectJournal(filepath.Join(dataDir, "state", "delegation"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Uncommitted) != 1 {
		t.Fatalf("the report lists %v as uncommitted, want the stray grant", rep.Uncommitted)
	}
	if !strings.Contains(rep.Sentence(), "stray document") {
		t.Fatalf("the operator's sentence does not report the stray: %q", rep.Sentence())
	}
	if !rep.Intact {
		t.Fatalf("a stray file was reported as a broken order: %q", rep.Problem)
	}
}

// ---- item 2: one atomic step, and a replay is named ----

func TestConsumptionIsOneAtomicStep(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker", "worker2")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker", "worker2")

	// The seam is the real one: it runs inside the write lock, after the
	// single-use check and the audit of the intent, before the document is
	// written. Holding it open is exactly the window the batch-nineteen code
	// left between its check and its commit.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	l.hookBeforeCommit = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	first := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	second := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker2", Slice: recordSlice()})

	var err1, err2 error
	var id1 string
	firstDone := make(chan struct{})
	go func() {
		id1, err1 = l.Delegate(first, "", "")
		close(firstDone)
	}()
	<-entered

	otherDone := make(chan struct{})
	go func() {
		_, err2 = l.Delegate(second, "", "")
		close(otherDone)
	}()
	select {
	case <-otherDone:
		t.Fatalf("a second delegation committed while the first was between its check and its commit: two transits on one authorisation")
	case <-time.After(300 * time.Millisecond):
	}

	close(release)
	<-firstDone
	<-otherDone
	l.hookBeforeCommit = nil

	if err1 != nil || id1 == "" {
		t.Fatalf("the first transit was refused: %v", err1)
	}
	if Refused(err2) != ReasonGrantUsed {
		t.Fatalf("the second transit was refused %q (%v), want %q", Refused(err2), err2, ReasonGrantUsed)
	}
	if n, _ := l.Journal().Position(); n != 2 {
		t.Fatalf("the ledger holds %d entries after one grant and one transit, want 2", n)
	}
	// The same bytes offered again are a replay, and the answer says so.
	if _, err := l.Delegate(first, "", ""); Refused(err) != ReasonGrantReplay {
		t.Fatalf("a retry of the committed transit was refused %q (%v), want %q", Refused(err), err, ReasonGrantReplay)
	}
}

// ---- item 3: audit the intent, then commit, and roll back if the commit fails ----

func TestIntentIsAuditedThenCommittedAndAFailedCommitLeavesNothing(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward")
	dir := t.TempDir()

	var l *Ledger
	var visibleAtIntent []bool
	var filesAtIntent []int
	sink := func(ev map[string]any) error {
		if ev["event"] == "grant_recorded" {
			visibleAtIntent = append(visibleAtIntent, len(l.Grants()) > 0)
			ents, _ := os.ReadDir(filepath.Join(dir, "state", "delegation", "grants"))
			filesAtIntent = append(filesAtIntent, len(ents))
		}
		return nil
	}
	var err error
	l, err = Open(dir, keys.lookup, sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	l.SetClearance(testClearance)

	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw); err != nil {
		t.Fatalf("grant: %v", err)
	}
	if len(visibleAtIntent) != 1 || visibleAtIntent[0] || filesAtIntent[0] != 0 {
		t.Fatalf("at the moment its intent was audited the grant was already visible (in the ledger: %v, files: %d)",
			visibleAtIntent, filesAtIntent)
	}

	// Now a commit that fails: the journal is damaged between the audit and the
	// append, which is what a full disk or a lost file looks like.
	l2dir := t.TempDir()
	var aborts int
	sink2 := func(ev map[string]any) error {
		if ev["event"] == "delegation_aborted" {
			aborts++
		}
		return nil
	}
	l2, err := Open(l2dir, keys.lookup, sink2)
	if err != nil {
		t.Fatal(err)
	}
	l2.SetRosterFacts(rosterFor(keys, 1))
	l2.SetClearance(testClearance)
	l2.hookBeforeCommit = func() {
		// One byte where the writer last committed nothing: a file that
		// changed underneath it, which is what a torn or replaced journal
		// looks like.
		if err := os.WriteFile(filepath.Join(l2dir, "state", "delegation", journalFile), []byte("x"), 0o600); err != nil {
			t.Error(err)
		}
	}
	before, _ := l2.Journal().Position()
	if _, err := l2.AddGrant(raw); err == nil {
		t.Fatalf("a grant whose journal append failed was reported as recorded")
	} else if !strings.Contains(err.Error(), "journal") {
		t.Fatalf("the failure does not name the journal: %v", err)
	}
	l2.hookBeforeCommit = nil
	if after, _ := l2.Journal().Position(); after != before {
		t.Fatalf("a failed commit advanced the ledger from %d to %d", before, after)
	}
	if len(l2.Grants()) != 0 {
		t.Fatalf("a failed commit left the grant in the ledger")
	}
	ents, _ := os.ReadDir(filepath.Join(l2dir, "state", "delegation", "grants"))
	if len(ents) != 0 {
		t.Fatalf("a failed commit left %d grant file(s) behind", len(ents))
	}
	if aborts != 1 {
		t.Fatalf("the failed commit was not reported to the audit (%d abort lines)", aborts)
	}
	// And a later reader sees no stray document: the rollback took the file.
	l3, err := OpenReadOnly(l2dir)
	if err != nil {
		t.Fatal(err)
	}
	if u := l3.Uncommitted(); len(u) != 0 {
		t.Fatalf("the rolled-back grant is reported as a stray document: %+v", u)
	}
}

// ---- item 4: the authority comes from the roster ----

func TestAuthorityIsResolvedFromTheRosterNotTheDocument(t *testing.T) {
	keys := newTestKeys(t, "keeper", "member", "steward", "worker")
	sink := &auditSink{}
	l, facts := factsLedger(t, keys, sink)

	// A member signs a grant naming itself Keeper. The roster designates
	// "keeper" at seq 1, so this is refused, and the refusal names both.
	g := &Grant{Keeper: "member", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["member"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AddGrant(raw)
	if Refused(err) != ReasonNotTheKeeper {
		t.Fatalf("a member naming itself Keeper was refused %q (%v), want %q", Refused(err), err, ReasonNotTheKeeper)
	}
	for _, want := range []string{`"keeper"`, `"member"`, "roster seq 1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not name %s: %v", want, err)
		}
	}

	// A sequence that designates nobody cannot confer authority at all.
	facts.keepers[4] = ""
	facts.seqs[4] = keys.names()
	undesignated := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 4, ExpiresAt: inHour()}
	raw4, err := SignGrant(undesignated, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw4); Refused(err) != ReasonKeeperNotDesignated {
		t.Fatalf("a sequence with no Keeper was refused %q (%v), want %q", Refused(err), err, ReasonKeeperNotDesignated)
	}

	// The key is the one the named sequence pinned, not whatever the node holds
	// now: a roster that pinned a different key for the Keeper refuses the grant
	// however well it verifies against the node's present key.
	rotatedPub, _ := newTestKeys(t, "keeper").lookup("keeper")
	l.SetRosterFacts(&rotatedFacts{fakeFacts: facts, seq: 1, node: "keeper", pub: rotatedPub})
	real := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	realRaw, err := SignGrant(real, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(realRaw); Refused(err) != ReasonBadSignature {
		t.Fatalf("a grant signed with a key the named sequence does not pin was refused %q (%v), want %q",
			Refused(err), err, ReasonBadSignature)
	}
}

// rotatedFacts is the same roster with one node's pinned key replaced: the
// sequence said one key, the node now holds another.
type rotatedFacts struct {
	*fakeFacts
	seq  uint64
	node string
	pub  ed25519.PublicKey
}

func (f *rotatedFacts) KeyAt(seq uint64, node string) (ed25519.PublicKey, bool) {
	if seq == f.seq && node == f.node {
		return f.pub, true
	}
	return f.fakeFacts.KeyAt(seq, node)
}

// ---- item 5: the clearance is inside the signature ----

func TestClearanceIsBoundIntoTheSignatureAndEmptiesAreRefused(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker",
		Slice: recordSlice(), DataLabel: "internal", WorkerClearance: "internal"})

	// Changing the label breaks the signature: it is not a field beside the
	// document, it is part of it.
	var doc map[string]any
	if err := jcs.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["data_label"] = "public"
	tampered, err := marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegate(t, l, tampered); Refused(err) != ReasonBadSignature {
		t.Fatalf("a record whose label was rewritten after signing was refused %q (%v), want %q",
			Refused(err), err, ReasonBadSignature)
	}

	// An empty label or clearance is refused as unbound, naming both.
	for _, r := range []*Record{
		{Grant: grantID, Worker: "worker", Purpose: "settle a reconciliation query", Slice: recordSlice(), WorkerClearance: "internal"},
		{Grant: grantID, Worker: "worker", Purpose: "settle a reconciliation query", Slice: recordSlice(), DataLabel: "internal"},
	} {
		raw := signRecordRaw(t, keys, "steward", r)
		if _, err := delegate(t, l, raw); Refused(err) != ReasonClearanceUnbound {
			t.Fatalf("a record with an empty label (data_label=%q worker_clearance=%q) was refused %q, want %q",
				r.DataLabel, r.WorkerClearance, Refused(err), ReasonClearanceUnbound)
		}
	}
}

// ---- item 7: admission refuses what is already past its time ----

func TestAdmissionRefusesAnAlreadyExpiredDocument(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)

	dead := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1,
		IssuedAt: ids.Format(time.Now().Add(-3 * time.Hour)), ExpiresAt: ids.Format(time.Now().Add(-2 * time.Hour))}
	raw, err := SignGrant(dead, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AddGrant(raw)
	if Refused(err) != ReasonGrantExpired {
		t.Fatalf("an already-expired grant was refused %q (%v), want %q at admission", Refused(err), err, ReasonGrantExpired)
	}
	for _, want := range []string{dead.ExpiresAt, "refused at admission"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not name %q: %v", want, err)
		}
	}

	// A live grant, and a record whose own window has closed.
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	expired := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice(),
		IssuedAt: ids.Format(time.Now().Add(-2 * time.Hour)), ExpiresAt: ids.Format(time.Now().Add(-time.Hour))})
	_, err = delegate(t, l, expired)
	if Refused(err) != ReasonRecordExpired {
		t.Fatalf("an already-expired record was refused %q (%v), want %q at admission", Refused(err), err, ReasonRecordExpired)
	}
	if !strings.Contains(err.Error(), "refused at admission") || !strings.Contains(err.Error(), "now ") {
		t.Fatalf("the refusal does not name the time: %v", err)
	}

	// A document dated ahead of now cannot be issued at all.
	future := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice(),
		IssuedAt: ids.Format(time.Now().Add(time.Hour))})
	if _, err := delegate(t, l, future); Refused(err) != ReasonBadIssueTime {
		t.Fatalf("a record dated in the future was refused %q (%v), want %q", Refused(err), err, ReasonBadIssueTime)
	}
	if n, _ := l.Journal().Position(); n != 1 {
		t.Fatalf("the ledger holds %d entries after three refusals, want the one live grant", n)
	}
}

// ---- item 8: an audit that cannot be written keeps the reason code ----

func TestAnAuditFailureKeepsItsReasonCode(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward")
	dir := t.TempDir()

	// No audit sink at all: silence is not a successful audit.
	silent, err := Open(dir, keys.lookup, nil)
	if err != nil {
		t.Fatal(err)
	}
	silent.SetRosterFacts(rosterFor(keys, 1))
	silent.SetClearance(testClearance)
	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := silent.AddGrant(raw); Refused(err) != ReasonAuditFailed {
		t.Fatalf("a ledger with no audit sink answered %v, want the reason %q", err, ReasonAuditFailed)
	}
	if len(silent.Grants()) != 0 {
		t.Fatalf("a ledger with no audit sink kept a grant")
	}

	// A sink that fails: the refusal keeps the reason it was decided on, and
	// says that the line is missing.
	var fail bool
	sink := func(ev map[string]any) error {
		if fail {
			return os.ErrClosed
		}
		return nil
	}
	l, err := Open(t.TempDir(), keys.lookup, sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	l.SetClearance(testClearance)
	grantID := grantTo(t, l, keys, "keeper", "steward")
	fail = true
	rec := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "steward", Slice: recordSlice()})
	_, err = delegate(t, l, rec)
	if Refused(err) != ReasonNotRedelegable {
		t.Fatalf("a refusal whose audit line failed was reported as %q (%v), want its own reason code %q",
			Refused(err), err, ReasonNotRedelegable)
	}
	var r *ErrRefused
	if !asRefused(err, &r) || !r.AuditFailed {
		t.Fatalf("the refusal does not say its audit line is missing: %v", err)
	}
	if !strings.Contains(err.Error(), "could not be audited") {
		t.Fatalf("the sentence does not mention the missing audit line: %v", err)
	}
}

// ---- item 9: the head's checkpoint must match the entry it counts ----

func TestHeadCheckpointMustMatchTheEntryItCounts(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(filepath.Dir(l.dir)), "state", "delegation")
	headPath := filepath.Join(dir, journalHead)

	// A head that names one entry with a tip the journal does not have there:
	// it is a record of another history, and advancing it would erase the one
	// check that notices.
	bogusTip := strings.Repeat("00", 32)
	if err := writeHeadFile(headPath, map[string]any{"entries": 1, "tip": "sha256:" + bogusTip, "at": ids.Now()}); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Broken {
		t.Fatalf("a head whose tip is not the journal's reads intact=%v broken=%v: %+v", rep.Intact, rep.Broken, rep)
	}
	if !strings.Contains(rep.Problem, "checkpoint") {
		t.Fatalf("the report does not name the checkpoint: %q", rep.Problem)
	}
	// The file is left as it was: recovery does not overwrite the evidence.
	after, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), bogusTip) {
		t.Fatalf("the head was rewritten even though its checkpoint did not match: %s", after)
	}

	// Inspection verifies both positions but leaves recovery to Open.
	want := l.Journal().Entries()
	if err := writeHeadFile(headPath, map[string]any{"entries": 1, "tip": want[0].Hash, "at": ids.Now()}); err != nil {
		t.Fatal(err)
	}
	rep, err = InspectJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || rep.Entries != 2 || rep.Tip != want[1].Hash || rep.Head != 1 || rep.HeadTip != want[0].Hash {
		t.Fatalf("inspection lost the checkpoint or the verified journal tip: %+v", rep)
	}
	reopened, err := Open(filepath.Dir(filepath.Dir(dir)), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Journal().Report(); !got.Intact || got.Head != 2 || got.HeadTip != want[1].Hash {
		t.Fatalf("Open did not advance the valid checkpoint: %+v", got)
	}
	rep, err = InspectJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || rep.Head != 2 || rep.HeadTip != want[1].Hash {
		t.Fatalf("Open did not persist the repaired checkpoint: %+v", rep)
	}
}

func writeHeadFile(path string, v any) error {
	b, err := jcs.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
