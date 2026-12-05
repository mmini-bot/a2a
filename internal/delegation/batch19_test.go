package delegation

// Batch nineteen, part A: a Keeper authorisation is bound to the roster it was
// issued under, carries one transit, lives in a ledger whose order can be
// proved, is checked for expiry at the moment of use, and refuses in a way a
// later reader can reconstruct.
//
// Each test below fails on the batch-eighteen code: the field it needs did not
// exist, the rule it states was not enforced, and the refusal it requires was
// not named. The red runs are in batch19/itemN-red.txt.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

// factsLedger is newLedger plus the fake roster, returned so a test can move it.
func factsLedger(t *testing.T, keys *testKeys, sink *auditSink) (*Ledger, *fakeFacts) {
	t.Helper()
	l := newLedger(t, keys, sink)
	f := rosterFor(keys, 1)
	l.SetRosterFacts(f)
	return l, f
}

// ---- item 1: an authorisation is bound to the roster it was issued under ----

func TestGrantNamingASequenceThatWasNeverCurrentIsRefusedAsThat(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, facts := factsLedger(t, keys, sink)
	facts.seqs[2] = keys.names()
	facts.cur = 2

	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 9, ExpiresAt: inHour()}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AddGrant(raw)
	if got := Refused(err); got != ReasonRosterSeqUnknown {
		t.Fatalf("a grant naming roster seq 9 (never installed) was refused %q (%v), want %q", got, err, ReasonRosterSeqUnknown)
	}
	if !strings.Contains(err.Error(), "was never installed") || !strings.Contains(err.Error(), "current sequence is 2") {
		t.Fatalf("the refusal does not say which sequence applies: %v", err)
	}

	// A grant that names no sequence at all is refused as unbound, not accepted
	// on trust.
	unbound := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), ExpiresAt: inHour()}
	if _, err := SignGrant(unbound, keys.m["keeper"]); err == nil {
		t.Fatalf("a grant with no roster sequence was signed")
	}
	// A sequence that existed and designated a Keeper whose key it does not
	// carry: the roster cannot resolve it, so the authorisation is refused.
	facts.seqs[3] = []string{"steward", "worker"}
	facts.keepers[3] = "keeper"
	g3 := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 3, ExpiresAt: inHour()}
	raw3, err := SignGrant(g3, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(raw3); Refused(err) != ReasonKeeperNotInRoster {
		t.Fatalf("a grant whose Keeper was not in that sequence was refused %q, want %q", Refused(err), ReasonKeeperNotInRoster)
	}
}

func TestKeeperWhoLeftTheRosterCannotAuthoriseATransit(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, facts := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	// Roster seq 2 is installed and does not name the Keeper. The authorisation
	// was issued under seq 1, where it was valid; it must not carry data after
	// the roster moved.
	facts.seqs[2] = []string{"steward", "worker"}
	facts.cur = 2

	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	_, err := delegate(t, l, raw)
	if got := Refused(err); got != ReasonKeeperLeftRoster {
		t.Fatalf("a transit under a grant whose Keeper left the roster was refused %q (%v), want %q", got, err, ReasonKeeperLeftRoster)
	}
	if !strings.Contains(err.Error(), "roster seq 2") {
		t.Fatalf("the refusal does not name the roster the check was made against: %v", err)
	}
	// The ledger recorded no transit.
	if n, _ := l.Journal().Position(); n != 1 {
		t.Fatalf("the refused transit advanced the ledger to %d entries", n)
	}
}

// ---- item 2: an authorisation carries one transit ----

func TestAuthorisationCarriesOneTransit(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker", "worker2")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker", "worker2")

	first := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	if _, err := delegate(t, l, first); err != nil {
		t.Fatalf("first transit: %v", err)
	}
	// The same record offered again is a replay of the transit that already
	// happened: refused as a replay, not answered with a second success
	// (batch twenty, item 2).
	if _, rerr := delegate(t, l, first); Refused(rerr) != ReasonGrantReplay {
		t.Fatalf("re-offering the same record was refused %q (%v), want %q", Refused(rerr), rerr, ReasonGrantReplay)
	} else if !strings.Contains(rerr.Error(), "replay") {
		t.Fatalf("the refusal does not use the word replay: %v", rerr)
	}
	// A second root record - a different request, even with the same
	// fingerprint - is refused as a second transit.
	second := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker2", Slice: recordSlice()})
	if _, err := delegate(t, l, second); Refused(err) != ReasonGrantUsed {
		t.Fatalf("a second transit was refused %q (%v), want %q", Refused(err), err, ReasonGrantUsed)
	}

	// Replay is detectable from the ledger, not from a clock: reopen it and the
	// answer is the same.
	l2, err := Open(filepath.Dir(filepath.Dir(l.dir)), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l2.SetRosterFacts(rosterFor(keys, 1))
	l2.SetClearance(testClearance)
	if _, err := l2.Delegate(first, "", ""); Refused(err) != ReasonGrantReplay {
		t.Fatalf("after a reopen the replay was refused %q (%v), want %q", Refused(err), err, ReasonGrantReplay)
	}
}

// ---- item 3: the ledger is append-only and self-checking ----

func TestJournalProvesTheOrderAndSeesATruncatedTail(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	rep, err := InspectJournal(filepath.Join(dataDir, "state", "delegation"))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || rep.Entries != 2 || rep.Tip == "" {
		t.Fatalf("a fresh ledger is not intact: %+v", rep)
	}
	// Legitimate end of file: the last line ends in a newline and the head
	// agrees.

	// Now remove the last line and leave the head alone: the tail is missing.
	log := filepath.Join(dataDir, "state", "delegation", journalFile)
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	var keep strings.Builder
	for _, ln := range lines[:len(lines)-2] { // drop the final (empty) element and the last entry
		keep.WriteString(ln)
	}
	if err := os.WriteFile(log, []byte(keep.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = InspectJournal(filepath.Join(dataDir, "state", "delegation"))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Truncated {
		t.Fatalf("a journal whose tail was removed reads intact=%v truncated=%v: %+v", rep.Intact, rep.Truncated, rep)
	}
	if !strings.Contains(rep.Problem, "truncated") || !strings.Contains(rep.Problem, "head records 2") {
		t.Fatalf("the report does not distinguish truncation from a clean end: %q", rep.Problem)
	}
	// A truncated ledger refuses to be extended: the hole would be buried.
	late := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "later", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour()}
	lateRaw, err := SignGrant(late, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AddGrant(lateRaw); Refused(err) != ReasonLedgerUnsound {
		t.Fatalf("a ledger with a truncated tail accepted a new entry: %v", err)
	}
}

func TestJournalSeesAnAlteredOrReorderedEntry(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantTo(t, l, keys, "keeper", "steward", "worker")
	dir := filepath.Join(filepath.Dir(filepath.Dir(l.dir)), "state", "delegation")
	log := filepath.Join(dir, journalFile)

	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var e JournalEntry
	line := strings.TrimSuffix(strings.SplitN(string(raw), "\n", 2)[0], "\n")
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	e.Kind = "delegation" // the same line, claiming to be another kind
	tampered, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, append(tampered, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Broken {
		t.Fatalf("an altered entry reads intact=%v broken=%v: %+v", rep.Intact, rep.Broken, rep)
	}
	if !strings.Contains(rep.Problem, "does not verify") {
		t.Fatalf("the report does not name the altered entry: %q", rep.Problem)
	}
}

func TestAnInterruptedAppendIsNotMistakenForDamage(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantTo(t, l, keys, "keeper", "steward", "worker")
	dir := filepath.Join(filepath.Dir(filepath.Dir(l.dir)), "state", "delegation")
	log := filepath.Join(dir, journalFile)

	f, err := os.OpenFile(log, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"prev":"sha256:dead`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	rep, err := InspectJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.UncommittedTail || !rep.Intact || rep.Truncated {
		t.Fatalf("an interrupted append reads uncommitted=%v intact=%v truncated=%v: %+v",
			rep.UncommittedTail, rep.Intact, rep.Truncated, rep)
	}
	// A writer drops the incomplete line and carries on.
	l3, err := Open(filepath.Dir(filepath.Dir(l.dir)), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l3.SetRosterFacts(rosterFor(keys, 1))
	if err := l3.Journal().Writable(); err != nil {
		t.Fatalf("an interrupted append left the ledger unwritable: %v", err)
	}
}

// ---- item 4: expiry is enforced at use, and at admission (batch twenty) ----

func TestExpiryIsEnforcedAtUseAndNamesBothTimes(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)

	// A grant live when it is recorded, past its end when the data would move.
	// Batch twenty, item 7 refuses an already-expired grant at admission, so
	// the window is reached by moving the clock.
	issued := time.Now().Add(-2 * time.Hour)
	expires := time.Now().Add(2 * time.Hour)
	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1,
		IssuedAt: ids.Format(issued), ExpiresAt: ids.Format(expires)}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	grantID, err := l.AddGrant(raw)
	if err != nil {
		t.Fatalf("a live grant was refused at issue: %v", err)
	}
	realNow := l.now
	l.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	rec := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	_, err = delegate(t, l, rec)
	l.now = realNow
	if Refused(err) != ReasonGrantExpired {
		t.Fatalf("a transit under an expired grant was refused %q (%v), want %q", Refused(err), err, ReasonGrantExpired)
	}
	for _, want := range []string{g.IssuedAt, g.ExpiresAt, "being used at"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not name %q: %v", want, err)
		}
	}

	// And at admission: a grant already past its end never enters the ledger.
	dead := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "x", Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1,
		IssuedAt: ids.Format(time.Now().Add(-3 * time.Hour)), ExpiresAt: ids.Format(time.Now().Add(-2 * time.Hour))}
	deadRaw, err := SignGrant(dead, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.AddGrant(deadRaw)
	if Refused(err) != ReasonGrantExpired {
		t.Fatalf("an already-expired grant was admitted (%v), want a refusal at admission", err)
	}
	if !strings.Contains(err.Error(), "refused at admission") {
		t.Fatalf("the admission refusal does not say so: %v", err)
	}
	if n, _ := l.Journal().Position(); n != 1 {
		t.Fatalf("the ledger holds %d entries after refusing an expired grant, want the 1 live grant", n)
	}
}

// ---- item 5: every refusal names its reason and its ledger position ----

func TestRefusalNamesTheLedgerPositionItWasCheckedAgainst(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker", "worker2")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker", "worker2")
	if _, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})); err != nil {
		t.Fatal(err)
	}
	entries, tip := l.Journal().Position()
	if entries != 2 {
		t.Fatalf("the ledger holds %d entries after a grant and a transit", entries)
	}
	_, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker2", Slice: recordSlice()}))
	if Refused(err) != ReasonGrantUsed {
		t.Fatalf("second transit: %v", err)
	}
	var refused *ErrRefused
	if !asRefused(err, &refused) {
		t.Fatalf("the refusal is not an ErrRefused: %T", err)
	}
	if refused.LedgerPosition != entries || refused.LedgerTip != tip {
		t.Fatalf("the refusal names entry %d tip %s, the ledger was at %d tip %s",
			refused.LedgerPosition, shortHash(refused.LedgerTip), entries, shortHash(tip))
	}
	ev := sink.find("delegation_refused")
	if len(ev) == 0 {
		t.Fatalf("no refusal was audited")
	}
	last := ev[len(ev)-1]
	if last["reason"] != ReasonGrantUsed {
		t.Fatalf("the audit line does not name the reason code: %v", last)
	}
	if got := last["ledger_position"]; got != entries {
		t.Fatalf("the audit line names position %v, want %d", got, entries)
	}
	if got := last["ledger_tip"]; got != tip {
		t.Fatalf("the audit line names tip %v, want %s", got, tip)
	}
}

// asRefused is errors.As without the import in every test.
func asRefused(err error, target **ErrRefused) bool {
	for err != nil {
		if r, ok := err.(*ErrRefused); ok {
			*target = r
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
