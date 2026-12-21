//go:build !windows

package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
)

func testInRow(id, key string, deadline time.Time) *InRecord {
	r := &InRecord{From: "a", MsgID: id, Kind: envelope.KindText, IdempotencyKey: key,
		CreatedAt: "2026-11-28T00:00:00.000Z", Deadline: deadline, FirstSeen: "2026-11-28T00:00:00.000Z",
		LastSeen: "2026-11-28T00:00:00.000Z", Path: "push", Answer: Answer{MsgID: id, Status: AnswerAccepted}}
	r.Envelope, _ = json.Marshal(envelope.Envelope{MsgID: id, From: "a", To: "b", Kind: r.Kind})
	r.SetState(envelope.RxAvailable, "test")
	if key != "" {
		r.Claim = &Claim{Key: key, At: time.Now(), Deadline: deadline}
	}
	return r
}

// The claim index is derived from the rows that carry a claim: a store opened
// from the data directory finds every claim without a claim file existing.
func TestClaimIndexIsRebuiltFromCommittedRows(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(testInRow("m1", "k1", time.Now().Add(time.Hour))) }); err != nil {
		t.Fatal(err)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ir *IdemRecord
	var ok bool
	_ = fresh.WithInbox(func(tx *InboxTx) error { ir, ok = tx.Idem("a", "k1"); return nil })
	if !ok || ir.MsgID != "m1" {
		t.Fatalf("a store opened from the data directory found %+v (present %v), want the claim of m1", ir, ok)
	}
	if fresh.claimOrphanLocked(ir, time.Now()) {
		t.Errorf("a claim carried by a row is reported as an orphan")
	}
}

// A claim outlives its row: purge removes the row (its dedupe window ended) but
// writes the claim out first as a retained record, so the 30-day idempotency
// window is not cut short and a legitimate retry does not become a new task.
func TestPurgeKeepsTheClaimAfterTheRow(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-48 * time.Hour) // past deadline + inboxKeep
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(testInRow("m1", "k1", deadline)) }); err != nil {
		t.Fatal(err)
	}
	st.Purge(time.Now())

	if _, ok := st.FindIn("m1"); ok {
		t.Errorf("the row survived the purge")
	}
	var ir *IdemRecord
	var ok bool
	_ = st.WithInbox(func(tx *InboxTx) error { ir, ok = tx.Idem("a", "k1"); return nil })
	if !ok || ir.MsgID != "m1" || !ir.Retained {
		t.Fatalf("after the purge the claim is %+v (present %v); want it retained, naming m1", ir, ok)
	}
	if st.claimOrphanLocked(ir, time.Now()) {
		t.Errorf("a retained claim is reported as an orphan, so it would stop suppressing duplicates")
	}
	// It survives a restart too.
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = fresh.WithInbox(func(tx *InboxTx) error { ir, ok = tx.Idem("a", "k1"); return nil })
	if !ok || ir.MsgID != "m1" {
		t.Errorf("a restart lost the retained claim: %+v (present %v)", ir, ok)
	}
	// And it is dropped once the 30-day window has passed.
	st.Purge(time.Now().Add(31 * 24 * time.Hour))
	_ = st.WithInbox(func(tx *InboxTx) error { _, ok = tx.Idem("a", "k1"); return nil })
	if ok {
		t.Errorf("the claim is still there 31 days after it was made")
	}
}

// A claim file of the older two-file form whose row never landed is an orphan
// and must not suppress a retry.
func TestLegacyClaimWithoutRowIsAnOrphan(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &IdemRecord{From: "a", Key: "k1", MsgID: "m1", At: time.Now(), Deadline: time.Now().Add(time.Hour)}
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.PutIdem(legacy) }); err != nil {
		t.Fatal(err)
	}
	if !st.claimOrphanLocked(legacy, time.Now()) {
		t.Errorf("a claim with no row behind it is not reported as an orphan")
	}
	if n := st.RepairClaims(time.Now()); n != 1 {
		t.Errorf("RepairClaims removed %d claim(s), want 1", n)
	}
}

func TestUnsafeClaimDoesNotSurvivePurge(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row := testInRow("m", "k", time.Now().Add(-48*time.Hour))
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(row) }); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateIn("a", "m", func(r *InRecord) error { r.Kind = envelope.KindProtected; return nil }); err != nil {
		t.Fatal(err)
	}
	st.Purge(time.Now())
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{st, fresh} {
		if s.idem["a/k"] != nil {
			t.Fatal("unsafe claim survived purge")
		}
	}
}
