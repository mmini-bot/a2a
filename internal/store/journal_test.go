// Tests for the Windows durability story: a per-peer append-only journal that
// is the authority for the records that matter, with the JSON row as a
// rebuildable view. The journal is switched on by the platform, so these tests
// open it on purpose with OpenJournaled; the paths under test are the same
// ones a Windows build takes.

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

// journalRow is a local inbox row builder: this file has no build tag, because
// the journal is Windows code and its tests must compile there, while the
// package's other helpers live behind //go:build !windows.
func journalRow(id, key string, deadline time.Time) *InRecord {
	r := &InRecord{From: "a", MsgID: id, Kind: envelope.KindText, IdempotencyKey: key,
		CreatedAt: "2026-11-29T00:00:00.000Z", Deadline: deadline, FirstSeen: "2026-11-29T00:00:00.000Z",
		LastSeen: "2026-11-29T00:00:00.000Z", Path: "push", Answer: Answer{MsgID: id, Status: AnswerAccepted}}
	r.Envelope, _ = json.Marshal(envelope.Envelope{MsgID: id, From: "a", To: "b", Kind: r.Kind})
	r.SetState(envelope.RxAvailable, "test")
	if key != "" {
		r.Claim = &Claim{Key: key, At: time.Now(), Deadline: deadline}
	}
	return r
}

var errJournalSimulated = errors.New("simulated: the journal flush failed")

func journalPath(dir, peer string) string {
	return filepath.Join(dir, "state", "journal", peer+".jsonl")
}

// On Unix the store keeps the full guarantee; with the journal switched on it
// says so in the only place an operator can see it.
func TestDurabilityIsFullWithoutAJournalAndJournalOnlyWithOne(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.Durability(); got != DurabilityFull {
		t.Errorf("Durability() on a plain store = %q, want %q", got, DurabilityFull)
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "journal")); !os.IsNotExist(err) {
		t.Errorf("a plain store created state/journal (err=%v); the Unix path must gain nothing here", err)
	}
	js, err := OpenJournaled(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := js.Durability(); got != DurabilityJournalOnly {
		t.Errorf("Durability() on a journaled store = %q, want %q", got, DurabilityJournalOnly)
	}
}

// The acceptance, its idempotency claim and its answer are durable once the
// journal append returns: a crash that leaves no row file at all still leaves
// a runnable row with its claim.
func TestJournalRebuildsAnAcceptanceWhoseRowFileIsGone(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	row := journalRow("m1", "k1", time.Now().Add(time.Hour))
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(row) }); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// The view is not the authority: remove it, as a crash that lost the
	// rename would.
	if err := os.Remove(filepath.Join(dir, "state", "inbox", "a", "m1.json")); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenJournaled(dir)
	if err != nil {
		t.Fatalf("a store opened over a journal must start: %v", err)
	}
	var got *InRecord
	if err := fresh.WithInbox(func(tx *InboxTx) error {
		got, _ = tx.Get("a", "m1")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("the journal holds the acceptance but the rebuilt store has no row")
	}
	if got.Answer.Status != AnswerAccepted {
		t.Errorf("rebuilt row answer = %q, want %q", got.Answer.Status, AnswerAccepted)
	}
	if got.Claim == nil || got.Claim.Key != "k1" {
		t.Errorf("rebuilt row lost its idempotency claim: %+v", got.Claim)
	}
	var ir *IdemRecord
	var ok bool
	_ = fresh.WithInbox(func(tx *InboxTx) error { ir, ok = tx.Idem("a", "k1"); return nil })
	if !ok || ir.MsgID != "m1" {
		t.Errorf("the claim index was not rebuilt from the journal (got %+v, ok=%v)", ir, ok)
	}
}

// A row whose view could not be written at all - the temporary file's sync
// failed, so no file is there - is still accepted when its journal append
// succeeded, and a restart finds it. This is the Windows shape of the
// acceptance commit.
func TestJournalAcceptanceStandsWhenTheRowWriteFails(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectFileSyncFailure(filepath.Join(dir, "state", "inbox", "a"), errJournalSimulated)
	err = st.WithInbox(func(tx *InboxTx) error { return tx.Put(journalRow("m1", "k1", time.Now().Add(time.Hour))) })
	restore()
	if err != nil {
		t.Fatalf("Put with a durable journal append must accept; got %v", err)
	}
	var ok bool
	_ = st.WithInbox(func(tx *InboxTx) error { _, ok = tx.Get("a", "m1"); return nil })
	if !ok {
		t.Fatal("the accepted row is not in the running store")
	}
	fresh, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got *InRecord
	_ = fresh.WithInbox(func(tx *InboxTx) error { got, _ = tx.Get("a", "m1"); return nil })
	if got == nil || got.Claim == nil || got.Claim.Key != "k1" {
		t.Fatalf("a restart did not rebuild the accepted row from the journal: %+v", got)
	}
}

// If the journal append fails, nothing is accepted: exactly the behaviour of
// the row write today, so the sender is told to retry and no row exists.
func TestJournalAppendFailureRefusesTheAcceptance(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectFileSyncFailure(filepath.Join(dir, "state", "journal"), errJournalSimulated)
	err = st.WithInbox(func(tx *InboxTx) error { return tx.Put(journalRow("m1", "k1", time.Now().Add(time.Hour))) })
	restore()
	if err == nil || !errors.Is(err, errJournalSimulated) {
		t.Fatalf("Put with a failing journal append = %v; want the append failure", err)
	}
	// The sender is told to try again, so nothing may be acknowledged: the
	// running store holds no row. (The bytes of a failed flush are still in
	// the operating system's hands; a redelivery that finds them again finds
	// a row that was never acknowledged, which is the retry path, not a
	// second task.)
	var ok bool
	_ = st.WithInbox(func(tx *InboxTx) error { _, ok = tx.Get("a", "m1"); return nil })
	if ok {
		t.Error("an acceptance whose journal append failed is in the running store")
	}
}

// The receipt this node owes the sender is part of the journal: a crash after
// the transition and before the outbox promotion cannot lose it.
func TestJournalKeepsTheReceiptOwed(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(journalRow("m1", "k1", time.Now().Add(time.Hour))) }); err != nil {
		t.Fatal(err)
	}
	receipt := json.RawMessage(`{"v":1,"stage":"processed"}`)
	if err := st.UpdateIn("a", "m1", func(r *InRecord) error {
		r.SetState(envelope.RxTaken, "test: processed")
		r.PendingReceipt = receipt
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	outcome := json.RawMessage(`{"v":1,"stage":"outcome"}`)
	if err := st.UpdateIn("a", "m1", func(r *InRecord) error {
		r.SetState(envelope.RxCompleted, "test: completed")
		r.PendingOutcome = outcome
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "state", "inbox", "a", "m1.json")); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got *InRecord
	_ = fresh.WithInbox(func(tx *InboxTx) error { got, _ = tx.Get("a", "m1"); return nil })
	if got == nil {
		t.Fatal("the row is gone after a restart")
	}
	if !bytes.Equal(got.PendingReceipt, receipt) {
		t.Fatalf("receipt owed after a restart = %s, want %s", got.PendingReceipt, receipt)
	}
	if !bytes.Equal(got.PendingOutcome, outcome) {
		t.Fatalf("outcome owed after a restart = %s, want %s", got.PendingOutcome, outcome)
	}
}

// A line a crash cut in half is dropped with a warning, and the records before
// it still rebuild the store: startup does not abort.
func TestJournalDropsATornTailWithAWarning(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"m1", "m2"} {
		if err := st.WithInbox(func(tx *InboxTx) error {
			return tx.Put(journalRow(id, "k-"+id, time.Now().Add(time.Hour)))
		}); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(dir, "state", "inbox", "a", id+".json"))
	}
	p := journalPath(dir, "a")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// Half a record, no newline: what a crash between two writes leaves.
	if _, err := f.WriteString(`{"t":"accept","from":"a","msg_id":"m3","row":{"from":"a","msg_id":"m3"`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	fresh, err := OpenJournaled(dir)
	if err != nil {
		t.Fatalf("a torn journal tail must not abort startup: %v", err)
	}
	for _, id := range []string{"m1", "m2"} {
		var ok bool
		_ = fresh.WithInbox(func(tx *InboxTx) error { _, ok = tx.Get("a", id); return nil })
		if !ok {
			t.Errorf("record %s before the torn tail is not in the rebuilt store", id)
		}
	}
	var torn bool
	for _, w := range fresh.Warnings() {
		if strings.Contains(w, "incomplete") && strings.Contains(w, "a.jsonl") {
			torn = true
		}
	}
	if !torn {
		t.Errorf("no warning names the torn journal line; warnings: %q", fresh.Warnings())
	}
	var ok bool
	_ = fresh.WithInbox(func(tx *InboxTx) error { _, ok = tx.Get("a", "m3"); return nil })
	if ok {
		t.Error("the torn record was replayed")
	}
}

// One record per line, appended: the file is readable line by line and the
// last line is complete.
func TestJournalWritesOneCompleteRecordPerLine(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(journalRow("m1", "k1", time.Now().Add(time.Hour))) }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(journalPath(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		t.Fatalf("journal does not end with a newline: %q", b)
	}
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("journal has %d lines after one acceptance, want 1", len(lines))
	}
	var rec struct {
		T   string    `json:"t"`
		Row *InRecord `json:"row"`
	}
	if err := json.Unmarshal(lines[0], &rec); err != nil {
		t.Fatalf("journal line is not one JSON record: %v", err)
	}
	if rec.T != "accept" || rec.Row == nil || rec.Row.MsgID != "m1" {
		t.Fatalf("journal line = %+v, want an accept record for m1", rec)
	}
}

func TestJournalRestartWithholdsMismatches(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"label", "bytes", "normal"} {
		r := journalRow(id, id, time.Now().Add(time.Hour))
		switch id {
		case "label":
			r.Kind = envelope.KindProtected
		case "bytes":
			r.Envelope, _ = json.Marshal(envelope.Envelope{From: "a", To: "b", MsgID: id, Kind: envelope.KindProtected})
		}
		r.Plaintext = []byte("private-marker")
		if err := st.WithInbox(func(tx *InboxTx) error { return tx.Put(r) }); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(st.inPath("a", id)); err != nil {
			t.Fatal(err)
		}
	}
	fresh, err := OpenJournaled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rows := fresh.ListIn(nil); len(rows) != 1 || rows[0].MsgID != "normal" {
		t.Fatal("wrong rows recovered")
	}
	if len(fresh.idem) != 1 || fresh.idem["a/normal"] == nil {
		t.Fatal("wrong claims recovered")
	}
	warnings := strings.Join(fresh.Warnings(), " ")
	if strings.Count(warnings, "skipped unsafe envelope") != 2 || strings.Contains(warnings, "private-marker") {
		t.Fatal("unexpected warnings", warnings)
	}
}
