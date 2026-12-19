//go:build !windows

package daemon

import (
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// A receipt recorded in an inbox row is promoted into the outbox exactly once,
// and the promotion is safe to repeat - which is what makes the start-up flush
// able to finish a promotion a crash interrupted.
//
// Expected to fail on the tree the reviewer saw: there was no recorded receipt
// to promote; the receipt was built and queued after the state change, and if
// that failed it was gone.
func TestRecordedReceiptIsPromotedExactlyOnce(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	id := sendText(t, a, "b", "work to do")
	ctx, cancel := syncCtx()
	defer cancel()
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}

	restore := obstruct(t, filepath.Join(b.dataDir, "state", "outbox"))
	completeMsg(t, b, id, "done")
	restore()

	// A restart must find both signed stages on disk in the same row.
	fresh, err := store.ReadOnly(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	rows := fresh.ListIn(func(r *store.InRecord) bool { return r.MsgID == id })
	if len(rows) != 1 || len(rows[0].PendingReceipt) == 0 || len(rows[0].PendingOutcome) == 0 {
		t.Fatalf("the restart did not find both processed and outcome receipts (%d row(s))", len(rows))
	}

	countReceipts := func() int {
		return len(b.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt && o.ReceiptFor == id }))
	}
	b.flushReceipts()
	if n := countReceipts(); n != 2 {
		t.Fatalf("after the flush the outbox holds %d receipt(s) for %s, want 2", n, id)
	}
	if r, ok := b.st.FindIn(id); !ok || len(r.PendingReceipt) != 0 || len(r.PendingOutcome) != 0 {
		t.Errorf("the row still records a receipt it has already queued")
	}
	b.flushReceipts() // a second flush, as a restart would do
	if n := countReceipts(); n != 2 {
		t.Errorf("a second flush left %d receipt(s) for %s, want 2", n, id)
	}

	// Both receipts reach the sender exactly once.
	var o *store.OutRecord
	for round := 0; round < 4; round++ {
		advanceRetry(a, pr.pb)
		advanceRetry(b, pr.pa)
		if err := b.syncOnce(ctx, pr.pa); err != nil {
			t.Fatalf("sync %d failed: %v", round+1, err)
		}
		if err := a.syncOnce(ctx, pr.pb); err != nil {
			t.Fatalf("sync %d failed: %v", round+1, err)
		}
		if o, _ = a.st.GetOut(id); o.State == envelope.Done {
			break
		}
	}
	if o == nil || o.State != envelope.Done {
		t.Fatalf("the sender row is %v, want DONE", o)
	}
	seen := map[string]int{}
	for _, s := range o.ReceiptStages {
		seen[s]++
	}
	for _, stage := range []string{envelope.StageAccepted, envelope.StageProcessed, envelope.StageOutcome} {
		if seen[stage] != 1 {
			t.Errorf("missing or repeated stage %q: %v", stage, seen)
		}
	}
	for stage, count := range seen {
		if count != 1 {
			t.Errorf("receipt stage %q recorded %d times, want once", stage, count)
		}
	}
}
