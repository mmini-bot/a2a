//go:build !windows

// Directory syncs are made, and can only be made to fail, where a directory
// can be synced; see internal/fsutil/syncdir_windows.go.
//
// Tests for CODEX-REVIEW-3 findings: the acceptance commit (round one 2), the
// receipt effect's durability (round one 3), the receipt a local transition
// owes (round one 8) and a late attempt over an advanced row (round one 7).
//
// Each test is written so that it compiles and runs against the tree as the
// reviewer saw it: nothing here calls a function or reads a field that only
// exists after the fix. The durable-record checks read the state files as a
// restart would read them.

package daemon

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/store"
)

// rowOnDisk reads one inbox row's file as a restart would, without going
// through the running store's (possibly more advanced) view.
func rowOnDisk(t *testing.T, dataDir, from, msgID string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "state", "inbox", from, msgID+".json"))
	if err != nil {
		t.Fatalf("reading the inbox row for %s as a restart would: %v", msgID, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("the inbox row for %s is not readable JSON: %v", msgID, err)
	}
	return m
}

// A keyed message whose row was renamed into place but whose directory sync
// then failed is not acknowledged; a sender that re-submits the same work under
// a new message ID must still get one task, before and after a restart.
//
// Fails on the tree the reviewer saw because the claim and the row are two
// separate files: the row's file is on disk, absent from memory, the claim
// looks orphaned, and the re-submission takes the claim over. A restart then
// loads two runnable rows.
func TestAcceptanceAndClaimAreOneCommit(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const key = "one-commit-7"

	m1 := sendKeyed(t, a, "b", "the task", key)
	inboxDir := filepath.Join(b.dataDir, "state", "inbox", "a")
	restore := fsutil.InjectDirSyncFailure(inboxDir, errors.New("simulated: the directory sync failed after the rename"))
	ans1 := b.acceptInbound("a", wrapFor(t, a, m1), pathPushedByPeer)
	restore()

	// The row's file is in place - the window under test was reached.
	if _, err := os.Stat(filepath.Join(inboxDir, m1+".json")); err != nil {
		t.Fatalf("setup: want the first row's file renamed into place: %v", err)
	}
	if ans1.Status == "accepted" {
		t.Errorf("a commit that is not proven durable was answered accepted")
	}
	if !answerIsRetryable(ans1) {
		t.Errorf("the answer %q (%s) is not a retry-later answer", ans1.Status, ans1.Reason)
	}

	// The sender re-submits the same work under a new message ID, same key.
	// Local send would return m1; this id is the one a non-merging sender
	// would have put on the wire.
	m2 := mintOutbound(t, a, "b", "the task", key)
	ans2 := b.acceptInbound("a", wrapFor(t, a, m2), pathPushedByPeer)
	if ans2.Status != "accepted" {
		t.Fatalf("the re-submission was answered %q (%s), want accepted", ans2.Status, ans2.Reason)
	}
	if rows := runnableFrom(b, "a"); len(rows) != 1 {
		t.Errorf("the running receiver holds %d runnable task(s), want 1", len(rows))
	}

	// What a restart sees: the ground truth for whether work can happen twice.
	fresh, err := store.ReadOnly(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if rows := fresh.ListIn(isRunnable); len(rows) != 1 {
		ids := make([]string, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.MsgID+"("+string(r.State)+")")
		}
		t.Errorf("a restart loads %d runnable task(s) %v for one piece of work, want exactly 1", len(rows), ids)
	}
	assertNoRunnableRowWithoutClaim(t, b.dataDir)
}

// A receipt whose effect on the outbox is written but not proven durable must
// not be answered accepted, and must not leave a dedupe row that says it was.
//
// Fails on the tree the reviewer saw: applyReceipt turns ErrNotDurable into
// success (sync.go, "the effect is in place on disk and in memory"), so the
// receipt is acknowledged and its dedupe row records accepted; a crash there
// loses the effect and the sender is never told.
func TestReceiptEffectIsNotAckedUntilDurable(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	id := sendText(t, a, "b", "do the thing")
	ctx, cancel := syncCtx()
	defer cancel()

	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if o, _ := a.st.GetOut(id); o.State != envelope.Accepted {
		t.Fatalf("setup: the message should be ACCEPTED, is %s", o.State)
	}
	completeMsg(t, b, id, "done") // queues the processed and outcome receipts at B

	outbox := filepath.Join(a.dataDir, "state", "outbox")
	restore := fsutil.InjectDirSyncFailure(outbox, errors.New("simulated: the directory sync failed after the rename"))
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Logf("sync with the unproven outbox write returned: %v", err)
	}
	restore()

	a.mu.Lock()
	acks := append([]store.Answer(nil), pr.pb.pendingAcks...)
	a.mu.Unlock()
	for _, ack := range acks {
		if ack.Status == "accepted" {
			t.Errorf("receipt %s was acknowledged as accepted although its effect is not proven durable", ack.MsgID)
		}
	}
	for _, r := range inboxFrom(a, "b", true) {
		if r.Answer.Status == "accepted" {
			t.Errorf("the dedupe row for receipt %s says accepted, so a redelivery would be swallowed without effect", r.MsgID)
		}
	}

	// Once writes are durable again the receipts arrive again and take effect,
	// once each.
	var o *store.OutRecord
	for round := 0; round < 6; round++ {
		advanceRetry(a, pr.pb)
		advanceRetry(b, pr.pa)
		if err := a.syncOnce(ctx, pr.pb); err != nil {
			t.Fatalf("sync %d after recovery failed: %v", round+1, err)
		}
		if err := b.syncOnce(ctx, pr.pa); err != nil {
			t.Fatalf("sync from the receiver %d after recovery failed: %v", round+1, err)
		}
		if o, _ = a.st.GetOut(id); o.State == envelope.Done {
			break
		}
	}
	if o == nil || o.State != envelope.Done {
		t.Fatalf("after recovery the sender row is %v, want DONE; the receipts were lost", o)
	}
	seen := map[string]int{}
	for _, s := range o.ReceiptStages {
		seen[s]++
	}
	for stage, count := range seen {
		if count != 1 {
			t.Errorf("receipt stage %q is recorded %d times, want once", stage, count)
		}
	}
}

// A local transition (here: completion) that owes the sender a receipt must
// record that receipt in the same durable write as the state change. A receipt
// that exists only in memory, or that is written after the state change in a
// separate file, is lost if the daemon stops in between.
//
// Fails on the tree the reviewer saw: apiComplete writes the row, then builds
// and queues the receipt; with the outbox unusable the receipt is logged and
// dropped, and nothing on disk says it is owed.
func TestInboxCommitRecordsTheReceiptItOwes(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	id := sendText(t, a, "b", "work to do")
	ctx, cancel := syncCtx()
	defer cancel()
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if o, _ := a.st.GetOut(id); o.State != envelope.Accepted {
		t.Fatalf("setup: the message should be ACCEPTED, is %s", o.State)
	}

	restore := obstruct(t, filepath.Join(b.dataDir, "state", "outbox"))
	completeMsg(t, b, id, "done")
	restore()

	rows := b.st.ListIn(func(r *store.InRecord) bool { return r.MsgID == id })
	if len(rows) != 1 || rows[0].State != envelope.RxCompleted {
		t.Fatalf("want the message COMPLETED, got %d row(s) in state %v", len(rows), rows)
	}
	m := rowOnDisk(t, b.dataDir, "a", id)
	raw, ok := m["pending_receipt"]
	if !ok {
		t.Fatalf("the completed row on disk does not record the receipt it owes; " +
			"if the daemon stops now, the sender never learns the outcome")
	}
	bts, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("the recorded receipt cannot be read back: %v", err)
	}
	var e envelope.Envelope
	if err := json.Unmarshal(bts, &e); err != nil {
		t.Errorf("the recorded receipt is not an envelope: %v", err)
	} else if e.Kind != envelope.KindReceipt {
		t.Errorf("the recorded receipt has kind %q, want receipt", e.Kind)
	}
}

// A late attempt - the sync loop recording that an envelope went on the wire -
// must count itself but must not move a row that a receipt or an agent has
// already advanced back to IN_FLIGHT. A sender row that says IN_FLIGHT again
// after it was accepted can be offered again and, worse, hides the acceptance.
//
// Fails on the tree the reviewer saw: markAttempt sets IN_FLIGHT
// unconditionally.
func TestLateAttemptDoesNotRegressAnAdvancedRow(t *testing.T) {
	pr := newSyncPair(t)
	a := pr.a
	id := sendText(t, a, "b", "count me")
	ctx, cancel := syncCtx()
	defer cancel()
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("sync failed: %v", err)
	}
	o, _ := a.st.GetOut(id)
	if o.State != envelope.Accepted {
		t.Fatalf("setup: the row should be ACCEPTED, is %s", o.State)
	}
	before := o.Attempts

	// The copy the sync loop holds: taken before the call, applied after it.
	a.markAttempt([]*store.OutRecord{o}, pathPush)

	got, _ := a.st.GetOut(id)
	if got.State != envelope.Accepted {
		t.Errorf("a late attempt overwrote the state %s with %s", envelope.Accepted, got.State)
	}
	if got.Attempts != before+1 {
		t.Errorf("the attempt was not counted: attempts %d, want %d", got.Attempts, before+1)
	}
	_ = time.Now // keep the import list stable across the fix
}

func TestDirectReceiptReportsUnprovenDurability(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	_, id := queueText(t, a, "b", "work")
	ans := store.Answer{MsgID: id, Status: store.AnswerAccepted, Receipt: receiptBytes(t, b, id, "accepted", "", "")}
	// In the pull direction the answer travels in the next sync's acks.
	// A successful response would let the peer drop that retry copy.
	a.peers["b"] = &peer{id: "b"}
	body, err := json.Marshal(exchange.Request{From: "b", To: "a", Acks: []store.Answer{ans}})
	if err != nil {
		t.Fatal(err)
	}
	postAck := func() int {
		w := httptest.NewRecorder()
		a.handleSync(w, httptest.NewRequest(http.MethodPost, "/v1/sync", nil), "b", body, &auth.Fields{Nonce: "test"})
		return w.Code
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(a.dataDir, "state", "outbox"), errors.New("simulated directory sync failure"))
	err = a.applyAnswer("b", ans)
	status := postAck()
	restore()
	if status != http.StatusServiceUnavailable {
		t.Fatalf("unproven receipt write answered HTTP %d, want 503", status)
	}
	if !errors.Is(err, store.ErrNotDurable) || auditLineFor(t, a.dataDir, "receipt_not_durable", id) == "" {
		t.Fatalf("missing direct receipt durability failure signal: %v", err)
	}
	before, _ := a.st.GetOut(id)
	if before.State != envelope.Accepted || before.AcceptedAt == "" || len(before.Receipts) != 1 || before.RetryCount != 0 {
		t.Fatalf("unproven write lost the receipt or requeued the message: %+v", before)
	}
	if status := postAck(); status != http.StatusOK {
		t.Fatalf("durable retry answered HTTP %d, want 200", status)
	}
	after, _ := a.st.GetOut(id)
	if after.State != before.State || after.AcceptedAt != before.AcceptedAt || len(after.Receipts) != 1 {
		t.Fatalf("durable retry duplicated or changed evidence: %+v", after)
	}
}
