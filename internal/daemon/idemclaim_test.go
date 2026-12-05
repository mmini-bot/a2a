package daemon

// Tests for review finding 2: the inbox record and the idempotency claim must
// commit together, before the task is exposed to agents and before "accepted"
// is returned. A failure must leave neither a runnable task nor a claim that
// would silently swallow a later retry.
//
// As in storefail_test.go, a write failure is injected by swapping the
// directory the store writes into for a plain file. The claim lives in
// state/idem/<sender>/ and the inbox record in state/inbox/<sender>/, so each
// can be broken on its own. The tests hand envelopes to acceptInbound, the
// function the sync handler calls for every envelope, so each answer can be
// read directly.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// sendKeyed queues a message through local send. A second call with the same
// key and the same body returns the first message id; a different body is a
// conflict and does not queue another row. Receive-side tests that need a
// second id for one key use mintOutbound.
func sendKeyed(t *testing.T, n *reachNode, to, text, key string) string {
	t.Helper()
	body := fmt.Sprintf(`{"to":%q,"text":%q,"idempotency_key":%q}`, to, text, key)
	out, err := n.apiSend(httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(body)))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	return out.(*localapi.SendResponse).MsgID
}

// mintOutbound queues a new outbox row even when key is already in use, so a
// receive-side test can present two message ids for one idempotency key the
// way a peer that does not merge local sends would. It does not call apiSend.
func mintOutbound(t *testing.T, n *reachNode, to, text, key string) string {
	t.Helper()
	dl := time.Now().Add(time.Hour)
	e, raw, err := n.makeEnvelope(to, envelope.KindText, []byte(text), "text/plain; charset=utf-8", envOpts{
		IdempotencyKey: key, Deadline: dl,
	})
	if err != nil {
		t.Fatalf("mint envelope: %v", err)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: to, Kind: envelope.KindText, IdempotencyKey: key,
		PayloadHash: e.PayloadHash, CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw}
	o.SetState(n.initialState(to), "test: a second id for an idempotency key local send would have merged")
	if err := n.st.PutOut(o); err != nil && !errors.Is(err, store.ErrNotDurable) {
		t.Fatalf("mint outbox: %v", err)
	}
	return e.MsgID
}

// wrapFor returns the sender's stored envelope for a message, as one exchange
// would carry it.
func wrapFor(t *testing.T, n *reachNode, id string) envelope.Wrapper {
	t.Helper()
	o, ok := n.st.GetOut(id)
	if !ok {
		t.Fatalf("the sender has no message %s", id)
	}
	return envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: o.Envelope}
}

// runnableFrom lists inbox rows from one sender that an agent could pick up or
// already has: real tasks, not rejections, receipts or suppressed duplicates.
func runnableFrom(n *reachNode, from string) []*store.InRecord {
	return n.st.ListIn(func(r *store.InRecord) bool { return r.From == from && isRunnable(r) })
}

func isRunnable(r *store.InRecord) bool {
	if r.Kind == envelope.KindReceipt || r.Rejected || r.DuplicateOf != "" {
		return false
	}
	switch r.State {
	case envelope.RxAccepted, envelope.RxAvailable, envelope.RxTaken, envelope.RxBlobWaiting:
		return true
	}
	return false
}

// assertNoRunnableRowWithoutClaim checks the data directory the way the next
// start of the daemon would load it: every runnable task that carries an
// idempotency key must have the claim for that key, naming that task. A
// runnable task without its claim is what would let a retry under a new
// message ID become a second task.
func assertNoRunnableRowWithoutClaim(t *testing.T, dataDir string) {
	t.Helper()
	st, err := store.ReadOnly(dataDir)
	if err != nil {
		t.Fatalf("the data directory cannot be loaded as a restart would load it: %v", err)
	}
	for _, r := range st.ListIn(isRunnable) {
		if r.IdempotencyKey == "" {
			continue
		}
		var ir *store.IdemRecord
		var ok bool
		_ = st.WithInbox(func(tx *store.InboxTx) error {
			ir, ok = tx.Idem(r.From, r.IdempotencyKey)
			return nil
		})
		if !ok || ir.MsgID != r.MsgID {
			t.Errorf("after a restart %s is a runnable task with key %q but no claim of its own (claim found: %v %+v)",
				r.MsgID, r.IdempotencyKey, ok, ir)
		}
	}
}

// agentVisible is how many messages the local API offers to agents.
func agentVisible(t *testing.T, n *reachNode) int {
	t.Helper()
	out, err := n.apiInbox(httptest.NewRequest(http.MethodGet, "/local/v1/inbox", nil))
	if err != nil {
		t.Fatalf("inbox listing failed: %v", err)
	}
	return len(out.([]localapi.Message))
}

// claimOf returns the idempotency claim for (from, key), if any.
func claimOf(n *reachNode, from, key string) (*store.IdemRecord, bool) {
	var ir *store.IdemRecord
	var ok bool
	_ = n.st.WithInbox(func(tx *store.InboxTx) error {
		ir, ok = tx.Idem(from, key)
		return nil
	})
	return ir, ok
}

// claimFiles counts claim files on disk for one sender.
func claimFiles(n *reachNode, from string) int {
	entries, err := os.ReadDir(filepath.Join(n.dataDir, "state", "idem", from))
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			count++
		}
	}
	return count
}

// The whole story in order: the commit cannot be written, then the sender
// retries under a new message ID, then a third envelope with the same key
// carries different work.
//
// The commit is one file (the row carries its claim), so the failure under test
// is the row write itself: a blocked state/idem/ directory no longer stops
// anything, because nothing is written there while a row is alive.
//
// Expected to fail on the code the reviewer saw at:
//   - sync.go:380, the inbox record is committed first, AVAILABLE and
//     visible to agents, before the claim is attempted;
//   - sync.go:386-391, the claim write that follows has its error discarded,
//     so the envelope is still answered "accepted" with no claim behind it.
func TestIdempotencyClaimAndRecordCommitTogether(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const key = "build-report-42"

	// Step 1: the commit itself cannot be written.
	m1 := sendKeyed(t, a, "b", "first copy", key)
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "inbox", "a"))
	ans1 := b.acceptInbound("a", wrapFor(t, a, m1), pathPushedByPeer)
	if ans1.Status == "accepted" {
		t.Errorf("step 1: the receiver answered accepted although it could not store the idempotency claim")
	}
	if !answerIsRetryable(ans1) {
		t.Errorf("step 1: the answer %q (%s) is not a retry-later answer", ans1.Status, ans1.Reason)
	}
	if rows := runnableFrom(b, "a"); len(rows) != 0 {
		t.Errorf("step 1: %d runnable record(s) exist (first is %s) although the commit failed; an agent could take it",
			len(rows), rows[0].State)
	}
	if n := agentVisible(t, b); n != 0 {
		t.Errorf("step 1: the local API offers %d message(s) to agents after a failed commit", n)
	}
	if _, ok := claimOf(b, "a", key); ok {
		t.Errorf("step 1: a claim exists although the commit failed")
	}

	// Step 2: writes work again; the sender comes back with a new message ID
	// and the same key. Local send would merge that retry, so the second id
	// is minted the way a peer that already has two ids would present it.
	restore()
	m2 := mintOutbound(t, a, "b", "second copy", key)
	ans2 := b.acceptInbound("a", wrapFor(t, a, m2), pathPushedByPeer)
	if ans2.Status != "accepted" {
		t.Errorf("step 2: the new message was answered %q (%s), want accepted", ans2.Status, ans2.Reason)
	}
	rows := runnableFrom(b, "a")
	if len(rows) != 1 || rows[0].MsgID != m2 {
		t.Fatalf("step 2: want exactly one runnable record (%s), got %d", m2, len(rows))
	}
	if ir, ok := claimOf(b, "a", key); !ok || ir.MsgID != m2 {
		t.Errorf("step 2: the claim should belong to %s, got %+v (present: %v)", m2, ir, ok)
	}
	// The claim is inside the row, not a file of its own: one write, one
	// record, so the two can never disagree after a crash.
	if got, ok := rowOnDisk(t, b.dataDir, "a", m2)["claim"]; !ok || got == nil {
		t.Errorf("step 2: the accepted row on disk carries no claim")
	}
	if n := claimFiles(b, "a"); n != 0 {
		t.Errorf("step 2: %d standalone claim file(s) for a live row, want 0", n)
	}

	// Step 3: the same key again, but different work, under a new message id.
	m3 := mintOutbound(t, a, "b", "different work entirely", key)
	ans3 := b.acceptInbound("a", wrapFor(t, a, m3), pathPushedByPeer)
	if ans3.Status != "accepted" {
		t.Errorf("step 3: the duplicate was answered %q (%s); the sender must get a final answer", ans3.Status, ans3.Reason)
	}
	if rows = runnableFrom(b, "a"); len(rows) != 1 || rows[0].MsgID != m2 {
		t.Errorf("step 3: want still exactly one runnable record (%s), got %d", m2, len(rows))
	}
	if n := agentVisible(t, b); n != 1 {
		t.Errorf("step 3: the local API offers %d message(s) to agents, want 1", n)
	}
	if r, ok := b.st.FindIn(m3); ok && (r.DuplicateOf != m2 || r.State != envelope.RxCompleted) {
		t.Errorf("step 3: the duplicate's record is %s / duplicate_of %q, want COMPLETED / %s", r.State, r.DuplicateOf, m2)
	}
	if ir, _ := claimOf(b, "a", key); ir == nil || ir.MsgID != m2 {
		t.Errorf("step 3: the claim moved away from %s: %+v", m2, ir)
	}
	if n := claimFiles(b, "a"); n != 0 {
		t.Errorf("step 3: %d standalone claim file(s) for a live row, want 0", n)
	}
}

// The other direction: the record cannot be written. A claim left behind for
// it must not suppress anything: no runnable task may exist without its claim,
// the sender's retry after recovery is accepted as the one real task, and only
// a later message with the same key is a duplicate.
func TestIdempotencyFailedRecordDoesNotSwallowTheRetry(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const key = "nightly-sync"
	m1 := sendKeyed(t, a, "b", "the real task", key)
	w1 := wrapFor(t, a, m1)

	restore := obstruct(t, filepath.Join(b.dataDir, "state", "inbox", "a"))
	ans := b.acceptInbound("a", w1, pathPushedByPeer)
	if !answerIsRetryable(ans) {
		t.Errorf("the answer %q (%s) is not a retry-later answer", ans.Status, ans.Reason)
	}
	// The claim may stay behind (it is an orphan with no row); what must hold
	// is that no runnable task exists without its claim, and that the claim
	// does not swallow the retry (checked below).
	assertNoRunnableRowWithoutClaim(t, b.dataDir)

	restore()
	ans = b.acceptInbound("a", w1, pathPushedByPeer) // the same message, offered again
	if ans.Status != "accepted" {
		t.Fatalf("the retry after recovery was answered %q (%s), want accepted", ans.Status, ans.Reason)
	}
	rows := runnableFrom(b, "a")
	if len(rows) != 1 || rows[0].MsgID != m1 || rows[0].State != envelope.RxAvailable {
		t.Fatalf("the retry should give exactly one AVAILABLE record (%s), got %d row(s)", m1, len(rows))
	}
	if ir, ok := claimOf(b, "a", key); !ok || ir.MsgID != m1 {
		t.Errorf("the claim should belong to %s, got %+v (present: %v)", m1, ir, ok)
	}

	// A new message with the same key is now the duplicate.
	m2 := mintOutbound(t, a, "b", "same key again", key)
	b.acceptInbound("a", wrapFor(t, a, m2), pathPushedByPeer)
	if rows = runnableFrom(b, "a"); len(rows) != 1 || rows[0].MsgID != m1 {
		t.Errorf("after a later message with the same key there should still be one runnable record (%s), got %d", m1, len(rows))
	}
}

// A message with no idempotency key needs no claim: it is accepted and
// runnable even when claims cannot be written, writes no claim file, and two
// such messages are two tasks.
//
// Expected to PASS on the current code and must keep passing.
func TestIdempotencyMessageWithoutKeyBehavesAsBefore(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "idem", "a"))

	m1 := sendText(t, a, "b", "no key, one")
	ans := b.acceptInbound("a", wrapFor(t, a, m1), pathPushedByPeer)
	if ans.Status != "accepted" {
		t.Errorf("a message with no key was answered %q (%s) while claims were blocked, want accepted", ans.Status, ans.Reason)
	}
	if rows := runnableFrom(b, "a"); len(rows) != 1 || rows[0].State != envelope.RxAvailable {
		t.Errorf("want one AVAILABLE record, got %d", len(rows))
	}
	restore()
	if n := claimFiles(b, "a"); n != 0 {
		t.Errorf("%d claim file(s) written for a message with no key, want 0", n)
	}

	m2 := sendText(t, a, "b", "no key, two")
	if ans = b.acceptInbound("a", wrapFor(t, a, m2), pathPushedByPeer); ans.Status != "accepted" {
		t.Errorf("the second keyless message was answered %q, want accepted", ans.Status)
	}
	if rows := runnableFrom(b, "a"); len(rows) != 2 {
		t.Errorf("two keyless messages should be two runnable records, got %d", len(rows))
	}
	if n := agentVisible(t, b); n != 2 {
		t.Errorf("the local API offers %d message(s), want 2", n)
	}
}
