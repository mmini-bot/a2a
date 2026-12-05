package daemon

// Tests for review finding 3: a temporary write failure on the receiving side
// must not become a permanent rejection, and nothing may be acknowledged as
// accepted before its effect is durable.
//
// The write failure is injected from test code only, with no root and no
// production hook: a directory the store writes into is swapped for a plain
// file, so every atomic write below it fails, and the swap is undone to let
// writes work again. In-memory state is untouched by a failed write, exactly
// as with a full disk.
//
// The tests do not fix the wire shape of the "retry later" answer. An answer
// counts as retryable if its status is neither "accepted" nor "rejected", or
// if it carries "retryable": true.

import (
	"context"
	"encoding/json"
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
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// syncPair is a sender A and a receiver B, each a real in-process node.
type syncPair struct {
	a, b   *reachNode
	pb, pa *peer // A's view of B, and B's view of A
}

func newSyncPair(t *testing.T) *syncPair {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	pb, _ := a.peer("b")
	pa, _ := b.peer("a")
	return &syncPair{a: a, b: b, pb: pb, pa: pa}
}

// obstruct makes every write below dir fail, by putting a plain file where the
// directory is (moving a real directory aside first). The returned function
// undoes it; it is also run at the end of the test.
func obstruct(t *testing.T, dir string) (restore func()) {
	t.Helper()
	saved := dir + ".saved"
	moved := false
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, saved); err != nil {
			t.Fatal(err)
		}
		moved = true
	}
	if err := os.WriteFile(dir, []byte("a file where a directory should be"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := false
	restore = func() {
		if done {
			return
		}
		done = true
		if err := os.Remove(dir); err != nil {
			t.Errorf("could not remove the obstruction: %v", err)
		}
		if moved {
			if err := os.Rename(saved, dir); err != nil {
				t.Errorf("could not put the directory back: %v", err)
			}
		}
	}
	t.Cleanup(restore)
	return restore
}

// answerIsRetryable reports whether a receiver answer tells the sender to try
// again later, whatever shape the answer takes (see the file comment).
func answerIsRetryable(a store.Answer) bool {
	b, _ := json.Marshal(a)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if v, ok := m["retryable"].(bool); ok && v {
		return true
	}
	s, _ := m["status"].(string)
	return s != "accepted" && s != "rejected"
}

// advanceRetry stands for the passing of the sender's retry delays: it clears
// the peer-level sync backoff and the per-message retry time that a retry
// answer sets (OutRecord.NextAttempt). No operator action and no new send is
// involved.
func advanceRetry(n *reachNode, p *peer) {
	n.mu.Lock()
	p.notBefore, p.failures = time.Time{}, 0
	n.mu.Unlock()
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool { return o.Peer == p.id && !o.NextAttempt.IsZero() }) {
		_ = n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			r.NextAttempt = time.Time{}
			return nil
		})
	}
}

func sendText(t *testing.T, n *reachNode, to, text string) string {
	t.Helper()
	body := fmt.Sprintf(`{"to":%q,"text":%q}`, to, text)
	out, err := n.apiSend(httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(body)))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	return out.(*localapi.SendResponse).MsgID
}

func completeMsg(t *testing.T, n *reachNode, id, outcome string) {
	t.Helper()
	body := fmt.Sprintf(`{"msg_id":%q,"outcome":%q,"text":"finished"}`, id, outcome)
	if _, err := n.apiComplete(httptest.NewRequest(http.MethodPost, "/local/v1/complete", strings.NewReader(body))); err != nil {
		t.Fatalf("complete failed: %v", err)
	}
}

// inboxFrom lists inbox rows from one sender; receipts selects receipt rows.
func inboxFrom(n *reachNode, from string, receipts bool) []*store.InRecord {
	return n.st.ListIn(func(r *store.InRecord) bool {
		return r.From == from && (r.Kind == envelope.KindReceipt) == receipts
	})
}

func syncCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 15*time.Second)
}

// A full disk on the receiver while a message arrives. The sender must keep
// the message, not mark it Rejected, and deliver it on a later attempt once
// the receiver can write again, with no new send. Then the work completes and
// the sender sees DONE, with exactly one copy at the receiver.
//
// Expected to fail on the current code at:
//   - sync.go:372, acceptInbound answers "rejected" / receiver_store_error;
//   - sync.go:442-446, applyAnswer on the sender turns that into the final
//     state REJECTED, so pendingFor (sync.go:37) never selects it again and
//     the second half of the test sees no delivery.
func TestStoreFailureMessageIsRetriedUntilDelivered(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const text = "written after the disk recovered"
	id := sendText(t, a, "b", text)
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "inbox", "a"))
	ctx, cancel := syncCtx()
	defer cancel()

	// First attempt, receiver cannot write.
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Logf("first sync returned: %v", err)
	}
	o, ok := a.st.GetOut(id)
	if !ok {
		t.Fatal("the sender lost the message")
	}
	if o.State == envelope.Rejected || o.State.Final() {
		t.Errorf("after a receiver write failure the sender record is %s (%q); it must stay open for retry",
			o.State, o.Reason)
	}
	if !o.State.Undelivered() {
		t.Errorf("the sender record is %s; it should be QUEUED or WAITING_PATH, waiting for the next attempt", o.State)
	}
	if o.RetryCount != 1 || o.NextAttempt.IsZero() || o.NextAttempt.After(o.Deadline) {
		t.Errorf("the record should show one retry answer and a next attempt before its deadline, got count %d, next %s",
			o.RetryCount, o.NextAttempt)
	}
	if !o.Deadline.After(time.Now()) {
		t.Errorf("the deadline of the record changed or passed: %s", o.Deadline)
	}
	// What the receiver itself answers while it cannot write.
	ans := b.acceptInbound("a", envelope.Wrapper{Attempt: 99, SentAt: ids.Now(), Envelope: o.Envelope}, pathPushedByPeer)
	if !answerIsRetryable(ans) {
		t.Errorf("the receiver answered %q (%s) for a write failure; it must be a retryable answer, not a terminal one",
			ans.Status, ans.Reason)
	}
	if rows := inboxFrom(b, "a", false); len(rows) != 0 {
		t.Errorf("the receiver holds %d record(s) although nothing could be written", len(rows))
	}

	// Writes work again; time passes; nobody does anything.
	restore()
	advanceRetry(a, pr.pb)
	eligible := false
	for _, r := range a.pendingFor("b", false) {
		if r.MsgID == id {
			eligible = true
		}
	}
	if !eligible {
		t.Errorf("once its retry time has come the message is not selected for an exchange, so it will never be retried")
	}
	if !a.syncDue(pr.pb, time.Now()) {
		t.Errorf("the sender's scheduler does not want a sync although a message is waiting")
	}
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("the retry sync failed: %v", err)
	}
	if o, _ = a.st.GetOut(id); o.State != envelope.Accepted {
		t.Errorf("after the receiver recovered the sender record is %s, want ACCEPTED", o.State)
	}
	rows := inboxFrom(b, "a", false)
	if len(rows) != 1 || string(rows[0].Plaintext) != text || rows[0].State != envelope.RxAvailable {
		t.Fatalf("the receiver should hold exactly one AVAILABLE record with the text, got %d row(s)", len(rows))
	}

	// The agent finishes the work; the outcome flows back as receipts.
	completeMsg(t, b, id, "done")
	for round := 0; round < 4; round++ {
		advanceRetry(a, pr.pb)
		if err := a.syncOnce(ctx, pr.pb); err != nil {
			t.Fatalf("sync %d after completion failed: %v", round+1, err)
		}
		if o, _ = a.st.GetOut(id); o.State == envelope.Done {
			break
		}
	}
	if o.State != envelope.Done {
		t.Errorf("the sender record is %s after completion, want DONE", o.State)
	}
	if rows = inboxFrom(b, "a", false); len(rows) != 1 {
		t.Errorf("the receiver ended with %d records for the message, want exactly 1", len(rows))
	}
}

// A receipt whose effect on the sender's outbox cannot be committed must not
// be answered as accepted, and must not leave a record claiming it was. When
// writes work again the retried receipt lands and the outbox row shows it,
// once.
//
// Expected to fail on the current code at:
//   - sync.go:326-327, the receipt is applied and then answered "accepted"
//     whatever applyReceipt did, and applyReceipt (sync.go:508-510) only logs
//     a write failure;
//   - sync.go:329, the receipt's inbox row, which is the dedupe record, is
//     committed with its error ignored and says "accepted", so a redelivery
//     would be answered from it without applying the receipt (sync.go:290-294).
//
// The test then sees the sender row never reach DONE.
func TestStoreFailureReceiptIsNotAckedUntilDurable(t *testing.T) {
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

	// The sender's outbox cannot be written while B's receipts arrive.
	restore := obstruct(t, filepath.Join(a.dataDir, "state", "outbox"))
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Logf("sync with the broken outbox returned: %v", err)
	}
	a.mu.Lock()
	acks := append([]store.Answer(nil), pr.pb.pendingAcks...)
	a.mu.Unlock()
	for _, ack := range acks {
		if ack.Status == "accepted" {
			t.Errorf("receipt %s was acknowledged as accepted although its effect on the outbox is not durable", ack.MsgID)
		}
	}
	for _, r := range inboxFrom(a, "b", true) {
		if r.Answer.Status == "accepted" {
			t.Errorf("the dedupe row for receipt %s says accepted, so a redelivery would be swallowed without effect", r.MsgID)
		}
	}
	if o, _ := a.st.GetOut(id); o.State == envelope.Done || o.State == envelope.Processed {
		t.Errorf("the sender row moved to %s although the write failed", o.State)
	}

	// Writes work again; the receipts must arrive again and take effect.
	restore()
	var o *store.OutRecord
	for round := 0; round < 5; round++ {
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
	if o.State != envelope.Done {
		t.Fatalf("after recovery the sender row is %s, want DONE; the receipts were lost", o.State)
	}
	if o.Outcome != "done" {
		t.Errorf("the sender row outcome is %q, want done", o.Outcome)
	}
	seen := map[string]int{}
	for _, s := range o.ReceiptStages {
		seen[s]++
	}
	for stage, count := range seen {
		if count != 1 {
			t.Errorf("receipt stage %q is recorded %d times on the sender row, want once", stage, count)
		}
	}
	if len(o.Receipts) != len(o.ReceiptStages) {
		t.Errorf("the sender row has %d receipts but %d stages", len(o.Receipts), len(o.ReceiptStages))
	}
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Errorf("the receiver holds %d records for the message, want exactly 1", len(rows))
	}
}

// tamperedEnvelope returns a wrapper whose signature no longer matches.
func tamperedEnvelope(t *testing.T, from *reachNode) envelope.Wrapper {
	t.Helper()
	_, raw, err := from.makeEnvelope("b", envelope.KindText, []byte("tampered"), "text/plain",
		envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["payload_hash"] = "sha256:" + strings.Repeat("0", 64)
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: tampered}
}

// A genuinely bad envelope is rejected for good, with a store that works and
// with one that does not: a broken signature is the sender's fault, and no
// amount of waiting changes it, so the fix must not turn it into a retry.
//
// Expected to PASS on the current code (sync.go:307-318 answers "rejected" /
// bad_signature) and must keep passing.
func TestStoreFailureBadEnvelopeStaysRejected(t *testing.T) {
	pr := newSyncPair(t)
	check := func(label string, w envelope.Wrapper) {
		t.Helper()
		ans := pr.b.acceptInbound("a", w, pathPushedByPeer)
		if ans.Status != "rejected" || ans.Reason != "bad_signature" {
			t.Errorf("%s: a tampered envelope was answered %q / %q, want rejected / bad_signature", label, ans.Status, ans.Reason)
		}
		if answerIsRetryable(ans) {
			t.Errorf("%s: a tampered envelope was answered with a retryable result", label)
		}
	}
	check("healthy store", tamperedEnvelope(t, pr.a))
	obstruct(t, filepath.Join(pr.b.dataDir, "state", "inbox", "a"))
	check("failing store", tamperedEnvelope(t, pr.a))
}
