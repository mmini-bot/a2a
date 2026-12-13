package daemon

// Item 2 of batch eight: key ids for queued ciphertext (round one, finding 20).
//
// Was: a queued envelope is sealed to the receiver's encryption key as it
// stood when the message was sealed, and the payload names that key
// (payload.rcpt_key) - but nothing on the receiving side ever looked at the
// name. Decryption was tried with the current key, and a key that had rotated
// in the meantime made the message "payload_decrypt_failed": a rejection, with
// nothing on the receiver saying which key was missing, and a sender that had
// no way to tell a rotation from a corrupt payload.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// queueText builds and queues one signed text envelope from a to b, as a2a
// send would, and returns its message id.
func queueText(t *testing.T, a *reachNode, to string, text string) (*envelope.Envelope, string) {
	t.Helper()
	e, raw, err := a.makeEnvelope(to, envelope.KindText, []byte(text), "text/plain",
		envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: to, Kind: e.Kind, CreatedAt: e.CreatedAt,
		Deadline: time.Now().Add(time.Hour), PayloadHash: e.PayloadHash, Envelope: raw}
	o.SetState(envelope.Queued, "queued by the test")
	if err := a.st.PutOut(o); err != nil {
		t.Fatal(err)
	}
	return e, e.MsgID
}

// rotateEncKey gives n a new encryption key, retains the old one in its key
// history, and publishes a roster that names the new key. This is the state a
// rotation leaves behind: queued ciphertext still names the old key.
func rotateEncKey(t *testing.T, rs *rosterSigner, n *reachNode, others ...*reachNode) *ecdh.PrivateKey {
	t.Helper()
	old := n.keys.Enc
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(n.dataDir, fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Retain(old, time.Now()); err != nil {
		t.Fatal(err)
	}
	n.enc = h
	n.keys.Enc = fresh

	nodes := []roster.Node{withListen(a2aPub(n), "https://"+n.listen)}
	for _, o := range others {
		nodes = append(nodes, withListen(a2aPub(o), "https://"+o.listen))
	}
	raw, err := roster.SignV1(&roster.Roster{Nodes: nodes}, rs.sk, rs.prev, nil)
	if err != nil {
		t.Fatal(err)
	}
	rs.prev = raw
	for _, node := range append([]*reachNode{n}, others...) {
		if ok, err := node.rs.Install(raw, nil); err != nil || !ok {
			t.Fatalf("%s: roster install after rotation: ok=%v err=%v", node.cfg.NodeID, ok, err)
		}
	}
	return fresh
}

// a2aPub is a node's current public identity as a roster entry.
func a2aPub(n *reachNode) roster.Node {
	p := n.keys.Public()
	return roster.Node{ID: p.ID, SignKey: p.SignKey, EncKey: p.EncKey, TLSSPKI: p.TLSSPKI}
}

// A message queued under key A is accepted and readable after the receiver
// rotates to key B: the ciphertext names A, and A is still in the retained key
// history.
func TestQueuedCiphertextOpensAfterTheReceiverRotatesItsKey(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a2aPub(a), "https://"+a.listen),
		withListen(a2aPub(b), "https://"+b.listen),
	}, a, b)

	// Sealed to b's key A, and queued, before any rotation.
	e, _ := queueText(t, a, "b", "sealed before the rotation")
	keyA := e.Payload.RcptKey
	if keyA == "" {
		t.Fatalf("the queued payload carries no key id")
	}

	rotateEncKey(t, rs, b, a)
	if b.enc.CurrentID() == keyA {
		t.Fatalf("the test did not actually rotate b's encryption key")
	}
	if _, _, ok := b.enc.Resolve(keyA); !ok {
		t.Fatalf("the old key %s is not retained after the rotation", keyA)
	}

	p, ok := a.peer("b")
	if !ok {
		t.Fatalf("a has no peer b")
	}
	if err := a.syncOnce(context.Background(), p); err != nil {
		t.Fatalf("sync after the rotation: %v", err)
	}
	var rec *store.InRecord
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		rec, _ = tx.Get("a", e.MsgID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rec == nil {
		t.Fatalf("the message sealed to the old key was not accepted after the rotation")
	}
	if rec.Rejected || rec.Answer.Status != store.AnswerAccepted {
		t.Fatalf("message sealed to key %s was answered %q (%s) after the rotation, want accepted",
			keyA, rec.Answer.Status, rec.Answer.Reason)
	}
	if got := string(rec.Plaintext); got != "sealed before the rotation" {
		t.Fatalf("plaintext is %q", got)
	}
	if got := rec.Envelope; !strings.Contains(string(got), keyA) {
		t.Fatalf("the stored envelope no longer names key %s", keyA)
	}
}

// A payload whose key id this node cannot resolve - a key it never had, or one
// whose retention ended - is handed back to the sender as undeliverable, named
// in the audit, and never silently dropped: the sender's row ends
// FAILED_UNDELIVERED with the key id in the reason, not REJECTED and not lost.
func TestCiphertextWhoseKeyIsGoneIsReturnedAndAudited(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	rs.publish([]roster.Node{
		withListen(a2aPub(a), "https://"+a.listen),
		withListen(a2aPub(b), "https://"+b.listen),
	}, a, b)

	// Seal to a key b has never held: the same position as a payload whose key
	// outlived its retention window.
	gone, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("sealed to a key that is gone")
	p, err := envelope.Seal(plain, "text/plain", gone.PublicKey(), enckeys.KeyID(gone.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	goneID := p.RcptKey
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: "0192f1a0-0003-7000-8000-000000000003", From: "a", To: "b", Kind: envelope.KindText,
		CreatedAt: ids.Format(time.Now()), Deadline: ids.Format(time.Now().Add(time.Hour)), RosterSeq: a.rs.Seq(),
		Payload: p, PayloadHash: envelope.PayloadHash(plain), KeyID: a.keys.KeyID(),
	}
	raw, err := envelope.Sign(e, a.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: "b", Kind: e.Kind, CreatedAt: e.CreatedAt,
		Deadline: time.Now().Add(time.Hour), PayloadHash: e.PayloadHash, Envelope: raw}
	o.SetState(envelope.Queued, "queued by the test")
	if err := a.st.PutOut(o); err != nil {
		t.Fatal(err)
	}

	peer, ok := a.peer("b")
	if !ok {
		t.Fatalf("a has no peer b")
	}
	if err := a.syncOnce(context.Background(), peer); err != nil {
		t.Fatalf("sync: %v", err)
	}

	out, ok := a.st.GetOut(e.MsgID)
	if !ok {
		t.Fatalf("the sender's outbox row is gone: the ciphertext was dropped instead of returned")
	}
	if out.State != envelope.FailedUndelivered {
		t.Fatalf("sender state is %s (%s), want FAILED_UNDELIVERED", out.State, out.Reason)
	}
	if !strings.Contains(out.Reason, goneID) {
		t.Fatalf("the sender's reason does not name the missing key %s: %q", goneID, out.Reason)
	}

	// The receiver's audit names the key, so an operator can tell which
	// rotation to look at.
	line := auditLineFor(t, b.dataDir, "undeliverable", e.MsgID)
	if line == "" {
		t.Fatalf("the receiver did not audit the undeliverable message")
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		t.Fatalf("audit line is not JSON: %v (%s)", err, line)
	}
	if ev["key_id"] != goneID {
		t.Fatalf("audit line names key_id %v, want %s", ev["key_id"], goneID)
	}
	if rec := inboxRow(t, b, "a", e.MsgID); rec == nil {
		t.Fatalf("the receiver kept no record of the undeliverable message")
	} else if rec.Answer.Status != store.AnswerUndeliverable {
		t.Fatalf("receiver answer is %q, want %q", rec.Answer.Status, store.AnswerUndeliverable)
	}
}

// A retained key past its retention window is dropped, and says so: from then
// on a ciphertext sealed to it is undeliverable, which is the honest answer.
func TestRetainedKeyIsDroppedAfterTheDedupWindow(t *testing.T) {
	dir := t.TempDir()
	cur, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := enckeys.Open(dir, cur)
	if err != nil {
		t.Fatal(err)
	}
	retired := time.Now().Add(-store.DedupWindow + time.Hour)
	if err := h.Retain(old, retired); err != nil {
		t.Fatal(err)
	}
	oldID := enckeys.KeyID(old.PublicKey())
	if _, _, ok := h.Resolve(oldID); !ok {
		t.Fatalf("the retained key did not resolve while inside its window")
	}
	if removed, err := h.Prune(retired.Add(store.DedupWindow - time.Hour)); err != nil || len(removed) != 0 {
		t.Fatalf("a key still inside its retention window was dropped: %v (%v)", removed, err)
	}
	if removed, err := h.Prune(retired.Add(store.DedupWindow + time.Minute)); err != nil || len(removed) != 1 || removed[0] != oldID {
		t.Fatalf("Prune removed %v (%v), want exactly %s", removed, err, oldID)
	}
	if _, _, ok := h.Resolve(oldID); ok {
		t.Fatalf("a key past its retention window still resolves")
	}
	// The files are gone, and a restart does not bring the key back.
	h2, err := enckeys.Open(dir, cur)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h2.Resolve(oldID); ok {
		t.Fatalf("a dropped key came back after a restart")
	}
}

// auditLineFor returns the audit line whose event is event and whose msg_id is
// msgID, or "".
func auditLineFor(t *testing.T, dataDir, event, msgID string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dataDir, "log", "audit.log"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.Contains(line, `"event":"`+event+`"`) || !strings.Contains(line, `"msg_id":"`+msgID+`"`) {
			continue
		}
		return line
	}
	return ""
}

func inboxRow(t *testing.T, n *reachNode, from, msgID string) *store.InRecord {
	t.Helper()
	var rec *store.InRecord
	if err := n.st.WithInbox(func(tx *store.InboxTx) error {
		rec, _ = tx.Get(from, msgID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return rec
}
