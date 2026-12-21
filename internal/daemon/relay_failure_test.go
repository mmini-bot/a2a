package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func localMailbox(t *testing.T, n *reachNode) *hub.Mailbox {
	t.Helper()
	mb, err := hub.Open(filepath.Join(n.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	n.cfg.Relay = config.RelayConfig{Enabled: true, Hub: n.cfg.NodeID}
	n.hub = mb
	return mb
}

func TestRelayDepositAdmissionParity(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	localMailbox(t, a)
	localMailbox(t, b)
	_, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("inline"), "text/plain", envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// Stage 2 defers files, attachments and the sensitive-data protocol
	// (SPEC 7). It doesn't require a text-only route or a listening recipient.
	for _, tc := range []struct {
		name string
		edit func(*envelope.Envelope)
	}{
		{"signature", nil},
		{"other sender", func(e *envelope.Envelope) { e.From = "b" }},
		{"self", func(e *envelope.Envelope) { e.To = "a" }},
		{"unknown recipient", func(e *envelope.Envelope) { e.To = "removed" }},
		{"file", func(e *envelope.Envelope) { e.Kind = envelope.KindFile }},
		{"reference", func(e *envelope.Envelope) {
			e.PayloadRefs = []envelope.BlobRef{{Hash: envelope.PayloadHash([]byte("x")), Size: 1}}
		}},
		{"access", func(e *envelope.Envelope) { e.Kind = envelope.KindAccessRequest }},
		{"unknown kind", func(e *envelope.Envelope) { e.Kind = "unknown" }},
		{"unsealed", func(e *envelope.Envelope) { e.Payload.Enc = "" }},
		{"missing key id", func(e *envelope.Envelope) { e.Payload.RcptKey = "" }},
		{"over inline limit", func(e *envelope.Envelope) { e.Payload.Size = envelope.MaxInlinePayload + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := envelope.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			e.MsgID = ids.UUIDv7()
			var bad json.RawMessage
			if tc.edit == nil {
				bad, err = json.Marshal(e) // changed ID with the old signature
			} else {
				tc.edit(e)
				bad, err = envelope.Sign(e, a.keys.Sign)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := a.depositOne(context.Background(), bad); err == nil {
				t.Error("local hub accepted invalid deposit")
			}
			if code, body := depositAs(b.Node, "a", bad); code != http.StatusBadRequest && code != http.StatusForbidden {
				t.Errorf("remote admission returned %d %s", code, body)
			}
			for _, n := range []*reachNode{a, b} {
				if got, err := n.hub.List(e.To, time.Now()); err != nil || len(got) != 0 {
					t.Errorf("hub %s stored invalid deposit: %d, %v", n.cfg.NodeID, len(got), err)
				}
			}
		})
	}
	if err := a.depositOne(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if code, body := depositAs(b.Node, "a", raw); code != http.StatusOK {
		t.Fatalf("remote: %d %s", code, body)
	}
	for _, n := range []*reachNode{a, b} {
		got, err := n.hub.List("b", time.Now())
		if err != nil || len(got) != 1 || !bytes.Equal(got[0], raw) {
			t.Fatalf("hub %s: valid bytes not preserved: %v", n.cfg.NodeID, err)
		}
	}
}

type relayTransport http.HandlerFunc

func (h relayTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func TestRelayCustodyRequiresMatchingSignedID(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	h := newReachNodeWith(t, "h", rs.pub, false)
	rs.publish([]roster.Node{a.pub, b.pub, withListen(h.pub, "https://hub.example")}, a, h)
	a.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
	id := sendText(t, a, "b", "custody")
	p, _ := a.peer("h")
	stored := ids.UUIDv7()
	p.pin = h.pub.TLSSPKI
	p.client = &http.Client{Transport: relayTransport(h.admit(func(w http.ResponseWriter, r *http.Request, peer string, _ []byte, f *auth.Fields) {
		h.writeSigned(w, r, peer, f.Nonce, map[string]string{"stored": stored})
	}))}
	a.hubDepositWaiting(context.Background())
	row, _ := a.st.GetOut(id)
	if !row.HubDeposited.IsZero() || row.HubNext.IsZero() || row.State != envelope.WaitingPath {
		t.Fatalf("wrong signed ID: custody %v, retry %v, state %s", row.HubDeposited, row.HubNext, row.State)
	}
	stored = id
	if err := a.st.UpdateOut(id, func(o *store.OutRecord) error { o.HubNext = time.Time{}; return nil }); err != nil {
		t.Fatal(err)
	}
	a.hubDepositWaiting(context.Background())
	row, _ = a.st.GetOut(id)
	if row.HubDeposited.IsZero() || !row.HubNext.IsZero() || row.State != envelope.WaitingPath {
		t.Fatalf("matching signed ID: custody %v, retry %v, state %s", row.HubDeposited, row.HubNext, row.State)
	}
}

func TestRelayPickupWaitsForReceiptCreation(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	// The sender can sign, but its advertised key cannot seal the reply.
	broken := a.pub
	broken.EncKey = "x25519:" + strings.Repeat("0", 64)
	rs.publish([]roster.Node{broken, b.pub}, a, b)
	mb := localMailbox(t, b)
	_, id := queueText(t, a, "b", "retry me")
	o, _ := a.st.GetOut(id)
	if err := mb.Put(o.Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 1 || !bytes.Equal(got[0], o.Envelope) {
		t.Fatalf("lost original on failed acceptance receipt: %d, %v", len(got), err)
	}
	if _, ok := b.st.FindIn(id); ok || totalReceipts(b) != 0 {
		t.Fatal("failed acceptance committed a result")
	}
	rs.publish([]roster.Node{a.pub, b.pub}, b)
	b.hubPull(context.Background())
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 0 || receiptRowsFor(b, id) != 1 {
		t.Fatalf("recovery: %d left, %v, %d receipts", len(got), err, receiptRowsFor(b, id))
	}
}

func TestRelayPickupWaitsForDurableDuplicate(t *testing.T) {
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		t.Skip("directory sync failure injection requires directory sync support")
	}
	a, b, _, _ := receiptNodes(t)
	mb := localMailbox(t, b)
	_, id := queueText(t, a, "b", "durability")
	o, _ := a.st.GetOut(id)
	if err := mb.Put(o.Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(b.dataDir, "state", "outbox"), errors.New("outbox sync"))
	b.hubPull(context.Background())
	b.hubPull(context.Background())
	restore()
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("undurable pickup: %d left, %v", len(got), err)
	}
	in, ok := b.st.FindIn(id)
	if !ok || in.AttemptsSeen != 2 || len(in.Answer.Receipt) == 0 {
		t.Fatal("expected two pickups and one cached acceptance")
	}
	// A durable copy under that ID with different bytes is not the answer.
	rc, err := envelope.Parse(in.Answer.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	other := resignReceipt(t, in.Answer.Receipt, b.keys.Sign, func(e *envelope.Envelope) { e.CreatedAt = ids.Format(time.Now().Add(-time.Hour)) })
	if err := b.st.UpdateOut(rc.MsgID, func(o *store.OutRecord) error { o.Envelope = other; return nil }); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 1 {
		t.Fatalf("conflicting receipt: %d left, %v", len(got), err)
	}
	if err := b.st.UpdateOut(rc.MsgID, func(o *store.OutRecord) error { o.Envelope = in.Answer.Receipt; return nil }); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	rows := b.st.ListOut(nil)
	if got, err := mb.List("b", time.Now()); err != nil || len(got) != 0 || len(rows) != 1 || !bytes.Equal(rows[0].Envelope, in.Answer.Receipt) {
		t.Fatalf("recovery: %d left, %v, %d rows", len(got), err, len(rows))
	}
}

func TestRelayOwedStagesSurviveRestartAndOfflineSender(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	mb := localMailbox(t, b)
	now := time.Now()
	deadline := now.Add(72 * time.Hour)
	e, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("work"), "text/plain", envOpts{Deadline: deadline})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.st.PutOut(&store.OutRecord{MsgID: e.MsgID, Peer: "b", Kind: e.Kind,
		State: envelope.WaitingPath, Deadline: deadline, Envelope: raw}); err != nil {
		t.Fatal(err)
	}
	if err := mb.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "outbox"))
	completeMsg(t, b, e.MsgID, "done")
	restore()
	b.st, err = store.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	in, ok := b.st.FindIn(e.MsgID)
	if !ok || len(in.PendingReceipt) == 0 || len(in.PendingOutcome) == 0 {
		t.Fatal("restart lost a pending stage")
	}
	b.flushReceipts()
	b.flushReceipts()
	if in, ok := b.st.FindIn(e.MsgID); !ok || len(in.PendingReceipt)+len(in.PendingOutcome) != 0 {
		t.Fatal("confirmed stages still pending")
	}
	b.hubDepositWaiting(context.Background())
	// Exercise the mailbox's real expiry checks without sleeping a day.
	got, err := mb.List("a", now.Add(48*time.Hour))
	if err != nil || len(got) != 3 {
		t.Fatalf("after 48h: %d receipts, %v (outbox %d)", len(got), err, receiptRowsFor(b, e.MsgID))
	}
	key, err := a.signKey("b")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, raw := range got {
		_, rc, err := envelope.VerifyReceipt(raw, key, "b", "a", a.keys.Enc)
		if err != nil || rc.For != e.MsgID {
			t.Fatalf("invalid receipt: %v, %v", rc, err)
		}
		seen[rc.Stage]++
		if ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathHub); ans.Status != store.AnswerAccepted {
			t.Fatalf("sender refused %s: %+v", rc.Stage, ans)
		}
	}
	if o, _ := a.st.GetOut(e.MsgID); o.State != envelope.Done || len(o.Receipts) != 3 {
		t.Fatalf("sender state %s with %d receipts", o.State, len(o.Receipts))
	}
	for _, stage := range []string{envelope.StageAccepted, envelope.StageProcessed, envelope.StageOutcome} {
		if seen[stage] != 1 {
			t.Fatalf("returned stages: %v", seen)
		}
	}
}

func TestReceiptPromotionRequiresDurableMatchingBytes(t *testing.T) {
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		t.Skip("directory sync failure injection requires directory sync support")
	}
	a, b, _, _ := receiptNodes(t)
	_, id := queueText(t, a, "b", "work")
	o, _ := a.st.GetOut(id)
	if ans := b.acceptInbound("a", envelope.Wrapper{Envelope: o.Envelope}, pathPushedByPeer); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	row, _ := b.st.FindIn(id)
	restore := fsutil.InjectDirSyncFailure(filepath.Join(b.dataDir, "state", "outbox"), errors.New("outbox sync"))
	err := b.take(row, "operator")
	b.flushReceipts()
	restore()
	if err != nil {
		t.Fatal(err)
	}
	row, _ = b.st.FindIn(id)
	if len(row.PendingReceipt) == 0 || receiptRowsFor(b, id) != 1 {
		t.Fatal("undurable processed receipt was forgotten")
	}
	other := resignReceipt(t, row.PendingReceipt, b.keys.Sign, func(e *envelope.Envelope) { e.CreatedAt = "different" })
	if b.queueReceiptDurable("a", id, envelope.StageProcessed, other) {
		t.Fatal("ordinary promotion confirmed conflicting receipt bytes")
	}
	b.flushReceipts()
	after, _ := b.st.FindIn(id)
	rows := b.st.ListOut(nil)
	if len(after.PendingReceipt) != 0 || len(rows) != 1 || !bytes.Equal(rows[0].Envelope, row.PendingReceipt) {
		t.Fatal("promotion did not recover the exact pending receipt")
	}
}

func TestRelayDuplicateOutcomeSurvivesFailedPromotion(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	mb := localMailbox(t, b)
	first := mintOutbound(t, a, "b", "work", "same-key")
	if ans := b.acceptInbound("a", wrapFor(t, a, first), pathPushedByPeer); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	duplicate := mintOutbound(t, a, "b", "work", "same-key")
	if err := mb.Put(wrapFor(t, a, duplicate).Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "outbox"))
	b.hubPull(context.Background())
	restore()
	in, ok := b.st.FindIn(duplicate)
	if !ok || in.DuplicateOf != first || len(in.PendingOutcome) == 0 {
		t.Fatal("duplicate did not retain its signed outcome")
	}
	b.hubPull(context.Background())
	left, err := mb.List("b", time.Now())
	if err != nil || len(left) != 0 || receiptRowsFor(b, duplicate) != 2 {
		t.Fatalf("after retry: %d left, %v, %d receipts", len(left), err, receiptRowsFor(b, duplicate))
	}
}
