package daemon

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// Simulate a peer that can originate protected traffic. Use the ordinary
// encryption fixture and re-sign after changing the kind outside the daemon.
func protectedOffer(t *testing.T, from, to *reachNode) (*envelope.Envelope, envelope.Wrapper) {
	t.Helper()
	e, _, err := from.makeEnvelope(to.cfg.NodeID, envelope.KindText, []byte("{}"),
		"application/vnd.a2a.delegation.v1+json", envOpts{FromAgent: "operator", ToAgent: "worker",
			IdempotencyKey: ids.UUIDv7(), Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	e.Kind = envelope.KindProtected
	raw, err := envelope.Sign(e, from.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.ValidateProtectedOuter(raw); err != nil {
		t.Fatal(err)
	}
	return e, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}
}

func TestProtectedSyncRefusal(t *testing.T) {
	// Use the in-memory signed HTTP transport for both directions of sync.
	a, _, h := relayPeers(t, false)
	p, _ := a.peer("h")
	check := func(from, to *reachNode, e *envelope.Envelope, ans store.Answer) {
		t.Helper()
		if ans.MsgID != e.MsgID || ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" {
			t.Fatalf("unexpected answer: %+v", ans)
		}
		if len(ans.Receipt) != 0 {
			rc, err := from.verifyAnswerReceipt(e.To, ans)
			if err != nil || rc.Stage != envelope.StageRejected || rc.Detail != ans.Reason {
				t.Fatalf("expected only rejection evidence: %+v, %v", rc, err)
			}
		}
		if _, ok := to.st.GetIn(e.From, e.MsgID); ok || agentVisible(t, to) != 0 || len(to.st.ListOut(nil)) != 0 {
			t.Fatal("protected offer left inbox or outbox state")
		}
		if _, ok := claimOf(to, e.From, e.IdempotencyKey); ok {
			t.Fatal("protected offer claimed its idempotency key")
		}
	}

	e, w := protectedOffer(t, a, h)
	p.client.Transport = relayTransport(h.admit(h.handleSync))
	body, err := json.Marshal(exchange.Request{From: "a", To: "h", RosterSeq: a.rs.Seq(), Envelopes: []envelope.Wrapper{w, w}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.call(t.Context(), p, http.MethodPost, "/v1/sync", body)
	if err != nil {
		t.Fatal(err)
	}
	var resp exchange.Response
	if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Results) != 2 || len(resp.Envelopes) != 0 {
		t.Fatalf("unexpected sync response: %+v, %v", resp, err)
	}
	for _, ans := range resp.Results {
		check(a, h, e, ans)
	}

	e, w = protectedOffer(t, h, a)
	p.client.Transport = relayTransport(h.admit(func(rw http.ResponseWriter, r *http.Request, peerID string, _ []byte, f *auth.Fields) {
		h.writeSigned(rw, r, peerID, f.Nonce, exchange.Response{From: "h", To: "a", RosterSeq: h.rs.Seq(), Envelopes: []envelope.Wrapper{w}})
	}))
	if err := a.syncOnce(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if len(p.pendingAcks) != 1 {
		t.Fatalf("got %d pending answers", len(p.pendingAcks))
	}
	check(h, a, e, p.pendingAcks[0])
}

func TestProtectedBeforeDedupeAndSignature(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	_, id := queueText(t, a, "b", "ordinary")
	w := wrapFor(t, a, id)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	e, protected := protectedOffer(t, a, b)
	e.MsgID, e.Sig = id, "invalid"
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	protected.Envelope = raw
	if v := b.validateInbound("a", e, raw); v.reason != "protected_not_enabled" || v.kind != string(e.Kind) {
		t.Fatalf("wrong verdict: %+v", v)
	}
	if ans := b.acceptInbound("a", protected, pathPushedByPeer); ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" {
		t.Fatal(ans)
	}
	if row, ok := b.st.GetIn("a", id); !ok || row.Kind != envelope.KindText || row.AttemptsSeen != 1 || row.Answer.Status != store.AnswerAccepted {
		t.Fatal("protected offer reused or replaced an ordinary acceptance")
	}
	e.Kind = "delegation.future"
	if v := b.validateInbound("a", e, raw); v.reason != "unknown_kind" || v.kind != string(e.Kind) {
		t.Fatalf("unknown kind verdict changed: %+v", v)
	}
}

func TestProtectedSendAndBroadcast(t *testing.T) {
	a, _, _, _ := receiptNodes(t)
	for _, body := range []string{
		`{"to":"b","kind":"delegation.protected","text":"work"}`,
		`{"to":"*","broadcast":true,"kind":"delegation.protected","text":"work"}`,
	} {
		_, err := postSend(t, a, body)
		var le *localapi.Error
		if !errors.As(err, &le) || le.Code != localapi.CodeBadRequest ||
			!strings.Contains(le.Message, "delegation.protected") || !strings.Contains(le.Message, "not enabled") {
			t.Fatalf("send %s: %v", body, err)
		}
	}
	if err := a.enqueueNodeMessage("b", envelope.KindProtected, []byte("{}")); !errors.Is(err, envelope.ErrProtectedNotEnabled) {
		t.Fatalf("node-originated send: %v", err)
	}
	if len(a.st.ListOut(nil)) != 0 {
		t.Fatal("protected send queued mail")
	}
}

func TestProtectedRelayAndStoredMail(t *testing.T) {
	a, b, h := relayPeers(t, false)
	e, w := protectedOffer(t, a, b)
	if err := a.depositOne(t.Context(), w.Envelope); !errors.Is(err, envelope.ErrProtectedNotEnabled) {
		t.Fatalf("sender deposit: %v", err)
	}
	if code, msg := depositAs(h.Node, "a", w.Envelope); code != http.StatusBadRequest || strings.TrimSpace(msg) != "protected_not_enabled" {
		t.Fatalf("remote deposit: HTTP %d %s", code, msg)
	}
	if rows, err := h.hub.List("b", time.Now()); err != nil || len(rows) != 0 {
		t.Fatalf("protected deposit left %d rows: %v", len(rows), err)
	}

	// Seed a copy directly to exercise both listing formats independently of deposit.
	if err := h.hub.Put(w.Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	p, _ := b.peer("h")
	for _, body := range []string{"{}", `{"limit":1}`} {
		raw := hubRequest(t, p.client, b, "fetch", body, http.StatusOK)
		var page struct {
			Entries []string `json:"envelopes_b64"`
		}
		if err := json.Unmarshal(raw, &page); err != nil || len(page.Entries) != 0 {
			t.Fatalf("protected mail returned by fetch: %s, %v", raw, err)
		}
	}
	if refs := b.acceptHubPage([]json.RawMessage{w.Envelope}); len(refs) != 0 || len(b.st.ListIn(nil))+len(b.st.ListOut(nil)) != 0 {
		t.Fatal("hub pickup acknowledged or committed a protected envelope")
	}
	if a.queueReceiptDurable("b", e.MsgID, w.Envelope) || len(a.st.ListOut(nil)) != 0 {
		t.Fatal("protected envelope queued as a receipt")
	}
	o := &store.OutRecord{MsgID: e.MsgID, Kind: e.Kind, Peer: "b", Deadline: time.Now().Add(time.Hour),
		Envelope: w.Envelope, State: envelope.Queued}
	if err := a.st.PutOut(o); err != nil {
		t.Fatal(err)
	}
	rows := []*store.OutRecord{o}
	if len(a.pendingFor("b", false)) != 0 || len(wrapForSend(rows)) != 0 || len(a.markAttempt(rows, pathPulledByPeer)) != 0 {
		t.Fatal("stored protected envelope offered on sync")
	}
	// The bytes themselves must not be forwarded under a receipt label.
	o.Kind = envelope.KindReceipt
	if len(wrapForSend(rows)) != 0 {
		t.Fatal("protected bytes escaped under a receipt label")
	}
}

func TestProtectedStoredInbox(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	e, w := protectedOffer(t, a, b)
	r := &store.InRecord{From: e.From, MsgID: e.MsgID, Kind: e.Kind, Envelope: w.Envelope,
		State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour),
		Answer: store.Answer{MsgID: e.MsgID, Status: store.AnswerAccepted}}
	if err := b.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
		t.Fatal(err)
	}
	if agentVisible(t, b) != 0 {
		t.Fatal("stored protected mail was visible to agents")
	}
	if _, err := resolveInbox(b.st.FindInAll(e.MsgID), e.MsgID, "operator"); err == nil {
		t.Fatal("stored protected mail could be claimed")
	}
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || ans.Reason != "protected_not_enabled" {
		t.Fatal("returned a cached acceptance for protected mail")
	}
}
