package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/roster"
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
	if a.queueReceiptDurable("b", e.MsgID, envelope.StageAccepted, w.Envelope) || len(a.st.ListOut(nil)) != 0 {
		t.Fatal("protected envelope queued as a receipt")
	}
	o := &store.OutRecord{MsgID: e.MsgID, Kind: e.Kind, Peer: "b", Deadline: time.Now().Add(time.Hour),
		Envelope: w.Envelope, State: envelope.Queued}
	if err := a.st.PutOut(o); err != nil {
		t.Fatal(err)
	}
	rows := []*store.OutRecord{o}
	if len(a.pendingFor("b", false)) != 0 || len(a.wrapForSend(rows)) != 0 || len(a.markAttempt(rows, pathPulledByPeer)) != 0 {
		t.Fatal("stored protected envelope offered on sync")
	}
	// The bytes themselves must not be forwarded under a receipt label.
	o.Kind = envelope.KindReceipt
	if len(a.wrapForSend(rows)) != 0 {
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

func fixtureEnvelope(from, to, id string, kind envelope.Kind) json.RawMessage {
	raw, _ := json.Marshal(envelope.Envelope{From: from, To: to, MsgID: id, Kind: kind})
	return raw
}

// Start with genuine accepted evidence, then corrupt only the stored kind or
// document. The cached receipt and the redelivered offer remain valid.
func TestStoredKindMismatch(t *testing.T) {
	for _, label := range []envelope.Kind{envelope.KindText, envelope.KindProtected} {
		t.Run(string(label), func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			key := ids.UUIDv7()
			id := mintOutbound(t, a, "b", "first", key)
			w := wrapFor(t, a, id)
			ans := b.acceptInbound("a", w, pathPull)
			if ans.Status != store.AnswerAccepted || len(ans.Receipt) == 0 {
				t.Fatal(ans)
			}
			raw := w.Envelope
			if label == envelope.KindText {
				e, _ := protectedOffer(t, a, b)
				e.MsgID = id
				var err error
				raw, err = envelope.Sign(e, a.keys.Sign)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error {
				r.Kind, r.Envelope = label, raw
				r.PendingReceipt, r.PendingOutcome = ans.Receipt, ans.Receipt
				r.FirstSeen = ids.Format(time.Now().Add(-72 * time.Hour))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			row, _ := b.st.GetIn("a", id)
			if opview.InboxFilter("", true, time.Now())(row) || len(opview.StaleRows([]*store.InRecord{row}, "", time.Hour, time.Now())) != 0 {
				t.Fatal("offline release")
			}
			if agentVisible(t, b) != 0 || len(b.staleInbox("")) != 0 {
				t.Fatal("listed unsafe row")
			}
			if _, err := b.inboxResult(row); err == nil {
				t.Fatal("returned unsafe row")
			}
			if _, err := resolveInbox([]*store.InRecord{row}, id, ""); err == nil {
				t.Fatal("resolved unsafe row")
			}
			req := httptest.NewRequest("POST", "/local/v1/ack", strings.NewReader(fmt.Sprintf(`{"msg_id":%q}`, id)))
			if _, err := b.apiAck(req); err == nil {
				t.Fatal("ack succeeded")
			}
			if got := b.acceptInbound("a", w, pathPull); got.Status != store.AnswerRejected || len(got.Receipt) != 0 {
				t.Fatalf("cached answer: %+v", got)
			}
			b.flushReceipts()
			got, _ := b.st.GetIn("a", id)
			if got.AttemptsSeen != 1 || got.State != envelope.RxAvailable || len(got.PendingReceipt) == 0 || len(got.PendingOutcome) == 0 || len(b.st.ListOut(nil)) != 0 {
				t.Fatal("unsafe row advanced or promoted a receipt")
			}
			// Even an independent legacy index entry must be checked against its owner.
			if err := b.st.WithInbox(func(tx *store.InboxTx) error {
				return tx.PutIdem(&store.IdemRecord{From: "a", Key: key, MsgID: id, At: time.Now(), Deadline: row.Deadline})
			}); err != nil {
				t.Fatal(err)
			}
			next := mintOutbound(t, a, "b", "next", key)
			if got := b.acceptInbound("a", wrapFor(t, a, next), pathPull); got.Status != store.AnswerAccepted {
				t.Fatal(got)
			}
			delivered, _ := b.st.GetIn("a", next)
			if delivered.DuplicateOf != "" || delivered.Claim == nil || agentVisible(t, b) != 1 {
				t.Fatal("unsafe claim suppressed normal delivery")
			}
			if err := a.st.UpdateOut(id, func(o *store.OutRecord) error { o.Kind, o.Envelope = label, raw; return nil }); err != nil {
				t.Fatal(err)
			}
			if err := a.applyAnswer("b", ans); err != nil {
				t.Fatal(err)
			}
			bad, _ := a.st.GetOut(id)
			if bad.State == envelope.Accepted || len(a.wrapForSend([]*store.OutRecord{bad})) != 0 || len(a.markAttempt([]*store.OutRecord{bad}, pathPull)) != 0 {
				t.Fatal("unsafe outbox row progressed")
			}
			if a.pendingCount("b", true) != 1 || a.dueCount("b", time.Now()) != 1 {
				t.Fatal("unsafe row counted")
			}
			if batch := a.pendingFor("b", true); len(batch) != 1 || batch[0].MsgID != next {
				t.Fatal("wrong batch")
			}
		})
	}
}

func TestStoredKindBatchAndRelay(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			a, _, h := relayPeers(t, false)
			for i := 0; i < exchange.FirstSyncMaxEnvelopes; i++ {
				id := fmt.Sprintf("000-%03d", i)
				label, kind := envelope.KindText, envelope.KindProtected
				if reverse {
					label, kind = kind, label
				}
				o := &store.OutRecord{MsgID: id, Peer: "b", Kind: label, Envelope: fixtureEnvelope("a", "b", id, kind), Deadline: time.Now().Add(time.Hour), State: envelope.WaitingPath}
				if err := a.st.PutOut(o); err != nil {
					t.Fatal(err)
				}
			}
			id := sendText(t, a, "b", "normal")
			if batch := a.pendingFor("b", true); len(batch) != 1 || batch[0].MsgID != id {
				t.Fatal("unsafe prefix displaced normal mail")
			}
			a.hubDepositWaiting(t.Context())
			if rows, err := h.hub.List("b", time.Now()); err != nil || len(rows) != 1 {
				t.Fatalf("relay delivered %d rows: %v", len(rows), err)
			}
			for _, o := range a.st.ListOut(nil) {
				if o.MsgID != id && (!o.HubNext.IsZero() || !o.HubDeposited.IsZero()) {
					t.Fatal("relay attempted unsafe row")
				}
			}
		})
	}
}

func TestStoredKindSweeper(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	expired := time.Now().Add(-time.Minute)
	for i, label := range []envelope.Kind{envelope.KindText, envelope.KindProtected, envelope.KindText} {
		id := fmt.Sprint(i)
		kind := envelope.KindText
		if i == 0 {
			kind = envelope.KindProtected
		}
		raw := fixtureEnvelope("a", "b", id, kind)
		if err := a.st.PutOut(&store.OutRecord{MsgID: id, Peer: "b", Kind: label, Envelope: raw, Deadline: expired, State: envelope.Queued}); err != nil {
			t.Fatal(err)
		}
		if err := b.st.WithInbox(func(tx *store.InboxTx) error {
			return tx.Put(&store.InRecord{MsgID: id, From: "a", Kind: label, Envelope: raw, Deadline: expired, State: envelope.RxAvailable})
		}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{}, 2)
	for _, n := range []*reachNode{a, b} {
		go func() { n.sweeper(ctx); done <- struct{}{} }()
	}
	defer func() { cancel(); <-done; <-done }()
	until := time.Now().Add(5 * time.Second)
	for {
		out, _ := a.st.GetOut("2")
		in, _ := b.st.GetIn("a", "2")
		if out.State == envelope.FailedUndelivered && in.State == envelope.RxExpired {
			break
		}
		if time.Now().After(until) {
			t.Fatal("normal deadlines did not advance")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, id := range []string{"0", "1"} {
		out, _ := a.st.GetOut(id)
		in, _ := b.st.GetIn("a", id)
		if out.State != envelope.Queued || in.State != envelope.RxAvailable || receiptRowsFor(b, id) != 0 {
			t.Fatal("unsafe row expired")
		}
	}
}

func TestStoredKindRequiresStrictDocument(t *testing.T) {
	for _, raw := range []string{"", "null", "{", `{"kind":"msg.text"}`,
		`{"from":"a","to":"b","msg_id":"m","kind":"delegation.protected","kind":"msg.text"}`,
		`{"from":"a","to":"b","msg_id":"m","kind":"msg.text","Kind":"msg.text"}`,
		`{"from":"a","to":"b","msg_id":"m","kind":"msg.task"}`} {
		if envelope.OrdinaryStored([]byte(raw), envelope.KindText) {
			t.Errorf("trusted %q", raw)
		}
	}
	for _, kind := range []envelope.Kind{envelope.KindText, envelope.KindAccessRequest, "future.kind"} {
		if !envelope.OrdinaryStored(fixtureEnvelope("a", "b", "m", kind), kind) {
			t.Errorf("could not classify %q", kind)
		}
	}
}

func TestWithheldStandaloneClaimAfterPurge(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	key := ids.UUIDv7()
	id := ids.UUIDv7()
	deadline := time.Now().Add(-48 * time.Hour)
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		if err := tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, envelope.KindProtected), Deadline: deadline}); err != nil {
			return err
		}
		return tx.PutIdem(&store.IdemRecord{From: "a", Key: key, MsgID: id, At: deadline, Deadline: deadline})
	}); err != nil {
		t.Fatal(err)
	}
	if b.st.Purge(time.Now()).Inbox != 1 {
		t.Fatal("owner not purged")
	}
	fresh, err := store.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.st = fresh
	if err := fresh.WithInbox(func(tx *store.InboxTx) error {
		if _, ok := tx.Idem("a", key); ok {
			return errors.New("standalone claim survived purge")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	next := mintOutbound(t, a, "b", "later", key)
	if ans := b.acceptInbound("a", wrapFor(t, a, next), pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	if r, ok := b.st.GetIn("a", next); !ok || r.DuplicateOf != "" || r.Claim == nil {
		t.Fatal("purged owner suppressed delivery")
	}
}

func TestStoredReceiptEvidence(t *testing.T) {
	a, b, _, agent := receiptNodes(t)
	id := mintOutbound(t, a, "b", "text", "")
	w := wrapFor(t, a, id)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	if err := a.st.UpdateOut(id, func(o *store.OutRecord) error { o.IsReceipt = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := a.applyAnswer("b", store.Answer{MsgID: id, Status: store.AnswerAccepted}); err != nil {
		t.Fatal(err)
	}
	if o, _ := a.st.GetOut(id); o.State == envelope.Accepted || ordinaryOut(o) {
		t.Fatal("receipt flag bypassed verification")
	}
	r, _ := b.st.GetIn("a", id)
	raw := r.Answer.Receipt
	if envelope.ParseOrdinaryStored(raw, envelope.KindReceipt) == nil {
		t.Fatal("valid receipt withheld")
	}
	e, rc, err := envelope.VerifyReceipt(raw, b.keys.Sign.Public().(ed25519.PublicKey), "b", "a", a.keys.Enc)
	if err != nil || e.InReplyTo != id || rc.For != id {
		t.Fatalf("receipt binding failed verification: %v", err)
	}
	signed := resignReceipt(t, raw, agent, func(e *envelope.Envelope) { e.FromAgent = "worker" })
	checkPositive := func(signed json.RawMessage) {
		t.Helper()
		if envelope.ParseOrdinaryStored(signed, envelope.KindReceipt) == nil {
			t.Fatal("receipt withheld")
		}
		if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error { r.Answer.Receipt = signed; return nil }); err != nil {
			t.Fatal(err)
		}
		if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted || !bytes.Equal(ans.Receipt, signed) {
			t.Fatal("receipt withheld on redelivery")
		}
		if !b.queueReceiptDurable("a", id, envelope.StageAccepted, signed) {
			t.Fatal("receipt not queued")
		}
		e, err := envelope.Parse(signed)
		if err != nil {
			t.Fatal(err)
		}
		row, ok := b.st.GetOut(e.MsgID)
		if !ok || !b.canSendStored(row) {
			t.Fatal("receipt withheld from selection")
		}
		if sent := b.markAttempt([]*store.OutRecord{row}, pathPulledByPeer); len(sent) != 1 || !bytes.Equal(sent[0].Envelope, signed) {
			t.Fatal("receipt not transmitted")
		}
	}
	if envelope.ParseOrdinaryStored(signed, envelope.KindReceipt) == nil || b.queueReceiptDurable("a", id, envelope.StageAccepted, signed) {
		t.Fatal("agent receipt trust boundary")
	}
	if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error { r.Answer.Receipt = signed; return nil }); err != nil {
		t.Fatal(err)
	}
	if ans := b.acceptInbound("a", w, pathPull); len(ans.Receipt) != 0 {
		t.Fatal("returned agent receipt")
	}
	for contentType, plain := range map[string][]byte{"text/plain": []byte("ok"), "application/octet-stream": nil} {
		_, valid, err := b.makeEnvelope("a", envelope.KindReceipt, plain, contentType, envOpts{InReplyTo: id, CorrelationID: envelope.StageAccepted, Deadline: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		checkPositive(valid)
	}
	for name, change := range map[string]func(*envelope.Envelope){
		"legacy receipt":        func(e *envelope.Envelope) { e.InReplyTo = "" },
		"invalid binding":       func(e *envelope.Envelope) { e.InReplyTo = "bad" },
		"version":               func(e *envelope.Envelope) { e.V = 0 },
		"empty hash":            func(e *envelope.Envelope) { e.PayloadHash = "" },
		"uppercase hash":        func(e *envelope.Envelope) { e.PayloadHash = "sha256:" + strings.Repeat("A", 64) },
		"short hash":            func(e *envelope.Envelope) { e.PayloadHash = e.PayloadHash[:70] },
		"missing payload":       func(e *envelope.Envelope) { e.Payload = nil },
		"stub":                  func(e *envelope.Envelope) { e.Payload = &envelope.Payload{CT: "x", ContentType: "application/json"} },
		"short ciphertext":      func(e *envelope.Envelope) { e.Payload.CT = "YQ==" },
		"invalid base64":        func(e *envelope.Envelope) { e.Payload.CT += "!" },
		"wrong enc":             func(e *envelope.Envelope) { e.Payload.Enc = "wrong" },
		"missing recipient key": func(e *envelope.Envelope) { e.Payload.RcptKey = "" },
		"bad fingerprint":       func(e *envelope.Envelope) { e.Payload.RcptKey = "sha256:" + strings.Repeat("z", 32) },
		"negative size":         func(e *envelope.Envelope) { e.Payload.Size = -1 },
		"long content type":     func(e *envelope.Envelope) { e.Payload.ContentType = strings.Repeat("é", 128) },
		"missing key id":        func(e *envelope.Envelope) { e.KeyID = "" },
		"short signature":       func(e *envelope.Envelope) { e.Sig = "YQ==" },
		"created":               func(e *envelope.Envelope) { e.CreatedAt = "2026-01-01T00:00:00Z" },
		"deadline":              func(e *envelope.Envelope) { e.Deadline = "2026-01-01T00:00:00.000+00:00" },
		"message id":            func(e *envelope.Envelope) { e.MsgID = "r" },
		"sender":                func(e *envelope.Envelope) { e.From = "bad id" },
		"recipient":             func(e *envelope.Envelope) { e.To = "bad id" },
	} {
		t.Run(name, func(t *testing.T) {
			e, err := envelope.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			change(e)
			bad, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if envelope.ParseOrdinaryStored(bad, envelope.KindReceipt) != nil {
				t.Fatal("accepted malformed receipt")
			}
			if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error { r.Answer.Receipt = bad; return nil }); err != nil {
				t.Fatal(err)
			}
			if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || len(ans.Receipt) > 0 {
				t.Fatal("returned malformed receipt")
			}
		})
	}
}

func TestStoredQueueAndPartialOwnership(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	now := time.Now()
	for _, kind := range []envelope.Kind{envelope.KindText, envelope.KindProtected} {
		id := string(kind)
		r := &store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, kind), State: envelope.RxBlobWaiting, Deadline: now.Add(time.Hour), FirstSeen: ids.Format(now)}
		if err := b.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
			t.Fatal(err)
		}
		if err := b.st.PutOut(&store.OutRecord{MsgID: id, Peer: "a", Kind: envelope.KindText, Envelope: fixtureEnvelope("b", "a", id, kind), State: envelope.Queued}); err != nil {
			t.Fatal(err)
		}
		if b.partialStillOwned(&blob.Partial{From: "a", MsgID: id}, now) != (kind == envelope.KindText) {
			t.Fatal("wrong partial owner", kind)
		}
	}
	q := b.queueObservability(now)
	if q["inbox_by_state"].(map[string]int)[string(envelope.RxBlobWaiting)] != 1 || q["outbox_by_state"].(map[string]int)[string(envelope.Queued)] != 1 || opview.Compute(b.st.ListIn(nil), time.Hour, now).Unacknowledged != 1 {
		t.Fatal("wrong queue counts", q)
	}
}

func TestCachedReceiptRouting(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{a.pub, b.pub, c.pub}, a, b, c)
	id := mintOutbound(t, a, "b", "text", "")
	w := wrapFor(t, a, id)
	for i := 0; i < 2; i++ {
		if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted || len(ans.Receipt) == 0 {
			t.Fatal(ans)
		}
	}
	for _, route := range []struct {
		from *reachNode
		to   string
	}{{b, "c"}, {c, "a"}} {
		raw, err := route.from.makeReceipt(route.to, id, envelope.StageAccepted, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error { r.Answer.Receipt = raw; return nil }); err != nil {
			t.Fatal(err)
		}
		if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || len(ans.Receipt) != 0 {
			t.Fatal("returned misrouted receipt")
		}
	}
}

func TestStoredReceiptRouting(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	id := ids.UUIDv7()
	raw, err := b.makeReceipt("a", id, envelope.StageAccepted, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if b.queueReceiptDurable("c", id, envelope.StageAccepted, raw) || a.queueReceiptDurable("a", id, envelope.StageAccepted, raw) || len(b.st.ListOut(nil))+len(a.st.ListOut(nil)) != 0 {
		t.Fatal("queued receipt with wrong route")
	}
	if !b.queueReceiptDurable("a", id, envelope.StageAccepted, raw) {
		t.Fatal("valid route withheld")
	}
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := b.st.GetOut(e.MsgID)
	if len(b.pendingFor("a", false)) != 1 {
		t.Fatal("valid receipt not selected")
	}
	checkWithheld := func(t *testing.T, n *reachNode, o *store.OutRecord) {
		t.Helper()
		rows := []*store.OutRecord{o}
		if len(n.pendingFor(o.Peer, false)) != 0 || len(n.wrapForSend(rows)) != 0 || len(n.markAttempt(rows, pathPulledByPeer)) != 0 {
			t.Fatal("misrouted receipt eligible for transmission")
		}
	}
	if err := a.st.PutOut(want); err != nil {
		t.Fatal(err)
	}
	checkWithheld(t, a, want)
	r := &store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText, Envelope: fixtureEnvelope("a", "b", id, envelope.KindText), PendingReceipt: raw}
	if err := b.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
		t.Fatal(err)
	}
	other, err := b.makeReceipt("a", id, envelope.StageAccepted, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error { o.Envelope = other; return nil }); err != nil {
		t.Fatal(err)
	}
	substituted, _ := b.st.GetOut(e.MsgID)
	checkWithheld(t, b, substituted)
	if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error { o.Envelope = raw; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"peer", "receipt_for"} {
		t.Run(field, func(t *testing.T) {
			if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error {
				o.Peer, o.ReceiptFor = want.Peer, want.ReceiptFor
				if field == "peer" {
					o.Peer = "c"
				} else {
					o.ReceiptFor = ids.UUIDv7()
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			bad, _ := b.st.GetOut(e.MsgID)
			checkWithheld(t, b, bad)
			if err := b.st.PutOutDurable(want); !errors.Is(err, store.ErrDuplicate) {
				t.Fatalf("got %v, want ErrDuplicate", err)
			}
			if b.flushOwed(r) {
				t.Fatal("confirmed mismatched receipt")
			}
			if got, ok := b.st.GetIn("a", id); !ok || len(got.PendingReceipt) == 0 {
				t.Fatal("lost obligation")
			}
		})
	}
	if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error { o.ReceiptFor = id; return nil }); err != nil {
		t.Fatal(err)
	}
	if !b.flushOwed(r) {
		t.Fatal("matching duplicate withheld")
	}
}

func TestStoredReceiptEditedBinding(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	id := mintOutbound(t, a, "b", "target", "")
	w := wrapFor(t, a, id)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	other := mintOutbound(t, a, "b", "other", "")
	raw := receiptBytes(t, b, other, envelope.StageAccepted, "", "")
	bad := bytes.Replace(raw, []byte(other), []byte(id), 1)
	e := envelope.ParseOrdinaryStored(bad, envelope.KindReceipt)
	if e == nil || e.InReplyTo != id {
		t.Fatal("expected structurally valid substitution")
	}
	if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error { r.Answer.Receipt = bad; return nil }); err != nil {
		t.Fatal(err)
	}
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || len(ans.Receipt) != 0 {
		t.Fatal(ans)
	}
	if b.queueReceiptDurable("a", id, envelope.StageAccepted, bad) || len(b.st.ListOut(nil)) != 0 {
		t.Fatal("queued edited receipt")
	}
	if !b.queueReceiptDurable("a", other, envelope.StageAccepted, raw) {
		t.Fatal("original receipt withheld")
	}
	if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error { o.ReceiptFor = id; o.Envelope = bad; return nil }); err != nil {
		t.Fatal(err)
	}
	b.flushReceipts()
	rows := b.st.ListOut(nil)
	if len(rows) != 1 || len(b.pendingFor("a", false))+len(b.wrapForSend(rows))+len(b.markAttempt(rows, pathPull)) != 0 {
		t.Fatal("edited receipt escaped")
	}
}

func TestLegacyReceiptRecovery(t *testing.T) {
	for _, mode := range []string{"pending outcome", "pending receipt outcome", "pending receipt outcome promoted", "modern processed", "processed", "expired", "promoted", "missing inbox", "both", "multiple", "cached", "changed owner", "missing claim", "accepted", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			id := mintOutbound(t, a, "b", "original", "")
			stage := envelope.StageOutcome
			switch mode {
			case "processed", "modern processed":
				stage = envelope.StageProcessed
			case "expired":
				stage = envelope.StageExpired
			case "cached", "accepted":
				stage = envelope.StageAccepted
			case "rejected":
				stage = envelope.StageRejected
			}
			owner := ids.UUIDv7()
			if mode == "changed owner" {
				if err := b.st.WithInbox(func(tx *store.InboxTx) error {
					return tx.PutIdem(&store.IdemRecord{From: "a", Key: "same", MsgID: owner, Outcome: "done", Detail: "later", At: time.Now()})
				}); err != nil {
					t.Fatal(err)
				}
			}
			plain, err := json.Marshal(envelope.Receipt{For: id, Stage: stage, Outcome: "done", Detail: "finished", At: ids.Now()})
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(time.Hour)
			e, legacy, err := b.makeEnvelope("a", envelope.KindReceipt, plain, "application/json", envOpts{Deadline: deadline})
			if err != nil {
				t.Fatal(err)
			}
			if mode != "missing inbox" {
				if ans := b.acceptInbound("a", wrapFor(t, a, id), pathPull); ans.Status != store.AnswerAccepted {
					t.Fatal(ans)
				}
				if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error {
					r.State, r.Outcome, r.OutcomeDetail = envelope.RxCompleted, "done", "finished"
					switch mode {
					case "cached":
						r.Answer.Receipt = legacy
					case "changed owner", "missing claim":
						r.DuplicateOf, r.IdempotencyKey, r.Outcome, r.OutcomeDetail = owner, "same", "", ""
						r.PendingOutcome = legacy
					case "pending outcome", "both":
						r.PendingOutcome = legacy
					case "pending receipt outcome", "pending receipt outcome promoted":
						r.PendingReceipt = legacy
					case "modern processed":
						r.PendingReceipt = receiptBytes(t, b, id, envelope.StageProcessed, "", "")
					case "expired":
						r.State, r.PendingReceipt = envelope.RxExpired, legacy
					case "accepted":
						r.State, r.PendingReceipt = envelope.RxAvailable, legacy
					case "rejected":
						r.State, r.PendingReceipt, r.Answer.Status = "", legacy, store.AnswerRejected
					case "processed":
						r.State = envelope.RxTaken
						r.PendingReceipt = legacy
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "cached" {
				w := wrapFor(t, a, id)
				ans := b.acceptInbound("a", w, pathPull)
				r, _ := b.st.GetIn("a", id)
				if ans.Status != store.AnswerAccepted || !bytes.Equal(ans.Receipt, r.Answer.Receipt) || bytes.Equal(ans.Receipt, legacy) {
					t.Fatal("legacy answer not replaced")
				}
				if ack := b.acceptHubPage([]json.RawMessage{w.Envelope}); len(ack) != 1 || ack[0].MsgID != id {
					t.Fatal("hub did not acknowledge replacement")
				}
			}
			if mode == "promoted" || mode == "pending receipt outcome promoted" || mode == "missing inbox" || mode == "both" || mode == "multiple" {
				if mode == "multiple" {
					second, raw, err := b.makeEnvelope("a", envelope.KindReceipt, plain, "application/json", envOpts{InReplyTo: id, Deadline: deadline})
					if err != nil {
						t.Fatal(err)
					}
					if err := b.st.PutOut(&store.OutRecord{MsgID: second.MsgID, Peer: "a", Kind: envelope.KindReceipt, IsReceipt: true, ReceiptFor: id, State: envelope.Queued, Deadline: deadline, Envelope: raw}); err != nil {
						t.Fatal(err)
					}
				}
				if err := b.st.PutOut(&store.OutRecord{MsgID: e.MsgID, Peer: "a", Kind: envelope.KindReceipt, IsReceipt: true, ReceiptFor: id, State: envelope.Queued, Deadline: deadline, Envelope: legacy}); err != nil {
					t.Fatal(err)
				}
			}
			b.flushReceipts()
			b.flushReceipts()
			rows := b.pendingFor("a", false)
			if mode == "missing inbox" {
				o, ok := b.st.GetOut(e.MsgID)
				if !ok || o.State != envelope.FailedUndelivered || len(rows) != 0 {
					t.Fatal("orphan was not retired")
				}
				return
			}
			r, _ := b.st.GetIn("a", id)
			if len(r.PendingOutcome)+len(r.PendingReceipt) != 0 || len(rows) != 1 {
				t.Fatalf("promotion failed, pending rows %d", len(rows))
			}
			bound, rc, err := envelope.VerifyReceipt(rows[0].Envelope, b.keys.Sign.Public().(ed25519.PublicKey), "b", "a", a.keys.Enc)
			if err != nil || rc.Stage != stage || bound.CorrelationID != stage || bound.InReplyTo != id || rc.For != id {
				t.Fatalf("wrong replacement %+v %v", rc, err)
			}
			if mode == "changed owner" || mode == "missing claim" {
				if rc.Outcome != "in_progress" || !strings.Contains(rc.Detail, "see msg_id "+owner) {
					t.Fatal(rc)
				}
				return
			}
			sent := b.markAttempt(rows, pathPull)
			if len(sent) != 1 {
				t.Fatal("replacement withheld")
			}
			if ans := a.acceptInbound("b", sent[0], pathPull); ans.Status != store.AnswerAccepted {
				t.Fatal(ans)
			}
			o, _ := a.st.GetOut(id)
			if stage == envelope.StageOutcome && (o.Outcome != "done" || o.OutcomeDetail != "finished") {
				t.Fatal("sender did not apply outcome")
			}
		})
	}
}

func TestStoredReceiptSwappedStages(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	id := mintOutbound(t, a, "b", "original", "")
	w := wrapFor(t, a, id)
	accepted := b.acceptInbound("a", w, pathPull).Receipt
	outcome := receiptBytes(t, b, id, envelope.StageOutcome, "done", "finished")
	if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error {
		r.State, r.Outcome = envelope.RxCompleted, "done"
		r.PendingReceipt, r.PendingOutcome, r.Answer.Receipt = outcome, accepted, outcome
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.flushReceipts()
	r, _ := b.st.GetIn("a", id)
	if !bytes.Equal(r.PendingOutcome, accepted) || !bytes.Equal(r.PendingReceipt, outcome) || len(b.st.ListOut(nil)) != 0 {
		t.Fatal("swapped obligations were promoted or lost")
	}
	if ans := b.acceptInbound("a", w, pathPull); len(ans.Receipt) != 0 {
		t.Fatal("outcome returned as acceptance")
	}
	if b.queueReceiptDurable("a", id, envelope.StageOutcome, accepted) || b.queueReceiptDurable("a", id, envelope.StageAccepted, outcome) {
		t.Fatal("queued wrong stage")
	}
	if !b.queueReceiptDurable("a", id, envelope.StageOutcome, outcome) {
		t.Fatal("valid outcome withheld")
	}
	e, _ := envelope.Parse(outcome)
	if err := b.st.UpdateOut(e.MsgID, func(o *store.OutRecord) error { o.CorrelationID = envelope.StageAccepted; return nil }); err != nil {
		t.Fatal(err)
	}
	if b.pendingCount("a", true)+b.dueCount("a", time.Now())+len(b.pendingFor("a", false)) != 0 {
		t.Fatal("wrong stage counted or selected")
	}
}

func TestUnrecoverableLegacyAnswerNotAcknowledged(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	id := mintOutbound(t, a, "b", "original", "")
	w := wrapFor(t, a, id)
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerAccepted {
		t.Fatal(ans)
	}
	plain, err := json.Marshal(envelope.Receipt{For: id, Stage: envelope.StageAccepted, At: ids.Now()})
	if err != nil {
		t.Fatal(err)
	}
	_, legacy, err := b.makeEnvelope("a", envelope.KindReceipt, plain, "application/json", envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.st.UpdateIn("a", id, func(r *store.InRecord) error {
		r.Answer.Status = "odd"
		r.Answer.Receipt = legacy
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ans := b.acceptInbound("a", w, pathPull); ans.Status != store.AnswerRejected || ans.Reason != errLegacyAnswer.Error() || len(ans.Receipt) != 0 {
		t.Fatalf("unrecoverable answer changed: %+v", ans)
	}
	if ack := b.acceptHubPage([]json.RawMessage{w.Envelope}); len(ack) != 0 {
		t.Fatalf("hub pickup acknowledged without evidence: %+v", ack)
	}
}
