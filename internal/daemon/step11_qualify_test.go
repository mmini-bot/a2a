package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	capk "github.com/mmini-bot/a2a/internal/delegationcapability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// qualificationPeers builds three real transport peers: a originates ordinary
// mail, b is the receiver whose protection policy is under test, and h is a
// relay hub. The roster gives a one non-host agent so represented-agent
// selection can be exercised with the host signing key.
func qualificationPeers(t *testing.T) (a, b, h *reachNode) {
	t.Helper()
	rs := newRosterSigner(t)
	a = newReachNodeWith(t, "a", rs.pub, false)
	b = newReachNodeWith(t, "b", rs.pub, false)
	h = newReachNodeWith(t, "h", rs.pub, false)
	a.pub.Agents = []string{"sender"}
	b.pub.Agents = []string{"worker"}
	a.pub = withListen(a.pub, "https://a.example")
	b.pub = withListen(b.pub, "https://b.example")
	rs.publish([]roster.Node{a.pub, b.pub, withListen(h.pub, "https://hub.example")}, a, b, h)
	localMailbox(t, h)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hub/deposit", h.admit(h.handleHubDeposit))
	mux.HandleFunc("POST /v1/hub/fetch", h.admit(h.handleHubFetch))
	mux.HandleFunc("POST /v1/hub/ack", h.admit(h.handleHubAck))
	for _, n := range []*reachNode{a, b} {
		n.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
		p, _ := n.peer("h")
		n.mu.Lock()
		p.pin = h.pub.TLSSPKI
		p.client = &http.Client{Transport: relayTransport(mux.ServeHTTP)}
		n.mu.Unlock()
	}
	return a, b, h
}

func qualificationMessage(t *testing.T, from, to *reachNode, kind envelope.Kind, fromAgent, toAgent, payload string) (*envelope.Envelope, envelope.Wrapper) {
	t.Helper()
	e, raw, err := from.makeEnvelope(to.cfg.NodeID, kind, []byte(payload), "text/plain", envOpts{
		FromAgent: fromAgent, ToAgent: toAgent, IdempotencyKey: ids.UUIDv7(), Deadline: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}
}

type qualificationDelivery struct {
	ans        store.Answer
	receipt    *envelope.Receipt
	receiptErr error
}

func qualificationAnswer(t *testing.T, sender *reachNode, receiverID string, ans store.Answer) qualificationDelivery {
	t.Helper()
	d := qualificationDelivery{ans: ans}
	if len(ans.Receipt) > 0 {
		d.receipt, d.receiptErr = sender.verifyAnswerReceipt(receiverID, ans)
	}
	return d
}

// deliverSyncRequest pushes one envelope to b through POST /v1/sync.
func deliverSyncRequest(t *testing.T, a, b *reachNode, w envelope.Wrapper) qualificationDelivery {
	t.Helper()
	p, ok := a.peer("b")
	if !ok {
		t.Fatal("sender has no peer b")
	}
	client := a.httpClient(p, b.pub.TLSSPKI)
	client.Transport = relayTransport(b.admit(b.handleSync))
	body, err := json.Marshal(exchange.Request{From: "a", To: "b", RosterSeq: a.rs.Seq(), Envelopes: []envelope.Wrapper{w}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := a.call(t.Context(), p, http.MethodPost, "/v1/sync", body)
	if err != nil {
		t.Fatal(err)
	}
	var resp exchange.Response
	if err := json.Unmarshal(raw, &resp); err != nil || resp.From != "b" || resp.To != "a" || len(resp.Results) != 1 {
		t.Fatalf("unexpected sync response: %+v, %v", resp, err)
	}
	return qualificationAnswer(t, a, "b", resp.Results[0])
}

// deliverSyncResponse offers one envelope from a to b in a sync response that
// b pulls as the initiator.
func deliverSyncResponse(t *testing.T, a, b *reachNode, w envelope.Wrapper) qualificationDelivery {
	t.Helper()
	p, ok := b.peer("a")
	if !ok {
		t.Fatal("receiver has no peer a")
	}
	client := b.httpClient(p, a.pub.TLSSPKI)
	client.Transport = relayTransport(a.admit(func(rw http.ResponseWriter, r *http.Request, peerID string, _ []byte, f *auth.Fields) {
		a.writeSigned(rw, r, peerID, f.Nonce, exchange.Response{From: "a", To: "b", RosterSeq: a.rs.Seq(), Envelopes: []envelope.Wrapper{w}})
	}))
	if err := b.syncOnce(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	acks := append([]store.Answer(nil), p.pendingAcks...)
	b.mu.Unlock()
	if len(acks) != 1 {
		t.Fatalf("pending answers = %+v", acks)
	}
	return qualificationAnswer(t, a, "b", acks[0])
}

// deliverHubPickup deposits one envelope at the hub, then pulls it on b over
// the relay retrieval path and reads the receipt b queued for a.
func deliverHubPickup(t *testing.T, a, b, h *reachNode, e *envelope.Envelope, w envelope.Wrapper) qualificationDelivery {
	t.Helper()
	if err := h.hub.Put(w.Envelope, time.Now()); err != nil {
		t.Fatal(err)
	}
	b.hubPull(context.Background())
	left, err := h.hub.List("b", time.Now())
	if err != nil || len(left) != 0 {
		t.Fatalf("hub pickup left %d envelopes, err=%v", len(left), err)
	}
	rows := b.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt && o.ReceiptFor == e.MsgID })
	if len(rows) != 1 {
		t.Fatalf("hub receipt rows = %d", len(rows))
	}
	ans := store.Answer{MsgID: e.MsgID, Status: rows[0].CorrelationID, Receipt: rows[0].Envelope}
	d := qualificationAnswer(t, a, "b", ans)
	if d.receipt != nil && d.receipt.Stage == envelope.StageRejected {
		// The hub path exposes the reason only through the signed receipt.
		d.ans.Reason = d.receipt.Detail
	}
	return d
}

type qualificationPath struct {
	name    string
	logPath string
	deliver func(t *testing.T, a, b, h *reachNode, e *envelope.Envelope, w envelope.Wrapper) qualificationDelivery
}

var qualificationPaths = []qualificationPath{
	{"sync-request", "sync-request", func(t *testing.T, a, b, h *reachNode, e *envelope.Envelope, w envelope.Wrapper) qualificationDelivery {
		return deliverSyncRequest(t, a, b, w)
	}},
	{"sync-response", "sync-response", func(t *testing.T, a, b, h *reachNode, e *envelope.Envelope, w envelope.Wrapper) qualificationDelivery {
		return deliverSyncResponse(t, a, b, w)
	}},
	{"relay-retrieval", "relay-retrieval", deliverHubPickup},
}

func TestQualificationNarrowRequiredFreshAcrossEntryPoints(t *testing.T) {
	narrow := dp.Rule{Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "operator", DestinationAgent: "worker", State: dp.RequiredFresh}
	for _, path := range qualificationPaths {
		t.Run(path.name, func(t *testing.T) {
			a, b, h := qualificationPeers(t)
			var logs bytes.Buffer
			b.log = slog.New(slog.NewTextHandler(&logs, nil))
			installProtectionState(t, b, dp.Disabled, narrow)

			for _, tc := range []struct {
				name     string
				kind     envelope.Kind
				from, to string
				state    dp.State
			}{
				{"selected", envelope.KindText, "operator", "worker", dp.RequiredFresh},
				{"other operation task", envelope.KindTask, "operator", "worker", dp.Disabled},
				{"other operation reply", envelope.KindReply, "operator", "worker", dp.Disabled},
				{"other represented agent", envelope.KindText, "sender", "worker", dp.Disabled},
				{"other destination agent", envelope.KindText, "operator", "carol", dp.Disabled},
			} {
				t.Run(tc.name, func(t *testing.T) {
					state, err := b.protection.selector.Load().Resolve(operationForKind(tc.kind), string(tc.kind), tc.from, tc.to)
					if err != nil || state != tc.state {
						t.Fatalf("selector state = %q, %v; want %q", state, err, tc.state)
					}
					logs.Reset()
					e, w := qualificationMessage(t, a, b, tc.kind, tc.from, tc.to, "private-secret")
					d := path.deliver(t, a, b, h, e, w)
					if d.ans.MsgID != e.MsgID {
						t.Fatalf("answer id %q, want %q", d.ans.MsgID, e.MsgID)
					}
					if d.receiptErr != nil || d.receipt == nil {
						t.Fatalf("receipt: %+v, %v", d.receipt, d.receiptErr)
					}
					if strings.Contains(logs.String(), "protected observation") {
						t.Fatalf("unexpected observation: %s", logs.String())
					}
					_, stored := b.st.GetIn("a", e.MsgID)
					_, claimed := claimOf(b, "a", e.IdempotencyKey)
					if tc.state == dp.RequiredFresh {
						if d.ans.Status != store.AnswerRejected || d.ans.Reason != "protected_required" {
							t.Fatalf("selected answer: %+v", d.ans)
						}
						if d.receipt.Stage != envelope.StageRejected || d.receipt.Detail != "protected_required" {
							t.Fatalf("selected receipt: %+v", d.receipt)
						}
						if stored || claimed || agentVisible(t, b) != 0 {
							t.Fatalf("selected tuple left state: stored=%t claimed=%t visible=%d", stored, claimed, agentVisible(t, b))
						}
						if rows := b.st.ListOut(func(o *store.OutRecord) bool { return !o.IsReceipt }); len(rows) != 0 {
							t.Fatalf("selected tuple queued %d application rows", len(rows))
						}
						for _, o := range b.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt && o.ReceiptFor == e.MsgID }) {
							if o.CorrelationID != envelope.StageRejected {
								t.Fatalf("selected tuple receipt row stage = %q", o.CorrelationID)
							}
						}
						return
					}
					if d.ans.Status != store.AnswerAccepted || d.ans.Reason != "" {
						t.Fatalf("unselected answer: %+v", d.ans)
					}
					if d.receipt.Stage != envelope.StageAccepted {
						t.Fatalf("unselected receipt: %+v", d.receipt)
					}
					if !stored || !claimed {
						t.Fatalf("unselected tuple not admitted: stored=%t claimed=%t", stored, claimed)
					}
				})
			}
		})
	}
}

func operationForKind(kind envelope.Kind) string {
	switch kind {
	case envelope.KindText:
		return "send.text"
	case envelope.KindTask:
		return "send.task"
	case envelope.KindReply:
		return "send.reply"
	}
	return ""
}

func TestQualificationNarrowObservationAcrossEntryPoints(t *testing.T) {
	narrow := dp.Rule{Operation: "send.text", MessageKind: "msg.text",
		RepresentedAgent: "operator", DestinationAgent: "worker", State: dp.Observe}
	for _, path := range qualificationPaths {
		t.Run(path.name, func(t *testing.T) {
			a, b, h := qualificationPeers(t)
			var logs bytes.Buffer
			b.log = slog.New(slog.NewTextHandler(&logs, nil))
			installProtectionState(t, b, dp.Disabled, narrow)

			logs.Reset()
			e, w := qualificationMessage(t, a, b, envelope.KindText, "operator", "worker", "private-secret")
			d := path.deliver(t, a, b, h, e, w)
			if d.ans.Status != store.AnswerAccepted || d.ans.Reason != "" || d.receiptErr != nil || d.receipt == nil ||
				d.receipt.Stage != envelope.StageAccepted {
				t.Fatalf("observed delivery: %+v receipt=%+v err=%v", d.ans, d.receipt, d.receiptErr)
			}
			if _, ok := b.st.GetIn("a", e.MsgID); !ok {
				t.Fatal("observed message was not admitted as ordinary")
			}
			observed := logs.String()
			for _, field := range []string{
				"protected observation", "path=" + path.logPath, "msg_id=" + e.MsgID, "kind=msg.text",
				"state=observe", "operation=send.text", "represented_agent=operator", "destination_agent=worker",
			} {
				if !strings.Contains(observed, field) {
					t.Errorf("missing observation field %q in %s", field, observed)
				}
			}
			for _, term := range []string{"private-secret", e.Payload.CT, e.Sig, "enforced", "protected_only"} {
				if strings.Contains(observed, term) {
					t.Errorf("unsafe or enforcing observation log: %s", observed)
				}
			}

			for _, tc := range []struct {
				name     string
				kind     envelope.Kind
				from, to string
			}{
				{"other operation", envelope.KindTask, "operator", "worker"},
				{"other represented agent", envelope.KindText, "sender", "worker"},
				{"other destination", envelope.KindText, "operator", "carol"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					logs.Reset()
					e, w := qualificationMessage(t, a, b, tc.kind, tc.from, tc.to, "private-secret")
					d := path.deliver(t, a, b, h, e, w)
					if d.ans.Status != store.AnswerAccepted || d.ans.Reason != "" {
						t.Fatalf("unselected delivery: %+v", d.ans)
					}
					if _, ok := b.st.GetIn("a", e.MsgID); !ok {
						t.Fatal("unselected message was not stored")
					}
					if strings.Contains(logs.String(), "protected observation") {
						t.Fatalf("unselected tuple logged observation: %s", logs.String())
					}
				})
			}

			// Observation never admits a protected kind on any entry path.
			logs.Reset()
			protected, offer := protectedOffer(t, a, b)
			if path.name == "relay-retrieval" {
				inboxBefore, outboxBefore := len(b.st.ListIn(nil)), len(b.st.ListOut(nil))
				if err := h.hub.Put(offer.Envelope, time.Now()); err != nil {
					t.Fatal(err)
				}
				b.hubPull(context.Background())
				left, err := h.hub.List("b", time.Now())
				if err != nil || len(left) != 1 {
					t.Fatalf("hub retained %d protected envelopes, err=%v", len(left), err)
				}
				// The hub withholds protected kinds from fetch, so a pull never
				// reaches the receiver's own refusal guard. Offer the same
				// bytes directly to the pickup guard to exercise it: the
				// receiver must refuse, acknowledge nothing, and change no
				// state.
				if refs := b.acceptHubPage([]json.RawMessage{offer.Envelope}); len(refs) != 0 {
					t.Fatalf("hub pickup acknowledged protected envelope: %+v", refs)
				}
				if len(b.st.ListIn(nil)) != inboxBefore || len(b.st.ListOut(nil)) != outboxBefore {
					t.Fatal("protected hub offer changed receiver state")
				}
				refusal := logs.String()
				for _, field := range []string{
					"hub pickup refused", "msg_id=" + protected.MsgID, "kind=delegation.protected",
					"reason=protected_not_enabled",
				} {
					if !strings.Contains(refusal, field) {
						t.Errorf("missing hub refusal field %q in %s", field, refusal)
					}
				}
				if strings.Contains(refusal, "protected observation") || strings.Contains(refusal, "enforced") {
					t.Fatalf("protected hub refusal logged observation/enforcement: %s", refusal)
				}
				return
			}
			d = path.deliver(t, a, b, h, protected, offer)
			if d.ans.Status != store.AnswerRejected || d.ans.Reason != "protected_not_enabled" ||
				d.receiptErr != nil || d.receipt == nil || d.receipt.Stage != envelope.StageRejected {
				t.Fatalf("protected offer under observation: %+v receipt=%+v err=%v", d.ans, d.receipt, d.receiptErr)
			}
			if _, ok := b.st.GetIn("a", protected.MsgID); ok {
				t.Fatal("protected offer stored under observation")
			}
			if strings.Contains(logs.String(), "protected observation") || strings.Contains(logs.String(), "enforced") {
				t.Fatalf("protected offer logged observation/enforcement: %s", logs.String())
			}
		})
	}
}

func TestQualificationCapabilityNarrowSelection(t *testing.T) {
	a, b := capabilityPair(t, func(b *reachNode, _ *http.Server) {
		installProtectionState(t, b, dp.Disabled, dp.Rule{
			Operation: "send.text", MessageKind: "msg.text",
			RepresentedAgent: "operator", DestinationAgent: "worker", State: dp.RequiredFresh,
		})
		installCapabilityPolicy(t, b, nil)
	})
	requireFresh := capk.Requirement{Protection: "required-fresh", Freshness: "fresh", ProtocolVersion: 1, CredentialVersion: 2}
	requireBounded := capk.Requirement{Protection: "required-bounded", Freshness: "bounded", ProtocolVersion: 1, CredentialVersion: 2}
	heads := func() capk.Heads {
		t.Helper()
		pd, err := b.delegationPolicy.Digest()
		if err != nil {
			t.Fatal(err)
		}
		return capk.Heads{RosterSeq: b.delegationPolicy.RosterSeq, RosterDigest: b.delegationPolicy.RosterDigest,
			PolicySeq: b.delegationPolicy.Seq, PolicyDigest: pd}
	}
	qualify := func(q *dx.CapabilityQuery, want capk.Requirement) (*capk.Acceptance, *dx.Capability, error) {
		t.Helper()
		raw, c, err := a.fetchDelegationCapability(t.Context(), "b", q)
		if err != nil {
			t.Fatal(err)
		}
		acc, err := capk.Qualify(capk.QualifyRequest{
			Trusted: delegationclock.TrustedTime{Now: time.Now().UTC(), Uncertainty: time.Second},
			Query:   q, ResponseRaw: raw, ReceiverKey: b.keys.Sign.Public().(ed25519.PublicKey),
			ExpectedReceiver: "b", ExpectedRequester: "a", Requirement: want, Heads: heads(),
		})
		return acc, c, err
	}

	selected := capabilityQuery()
	acc, c, err := qualify(selected, requireFresh)
	if err != nil || acc == nil || c.Protection != string(dp.RequiredFresh) {
		t.Fatalf("selected qualification: acc=%+v c=%+v err=%v", acc, c, err)
	}
	if acc, c, err := qualify(selected, requireBounded); !errors.Is(err, capk.ErrProtectionMismatch) || acc != nil || c.Protection != string(dp.RequiredFresh) {
		t.Fatalf("bounded downgrade qualified: acc=%+v c=%+v err=%v", acc, c, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*dx.CapabilityQuery)
	}{
		{"other operation", func(q *dx.CapabilityQuery) { q.Operation, q.MessageKind = "send.task", "msg.task" }},
		{"other represented agent", func(q *dx.CapabilityQuery) { q.RepresentedAgent = "sender" }},
		{"other destination agent", func(q *dx.CapabilityQuery) { q.DestinationAgent = "carol" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := capabilityQuery()
			tc.change(q)
			acc, c, err := qualify(q, requireFresh)
			if !errors.Is(err, capk.ErrUnprotected) || acc != nil || c.Protection != string(dp.Disabled) {
				t.Fatalf("unselected qualification = acc %+v, c %+v, err %v", acc, c, err)
			}
		})
	}
}

func TestQualificationProtectedKindRefusedOnLocalAndBroadcastAcrossStates(t *testing.T) {
	for _, state := range []dp.State{dp.Disabled, dp.Observe, dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			a, _, _, _ := receiptNodes(t)
			installProtectionState(t, a, state)
			for _, body := range []string{
				`{"to":"b","kind":"delegation.protected","text":"work"}`,
				`{"to":"*","broadcast":true,"kind":"delegation.protected","text":"work"}`,
			} {
				_, err := postSend(t, a, body)
				var le *localapi.Error
				if !errors.As(err, &le) || le.Code != localapi.CodeBadRequest ||
					!strings.Contains(le.Message, "delegation.protected") || !strings.Contains(le.Message, "not enabled") {
					t.Fatalf("local send %s: %v", body, err)
				}
			}
			if err := a.enqueueNodeMessage("b", envelope.KindProtected, []byte("{}")); !errors.Is(err, envelope.ErrProtectedNotEnabled) {
				t.Fatalf("node-originated protected send: %v", err)
			}
			if rows := a.st.ListOut(nil); len(rows) != 0 {
				t.Fatalf("protected local path queued %d rows", len(rows))
			}
		})
	}
}

func TestQualificationRequiredFreshRefusalDoesNotRetryAsOrdinary(t *testing.T) {
	for _, entry := range []struct {
		name    string
		deliver func(t *testing.T, a, b, h *reachNode)
	}{
		{"sync-request", func(t *testing.T, a, b, _ *reachNode) {
			p, _ := a.peer("b")
			client := a.httpClient(p, b.pub.TLSSPKI)
			client.Transport = relayTransport(b.admit(b.handleSync))
			if err := a.syncOnce(t.Context(), p); err != nil {
				t.Fatal(err)
			}
		}},
		{"sync-response", func(t *testing.T, a, b, _ *reachNode) {
			p, ok := b.peer("a")
			if !ok {
				t.Fatal("receiver has no peer a")
			}
			client := b.httpClient(p, a.pub.TLSSPKI)
			client.Transport = relayTransport(a.admit(a.handleSync))
			// The first round pulls a's outbox row in the response and queues
			// the signed refusal; the next round carries it back to a.
			for round := 0; round < 2; round++ {
				if err := b.syncOnce(t.Context(), p); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"relay-retrieval", func(t *testing.T, a, b, h *reachNode) {
			a.hubDepositWaiting(t.Context())
			if got, err := h.hub.List("b", time.Now()); err != nil || len(got) != 1 {
				t.Fatalf("hub deposits for b = %d, err=%v", len(got), err)
			}
			p, ok := b.peer("a")
			if !ok {
				t.Fatal("receiver has no peer a")
			}
			// With no direct path the refusal returns through the hub.
			b.dialFailed(p, errors.New("direct path unavailable"))
			b.hubPull(t.Context())
			b.hubDepositWaiting(t.Context())
			a.hubPull(t.Context())
		}},
	} {
		t.Run(entry.name, func(t *testing.T) {
			a, b, h := qualificationPeers(t)
			installProtectionState(t, b, dp.Disabled, dp.Rule{
				Operation: "send.text", MessageKind: "msg.text",
				RepresentedAgent: "operator", DestinationAgent: "worker", State: dp.RequiredFresh,
			})
			e, w := qualificationMessage(t, a, b, envelope.KindText, "operator", "worker", "private-secret")
			out := &store.OutRecord{MsgID: e.MsgID, Peer: "b", Kind: e.Kind, FromAgent: e.FromAgent, ToAgent: e.ToAgent,
				IdempotencyKey: e.IdempotencyKey, PayloadHash: e.PayloadHash, CreatedAt: e.CreatedAt,
				Deadline: time.Now().Add(time.Hour), Envelope: w.Envelope}
			state := envelope.Queued
			if entry.name == "relay-retrieval" {
				state = envelope.WaitingPath
			}
			out.SetState(state, "queued by the test")
			if err := a.st.PutOut(out); err != nil {
				t.Fatal(err)
			}
			id := e.MsgID
			row, ok := a.st.GetOut(id)
			if !ok {
				t.Fatal("queued send left no outbox row")
			}
			original := append([]byte(nil), row.Envelope...)
			entry.deliver(t, a, b, h)
			after, ok := a.st.GetOut(id)
			if !ok || after.State != envelope.Rejected || after.Reason != "protected_required" {
				t.Fatalf("sender outbox after refusal: %+v", after)
			}
			if !bytes.Equal(after.Envelope, original) {
				t.Fatal("sender changed the refused envelope")
			}
			if pending := a.pendingFor("b", true); len(pending) != 0 {
				t.Fatalf("refused envelope was retried as ordinary: %d pending", len(pending))
			}
			if _, ok := b.st.GetIn("a", id); ok || agentVisible(t, b) != 0 {
				t.Fatal("refused sender envelope became visible at the receiver")
			}
			if rows := b.st.ListOut(func(o *store.OutRecord) bool { return !o.IsReceipt }); len(rows) != 0 {
				t.Fatalf("receiver queued %d application rows for a refused envelope", len(rows))
			}
		})
	}
}
