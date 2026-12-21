package daemon

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// Exercise the real signing, encryption and storage paths without listeners.
func receiptNodes(t *testing.T) (a, b *reachNode, human, agent ed25519.PrivateKey) {
	t.Helper()
	rs := newRosterSigner(t)
	a = newReachNodeWith(t, "a", rs.pub, false)
	b = newReachNodeWith(t, "b", rs.pub, false)
	human = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	agent = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	b.pub.Agents = []string{"worker"}
	b.pub.AgentKeys = map[string]string{"worker": identity.SignKeyString(agent.Public().(ed25519.PublicKey))}
	raw, err := roster.SignV1(&roster.Roster{
		Nodes:  []roster.Node{a.pub, b.pub},
		Humans: []roster.Human{{ID: "alice", SignKey: identity.SignKeyString(human.Public().(ed25519.PublicKey))}},
	}, rs.sk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seedRoster(t, a, raw)
	seedRoster(t, b, raw)
	return
}

func receiptBytes(t *testing.T, b *reachNode, id, stage, outcome, detail string) json.RawMessage {
	t.Helper()
	raw, err := b.makeReceipt("a", id, stage, outcome, detail)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resignReceipt(t *testing.T, raw []byte, key ed25519.PrivateKey, edit func(*envelope.Envelope)) json.RawMessage {
	t.Helper()
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.KeyID = identity.Fingerprint(key.Public().(ed25519.PublicKey))
	edit(e)
	signed, err := envelope.Sign(e, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestReceiptEvidenceDirectAnswers(t *testing.T) {
	a, b, human, _ := receiptNodes(t)
	for _, tc := range []struct {
		name, status, stage string
		want                envelope.SenderState
	}{
		{"accepted", "accepted", "accepted", envelope.Accepted},
		{"rejected", "rejected", "rejected", envelope.Rejected},
		{"undeliverable", "undeliverable", "undeliverable", envelope.FailedUndelivered},
		{"missing", "accepted", "", envelope.Queued},
		{"missing rejection", "rejected", "", envelope.Queued},
		{"missing undeliverable", "undeliverable", "", envelope.Queued},
		{"wrong id", "accepted", "accepted", envelope.Queued},
		{"wrong stage", "accepted", "processed", envelope.Queued},
		{"wrong rejection", "rejected", "accepted", envelope.Queued},
		{"wrong undeliverable", "undeliverable", "rejected", envelope.Queued},
		{"wrong sender", "accepted", "accepted", envelope.Queued},
		{"wrong destination", "accepted", "accepted", envelope.Queued},
		{"wrong key id", "accepted", "accepted", envelope.Queued},
		{"human signed", "accepted", "accepted", envelope.Queued},
		{"bad signature", "accepted", "accepted", envelope.Queued},
		{"retry with evidence", "retry", "accepted", envelope.Queued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, id := queueText(t, a, "b", "work")
			a.markAttempt([]*store.OutRecord{{MsgID: id, Peer: "b"}}, pathPush)
			ans := store.Answer{MsgID: id, Status: tc.status, Reason: "answer reason"}
			if tc.stage != "" {
				forID := id
				if tc.name == "wrong id" {
					forID = ids.UUIDv7()
				}
				ans.Receipt = receiptBytes(t, b, forID, tc.stage, "", "signed detail")
			}
			switch tc.name {
			case "wrong sender":
				ans.Receipt = resignReceipt(t, ans.Receipt, b.keys.Sign, func(r *envelope.Envelope) { r.From = "c" })
			case "wrong destination":
				ans.Receipt = resignReceipt(t, ans.Receipt, b.keys.Sign, func(r *envelope.Envelope) { r.To = "c" })
			case "wrong key id":
				ans.Receipt = resignReceipt(t, ans.Receipt, b.keys.Sign, func(r *envelope.Envelope) { r.KeyID = e.KeyID })
			case "human signed":
				ans.Receipt = resignReceipt(t, ans.Receipt, human, func(r *envelope.Envelope) { r.FromAgent = "alice" })
			case "bad signature":
				ans.Receipt = resignReceipt(t, ans.Receipt, human, func(r *envelope.Envelope) { r.KeyID = b.keys.KeyID() })
			}
			a.applyAnswer("b", ans)
			o, _ := a.st.GetOut(id)
			if o.State != tc.want {
				t.Fatalf("state %s, want %s (reason %q)", o.State, tc.want, o.Reason)
			}
			if tc.want == envelope.Queued {
				if len(o.Receipts)+len(o.ReceiptStages) != 0 || o.AcceptedAt != "" || o.ProcessedAt != "" ||
					o.Outcome != "" || o.OutcomeDetail != "" || o.OutcomeAt != "" || o.Reason == "" || o.RetryCount != 1 {
					t.Fatalf("invalid answer partly applied or not retried: %+v", o)
				}
				if tc.status != store.AnswerRetry && auditLineFor(t, a.dataDir, "invalid_receipt", id) == "" {
					t.Fatal("missing audit reason")
				}
				return
			}
			if len(o.Receipts) != 1 || !bytes.Equal(o.Receipts[0], ans.Receipt) ||
				!reflect.DeepEqual(o.ReceiptStages, []string{tc.stage}) {
				t.Fatal("missing original signed evidence")
			}
			if tc.want == envelope.Accepted {
				if o.AcceptedAt == "" || o.Reason != "" {
					t.Fatalf("acceptance time %q, reason %q", o.AcceptedAt, o.Reason)
				}
			} else if o.Reason != "signed detail" {
				t.Fatalf("refusal reason %q did not come from signed receipt", o.Reason)
			}
		})
	}
}

func TestReceiptEvidenceReceiverAnswers(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	for _, tc := range []struct {
		mutate func(*envelope.Envelope)
		want   envelope.SenderState
		reason string
	}{
		{func(e *envelope.Envelope) { e.Payload.ContentType = "" }, envelope.Rejected, "bad_content_type"},
		{func(e *envelope.Envelope) { e.Payload.RcptKey = "gone" }, envelope.FailedUndelivered, "key_unavailable:gone"},
	} {
		id := craftOutbound(t, a, tc.mutate)
		o, _ := a.st.GetOut(id)
		ans := b.acceptInbound("a", envelope.Wrapper{Envelope: o.Envelope}, pathPushedByPeer)
		a.applyAnswer("b", ans)
		o, _ = a.st.GetOut(id)
		if o.State != tc.want || o.Reason != tc.reason || len(o.Receipts) != 1 {
			t.Fatalf("receiver answer %s: state %s, reason %q, receipts %d", ans.Status, o.State, o.Reason, len(o.Receipts))
		}
	}

	// The original signed acceptance may be returned after a retry and a
	// rotation. It must still verify with the retained encryption key.
	_, id := queueText(t, a, "b", "work")
	o, _ := a.st.GetOut(id)
	ans := b.acceptInbound("a", envelope.Wrapper{Envelope: o.Envelope}, pathPushedByPeer)
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a.enc, err = enckeys.Open(a.dataDir, fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.enc.Retain(a.keys.Enc, time.Now()); err != nil {
		t.Fatal(err)
	}
	a.keys.Enc = fresh
	a.applyAnswer("b", store.Answer{MsgID: id, Status: store.AnswerAccepted})
	a.applyAnswer("b", ans)
	o, _ = a.st.GetOut(id)
	if o.State != envelope.Accepted || o.Reason != "" || len(o.Receipts) != 1 {
		t.Fatalf("acceptance after retry: state %s, reason %q, receipts %d", o.State, o.Reason, len(o.Receipts))
	}
}

func TestReceiptEvidenceWrongPeer(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	id := ids.UUIDv7()
	if err := a.st.PutOut(&store.OutRecord{MsgID: id, Kind: envelope.KindText, Peer: "c", State: envelope.WaitingPath}); err != nil {
		t.Fatal(err)
	}
	before, _ := a.st.GetOut(id)
	raw := receiptBytes(t, b, id, "accepted", "", "")
	a.applyAnswer("b", store.Answer{MsgID: id, Status: store.AnswerAccepted, Receipt: raw})
	ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPull)
	after, _ := a.st.GetOut(id)
	if !reflect.DeepEqual(before, after) || ans.Status != store.AnswerRetry || len(a.st.ListIn(nil)) != 0 {
		t.Fatalf("receipt from another peer changed state or got an ack: %+v", ans)
	}
}

func TestReceiptEvidenceStandalone(t *testing.T) {
	a, b, human, agent := receiptNodes(t)
	_, id := queueText(t, a, "b", "work")
	before, _ := a.st.GetOut(id)
	good := receiptBytes(t, b, id, "accepted", "", "")
	for _, tc := range []struct {
		name, path string
		key        ed25519.PrivateKey
	}{
		{"alice", pathPull, human},
		{"worker", pathPushedByPeer, agent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := resignReceipt(t, good, tc.key, func(e *envelope.Envelope) { e.FromAgent = tc.name })
			// The same enrolled key is authorized for ordinary mail.
			mail := resignReceipt(t, bad, tc.key, func(e *envelope.Envelope) { e.Kind = envelope.KindText })
			e, _ := envelope.Parse(mail)
			if reason, ok := a.checkEnvelopeSignature(e, mail); !ok {
				t.Fatalf("ordinary signature refused: %s", reason)
			}
			ans := a.acceptInbound("b", envelope.Wrapper{Envelope: bad}, tc.path)
			after, _ := a.st.GetOut(id)
			if ans.Status != store.AnswerRetry || !reflect.DeepEqual(before, after) || len(a.st.ListIn(nil)) != 0 {
				t.Fatalf("unverified receipt changed state or got an ack: %+v", ans)
			}
		})
	}
	// A storage failure must not leave a cached ack that swallows the retry.
	restore := obstruct(t, filepath.Join(a.dataDir, "state", "outbox"))
	failed := a.acceptInbound("b", envelope.Wrapper{Envelope: good}, pathPull)
	restore()
	if failed.Status != store.AnswerRetry || len(a.st.ListIn(nil)) != 0 {
		t.Fatalf("acknowledged an uncommitted receipt: %+v", failed)
	}
	// The genuine receipt with the same envelope id must still work.
	if !b.queueReceiptDurable("a", id, envelope.StageAccepted, good) {
		t.Fatal("queue receipt")
	}
	ans := a.acceptInbound("b", envelope.Wrapper{Envelope: good}, pathPull)
	o, _ := a.st.GetOut(id)
	if ans.Status != store.AnswerAccepted || len(ans.Receipt) != 0 || o.State != envelope.Accepted ||
		len(o.Receipts) != 1 || !bytes.Equal(o.Receipts[0], good) {
		t.Fatalf("signed receipt not accepted: %+v", ans)
	}
	b.applyAnswer("a", ans)
	row, ok := b.st.GetOut(ans.MsgID)
	if !ok || !row.IsReceipt || row.State != envelope.Accepted || len(row.Receipts) != 0 {
		t.Fatalf("bare ack of receipt: %+v", row)
	}
	bad := resignReceipt(t, good, agent, func(e *envelope.Envelope) { e.FromAgent = "worker" })
	if got := a.acceptInbound("b", envelope.Wrapper{Envelope: bad}, pathPull); got.Status != store.AnswerRetry {
		t.Fatalf("forgery inherited cached acceptance: %+v", got)
	}
}

func TestReceiptEvidenceStandaloneBinding(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	_, id := queueText(t, a, "b", "work")
	before, _ := a.st.GetOut(id)
	for _, raw := range []json.RawMessage{
		receiptBytes(t, b, ids.UUIDv7(), "accepted", "", ""),
		receiptBytes(t, b, id, "unknown", "", ""),
		receiptBytes(t, b, id, "processed", "done", "unexpected"),
		receiptBytes(t, b, id, "outcome", "unknown", "unexpected"),
		receiptBytes(t, b, id, "expired", "done", "unexpected"),
	} {
		ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPull)
		after, _ := a.st.GetOut(id)
		if ans.Status != store.AnswerRetry || !reflect.DeepEqual(before, after) || len(a.st.ListIn(nil)) != 0 {
			t.Fatalf("mismatched evidence changed state or got an ack: %+v", ans)
		}
	}
	for _, tc := range []struct {
		stage, outcome, detail string
		want                   envelope.SenderState
	}{
		{"accepted", "", "", envelope.Accepted},
		{"processed", "", "", envelope.Processed},
		{"outcome", "done", "finished", envelope.Done},
	} {
		raw := receiptBytes(t, b, id, tc.stage, tc.outcome, tc.detail)
		ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPushedByPeer)
		o, _ := a.st.GetOut(id)
		if ans.Status != store.AnswerAccepted || o.State != tc.want || o.Outcome != tc.outcome || o.OutcomeDetail != tc.detail {
			t.Fatalf("stage %s: answer %s, state %s, outcome %q, detail %q", tc.stage, ans.Status, o.State, o.Outcome, o.OutcomeDetail)
		}
	}
}

func TestReceiptEvidenceProgressAndExpiry(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	for _, tc := range []struct {
		stage, outcome string
		want           envelope.SenderState
	}{
		{"outcome", "in_progress", envelope.Queued},
		{"expired", "unprocessed", envelope.Unprocessed},
	} {
		_, id := queueText(t, a, "b", "work")
		raw := receiptBytes(t, b, id, tc.stage, tc.outcome, "detail")
		ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPull)
		o, _ := a.st.GetOut(id)
		if ans.Status != store.AnswerAccepted || o.State != tc.want || o.AcceptedAt != "" || len(o.Receipts) != 1 {
			t.Fatalf("%s: answer %s, state %s, accepted_at %q", tc.stage, ans.Status, o.State, o.AcceptedAt)
		}
	}
}

func TestReceiptEvidenceHubPickup(t *testing.T) {
	a, b, human, _ := receiptNodes(t)
	mb, err := hub.Open(filepath.Join(a.dataDir, "state", "hub"))
	if err != nil {
		t.Fatal(err)
	}
	a.hub = mb
	a.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "a"}
	_, id := queueText(t, a, "b", "work")
	before, _ := a.st.GetOut(id)
	for _, raw := range []json.RawMessage{
		resignReceipt(t, receiptBytes(t, b, id, "accepted", "", ""), human, func(e *envelope.Envelope) { e.FromAgent = "alice" }),
		resignReceipt(t, receiptBytes(t, b, id, "accepted", "", ""), human, func(e *envelope.Envelope) { e.KeyID = b.keys.KeyID() }),
		receiptBytes(t, b, id, "unknown", "", ""),
	} {
		if err := mb.Put(raw, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	a.hubPull(context.Background())
	after, _ := a.st.GetOut(id)
	left, err := mb.List("a", time.Now())
	if err != nil || len(left) != 3 || !reflect.DeepEqual(before, after) || len(a.st.ListIn(nil)) != 0 {
		t.Fatalf("bad receipts applied or deleted: left %d, state %s, err %v", len(left), after.State, err)
	}
	good := receiptBytes(t, b, id, "accepted", "", "")
	if err := mb.Put(good, time.Now()); err != nil {
		t.Fatal(err)
	}
	a.hubPull(context.Background())
	after, _ = a.st.GetOut(id)
	left, err = mb.List("a", time.Now())
	if err != nil || len(left) != 3 || after.State != envelope.Accepted || len(after.Receipts) != 1 || !bytes.Equal(after.Receipts[0], good) {
		t.Fatalf("signed receipt not applied and acknowledged: left %d, state %s, err %v", len(left), after.State, err)
	}
}

func signedReceiptPayload(t *testing.T, b *reachNode, rc envelope.Receipt) json.RawMessage {
	t.Helper()
	plain, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := b.makeEnvelope("a", envelope.KindReceipt, plain, "application/json",
		envOpts{InReplyTo: rc.For, Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReceiptEvidenceRequiresWireTimestamp(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	for _, at := range []string{"", "invalid", "2026-02-30T10:11:12.000Z", "2026-12-04T10:11:12Z", "2026-12-04T10:11:12,000Z", "2026-12-04T10:11:12.000+01:00"} {
		t.Run(at, func(t *testing.T) {
			_, id := queueText(t, a, "b", "work")
			before, _ := a.st.GetOut(id)
			raw := signedReceiptPayload(t, b, envelope.Receipt{For: id, Stage: envelope.StageAccepted, At: at})
			ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPull)
			after, _ := a.st.GetOut(id)
			if ans.Status != store.AnswerRetry || !reflect.DeepEqual(before, after) || len(a.st.ListIn(nil)) != 0 {
				t.Fatalf("standalone receipt with timestamp %q was applied or acknowledged: %+v", at, ans)
			}
			a.applyAnswer("b", store.Answer{MsgID: id, Status: store.AnswerAccepted, Receipt: raw})
			after, _ = a.st.GetOut(id)
			if after.State != envelope.Queued || after.AcceptedAt != "" || len(after.Receipts) != 0 || after.RetryCount != 1 {
				t.Fatalf("direct receipt with timestamp %q advanced state or skipped retry: %+v", at, after)
			}
		})
	}
}

func TestReceiptEvidenceFinalOutcomeIsStable(t *testing.T) {
	a, b, _, _ := receiptNodes(t)
	_, id := queueText(t, a, "b", "work")
	done := envelope.Receipt{For: id, Stage: envelope.StageOutcome, Outcome: "done", Detail: "finished", At: ids.Format(time.Now().Add(-time.Minute))}
	for i, rc := range []envelope.Receipt{
		done,
		{For: id, Stage: envelope.StageOutcome, Outcome: "in_progress", Detail: "working", At: ids.Now()},
		{For: id, Stage: envelope.StageOutcome, Outcome: "failed", Detail: "late failure", At: ids.Now()},
	} {
		raw := signedReceiptPayload(t, b, rc)
		ans := a.acceptInbound("b", envelope.Wrapper{Envelope: raw}, pathPull)
		o, _ := a.st.GetOut(id)
		if ans.Status != store.AnswerAccepted || len(o.Receipts) != i+1 || o.State != envelope.Done ||
			o.Outcome != done.Outcome || o.OutcomeDetail != done.Detail || o.OutcomeAt != done.At {
			t.Fatalf("after %s: answer %s, state %s, outcome %q, detail %q, time %q, evidence count %d",
				rc.Outcome, ans.Status, o.State, o.Outcome, o.OutcomeDetail, o.OutcomeAt, len(o.Receipts))
		}
	}
}
