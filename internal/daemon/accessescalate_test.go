package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// escalatingPolicy escalates and recommends grant. The approver is filled in by each
// test with a node the fixture roster actually has: enqueueing to a node that is not
// in the roster has no key to seal to, so a made-up approver id silently sends nothing.
const escalatingPolicy = `{"v":1,"approver":"%s","datasets":{"ledger":{"default":"refuse","rules":[
  {"role":"*","purpose":["read"],"decision":"escalate","recommendation":"grant"}
]}}}`

func escalatingWithApprover(approver string) string {
	return strings.Replace(escalatingPolicy, "%s", approver, 1)
}

// decodeEscalation opens a queued escalation with the recipient's key.
func decodeEscalation(t *testing.T, r *store.OutRecord, recipient *wireNode) access.Escalation {
	t.Helper()
	e, err := envelope.Parse(r.Envelope)
	if err != nil {
		t.Fatalf("queued escalation is not an envelope: %v", err)
	}
	plain, err := envelope.Open(e.Payload, recipient.keys.Enc)
	if err != nil {
		t.Fatalf("escalation did not open with the recipient's key: %v", err)
	}
	var esc access.Escalation
	if err := json.Unmarshal(plain, &esc); err != nil {
		t.Fatalf("escalation payload is not an escalation: %v", err)
	}
	return esc
}

// TestEscalationGoesToTheApprover: an escalating rule hands the question to the
// approver node named in the policy, with the rule's own recommendation and the
// request verbatim.
func TestEscalationGoesToTheApprover(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, escalatingWithApprover(a.cfg.NodeID))

	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	queued := queuedOfKind(b, envelope.KindAccessEscalation)
	if len(queued) != 1 {
		t.Fatalf("queued %d escalations, want 1", len(queued))
	}
	if queued[0].Peer != a.cfg.NodeID {
		t.Errorf("escalation addressed to %q, want the approver %q", queued[0].Peer, a.cfg.NodeID)
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Errorf("an escalating policy queued %d decisions; a human has to answer first", got)
	}
}

// TestEscalationWithNoApproverGoesNowhere: a policy that escalates without naming an
// approver has nobody to ask. It must not invent a destination and must not fall back
// to granting.
func TestEscalationWithNoApproverGoesNowhere(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, `{"v":1,"datasets":{"ledger":{"default":"escalate"}}}`)

	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessEscalation)); got != 0 {
		t.Fatalf("queued %d escalations with no approver configured", got)
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Fatalf("queued %d decisions for an escalating policy", got)
	}
}

// TestEscalationRecommendationDefaultsToRefuse: an escalation that carries no opinion
// must not arrive reading as a request for approval.
func TestEscalationRecommendationDefaultsToRefuse(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, `{"v":1,"approver":"`+a.cfg.NodeID+`","datasets":{"ledger":{"default":"escalate"}}}`)

	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	queued := queuedOfKind(b, envelope.KindAccessEscalation)
	if len(queued) != 1 {
		t.Fatalf("queued %d escalations, want 1", len(queued))
	}
	// Open with the recipient's key: here the approver is a, the requester.
	esc := decodeEscalation(t, queued[0], a)
	if esc.Recommendation != "refuse" {
		t.Errorf("recommendation = %q, want refuse when the rule gives none", esc.Recommendation)
	}
	if esc.RequestID == "" || esc.EscalatedBy != b.cfg.NodeID {
		t.Errorf("escalation = %+v", esc)
	}
}

// TestEscalationRefusesToAskItself: a policy naming this node as its own approver is
// a loop, not a question.
func TestEscalationRefusesToAskItself(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, `{"v":1,"approver":"`+b.cfg.NodeID+`","datasets":{"ledger":{"default":"escalate"}}}`)

	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessEscalation)); got != 0 {
		t.Fatalf("escalated %d requests to itself", got)
	}
}

// TestEscalationCarriesTheRuleRecommendation: a rule that recommends grant says so.
func TestEscalationCarriesTheRuleRecommendation(t *testing.T) {
	c, d, _, _ := newWirePair(t)
	d.policy = mustPolicy(t, `{"v":1,"approver":"`+c.cfg.NodeID+`","datasets":{"ledger":{"default":"refuse","rules":[
	  {"role":"*","purpose":["read"],"decision":"escalate","recommendation":"grant"}]}}}`)

	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, c, d, signAccess(t, c, d, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	queued := queuedOfKind(d, envelope.KindAccessEscalation)
	if len(queued) != 1 {
		t.Fatalf("queued %d escalations, want 1", len(queued))
	}
	esc := decodeEscalation(t, queued[0], c)
	if esc.Recommendation != "grant" {
		t.Errorf("recommendation = %q, want grant from the rule", esc.Recommendation)
	}
}
