package daemon

import (
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/policy"
	"github.com/mmini-bot/a2a/internal/store"
)

// accessDecisionsIn returns the access.decision rows node n has queued.
func accessDecisionsIn(n *wireNode) []*store.OutRecord {
	var out []*store.OutRecord
	for _, r := range n.st.ListOut(func(*store.OutRecord) bool { return true }) {
		if r.Kind == envelope.KindAccessDecision {
			out = append(out, r)
		}
	}
	return out
}

// decodeDecision reads a queued decision the way its recipient would: parse the
// stored envelope, then open the payload with the recipient's own key. Reading the
// plaintext out of the row instead would skip both steps the peer actually takes.
func decodeDecision(t *testing.T, r *store.OutRecord, recipient *wireNode) access.Decision {
	t.Helper()
	e, err := envelope.Parse(r.Envelope)
	if err != nil {
		t.Fatalf("queued decision is not an envelope: %v", err)
	}
	if e.To != recipient.cfg.NodeID {
		t.Fatalf("decision addressed to %q, want %q", e.To, recipient.cfg.NodeID)
	}
	plain, err := envelope.Open(e.Payload, recipient.keys.Enc)
	if err != nil {
		t.Fatalf("decision payload did not open with the recipient's key: %v", err)
	}
	var d access.Decision
	if err := json.Unmarshal(plain, &d); err != nil {
		t.Fatalf("decision payload is not a decision: %v", err)
	}
	return d
}

// mustPolicy parses a policy or fails the test.
func mustPolicy(t *testing.T, doc string) *policy.File {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return p
}

const grantingPolicy = `{"v":1,"datasets":{"ledger":{"default":"refuse","rules":[
  {"role":"*","purpose":["read"],"decision":"grant"}
]}}}`

// TestNoPolicyMeansNoAnswer is the default: without a policy file this node has no
// opinion about a request, and must not answer one. Answering "refuse" would be an
// opinion it was never given.
func TestNoPolicyMeansNoAnswer(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	if b.policy != nil {
		t.Fatal("the test fixture unexpectedly has a policy")
	}
	_, reqRaw := wellFormedRequest(t)
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw))
	if status != 200 || ans.Reason != "" {
		t.Fatalf("request not accepted: status=%d reason=%q", status, ans.Reason)
	}
	if got := accessDecisionsIn(b); len(got) != 0 {
		t.Fatalf("a node with no policy answered a request with %d decisions", len(got))
	}
}

// TestPolicyGrantsAndAnswers is the whole feature end to end: policy in, decision out.
func TestPolicyGrantsAndAnswers(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, grantingPolicy)

	req, reqRaw := wellFormedRequest(t)
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw))
	if status != 200 {
		t.Fatalf("sync door answered HTTP %d", status)
	}
	if ans.Reason != "" {
		t.Fatalf("request refused at the door: %q", ans.Reason)
	}

	rows := accessDecisionsIn(b)
	if len(rows) != 1 {
		t.Fatalf("queued %d decisions, want exactly 1", len(rows))
	}
	dec := decodeDecision(t, rows[0], a)
	if dec.Decision != "grant" {
		t.Fatalf("decision = %q, want grant", dec.Decision)
	}
	if dec.RequestID != req.RequestID {
		t.Errorf("decision names request %q, want %q", dec.RequestID, req.RequestID)
	}
	if dec.Grant == nil {
		t.Fatal("a granting decision carried no grant")
	}
	if dec.Grant.Holder != b.cfg.NodeID {
		t.Errorf("grant holder = %q, want %q", dec.Grant.Holder, b.cfg.NodeID)
	}
	if dec.Grant.Requester.Node != a.cfg.NodeID {
		t.Errorf("grant requester = %q, want %q", dec.Grant.Requester.Node, a.cfg.NodeID)
	}
}

// TestEscalateDoesNotAnswer: a policy that escalates is asking a human, and queueing
// "escalate" as though it were an answer would close a request that is still open.
func TestEscalateDoesNotAnswer(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, `{"v":1,"datasets":{"ledger":{"default":"escalate"}}}`)

	_, reqRaw := wellFormedRequest(t)
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw))
	if status != 200 || ans.Reason != "" {
		t.Fatalf("request not accepted: status=%d reason=%q", status, ans.Reason)
	}
	if got := accessDecisionsIn(b); len(got) != 0 {
		t.Fatalf("an escalating policy answered with %d decisions; escalation waits for a human", len(got))
	}
}

// TestRedeliveryDoesNotAnswerTwice: the answer rides on first acceptance. A second
// delivery of the same envelope is answered from dedupe and must not queue another
// decision, or a peer retrying on a slow link would collect one grant per retry.
func TestRedeliveryDoesNotAnswerTwice(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, grantingPolicy)

	_, reqRaw := wellFormedRequest(t)
	raw := signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)
	if status, _ := principalSync(t, a, b, raw); status != 200 {
		t.Fatalf("first delivery answered HTTP %d", status)
	}
	if status, _ := principalSync(t, a, b, raw); status != 200 {
		t.Fatalf("redelivery answered HTTP %d", status)
	}
	if got := accessDecisionsIn(b); len(got) != 1 {
		t.Fatalf("queued %d decisions after a redelivery, want 1", len(got))
	}
}

// wellFormedRequest builds a request the door accepts, as both the struct a test
// asserts against and the bytes it signs.
func wellFormedRequest(t *testing.T) (access.Request, []byte) {
	t.Helper()
	scope := access.Scope{Fields: []string{"amount"}}
	hash, err := access.ScopeHash(scope)
	if err != nil {
		t.Fatal(err)
	}
	req := access.Request{
		RequestID: "01a27037-bb50-742c-ae80-5b2b62b0bceb",
		Dataset:   "ledger", Purpose: "read", Scope: scope, ScopeHash: hash,
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return req, raw
}
