package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

// newApproverKey makes a human approver key: a plain Ed25519 pair, distinct from the
// node's own keys, which is the point - an approval is the person's decision.
func newApproverKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, sk
}

// rosterWithApprover re-signs the fixture roster with approverPub pinned on approver
// node, and installs it on both nodes. The approver key is a roster field (SPEC 8),
// so the only way to test a real approval is a roster that names one.
func rosterWithApprover(t *testing.T, a, b *wireNode, k *rotKeys, approverNode string, approverPub ed25519.PublicKey) {
	t.Helper()
	// The fixture's signed roster already lists both nodes; Parse gives the entries,
	// and this adds one field to one of them.
	_, raw := a.rs.Current()
	doc, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	set := false
	for i := range doc.Nodes {
		if doc.Nodes[i].ID == approverNode {
			doc.Nodes[i].ApproverKey = identity.SignKeyString(approverPub)
			set = true
		}
	}
	if !set {
		t.Fatalf("approver node %q is not in the roster", approverNode)
	}
	signed, err := roster.Sign(doc, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate},
	}, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*wireNode{a, b} {
		if ok, err := n.rs.Install(signed, nil); err != nil || !ok {
			t.Fatalf("install: ok=%v err=%v", ok, err)
		}
	}
}

// buildApproval signs an access.approval the way a2a approve does.
func buildApproval(t *testing.T, req access.Request, requester, holder string, sk ed25519.PrivateKey, decision string) []byte {
	t.Helper()
	now := time.Now().UTC()
	a := access.ApprovalSigned{
		ApprovalID: ids.UUIDv7(), RequestID: req.RequestID,
		Requester: access.Principal{Node: requester}, Dataset: req.Dataset,
		ScopeHash: req.ScopeHash, Holder: holder, DecidedByHost: holder,
		Decision: decision,
	}
	if decision == "grant" {
		a.NotBefore = ids.Format(now.Add(-time.Minute))
		a.NotAfter = ids.Format(now.Add(time.Hour))
	}
	if err := a.Sign(sk); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// escalationFixture puts a real access.request into b's inbox and returns it. The
// approval tests all start from a request that was actually stored, because that is
// what answerApproval checks the approval against.
func escalationFixture(t *testing.T, a, b *wireNode) (access.Request, []byte) {
	t.Helper()
	req, reqRaw := wellFormedRequest(t)
	if status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 || ans.Reason != "" {
		t.Fatalf("request not accepted: %d %q", status, ans.Reason)
	}
	return req, reqRaw
}

// TestApprovalFromTheRosterKeyIssuesAGrant is the whole path: a person approves, the
// host checks the approver key and the request it names, and issues its own grant.
func TestApprovalFromTheRosterKeyIssuesAGrant(t *testing.T) {
	a, b, k, _ := newWirePair(t)
	// No policy on b: the request is stored, and not answered. The approval is the
	// answer, and it does not need a policy to be honoured.
	pub, sk := newApproverKey(t)
	rosterWithApprover(t, a, b, k, a.cfg.NodeID, pub)

	req, _ := escalationFixture(t, a, b)
	appRaw := buildApproval(t, req, a.cfg.NodeID, a.cfg.NodeID, sk, "grant")

	if status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessApproval, appRaw)); status != 200 || ans.Reason != "" {
		t.Fatalf("approval not accepted: %d %q", status, ans.Reason)
	}
	decisions := queuedOfKind(b, envelope.KindAccessDecision)
	if len(decisions) != 1 {
		t.Fatalf("queued %d decisions after an approval, want 1", len(decisions))
	}
	dec := decodeDecision(t, decisions[0], a)
	if dec.Decision != "grant" || dec.Grant == nil {
		t.Fatalf("decision = %+v, want a grant", dec)
	}
	if dec.Grant.Requester.Node != a.cfg.NodeID {
		t.Errorf("grant requester = %q, want %q", dec.Grant.Requester.Node, a.cfg.NodeID)
	}
}

// TestApprovalWithABadSignatureIsRefused: a node holding an approver key is not the
// approver. The node signs envelopes with its own key; that is not a signature over
// the approval.
func TestApprovalWithABadSignatureIsRefused(t *testing.T) {
	a, b, k, _ := newWirePair(t)
	// No policy on b: the request is stored, and not answered. The approval is the
	// answer, and it does not need a policy to be honoured.
	pub, _ := newApproverKey(t)
	rosterWithApprover(t, a, b, k, a.cfg.NodeID, pub)

	req, _ := escalationFixture(t, a, b)
	// Signed by the node key instead of the approver key.
	appRaw := buildApproval(t, req, a.cfg.NodeID, a.cfg.NodeID, a.keys.Sign, "grant")
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessApproval, appRaw)); status != 200 {
		t.Fatalf("approval not accepted at the door")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Fatalf("queued %d decisions for an approval signed by the wrong key", got)
	}
}

// TestApprovalForADifferentScopeIsRefused: an approval is for the request it names,
// and the scope hash is what says the two are the same question.
func TestApprovalForADifferentScopeIsRefused(t *testing.T) {
	a, b, k, _ := newWirePair(t)
	// No policy on b: the request is stored, and not answered. The approval is the
	// answer, and it does not need a policy to be honoured.
	pub, sk := newApproverKey(t)
	rosterWithApprover(t, a, b, k, a.cfg.NodeID, pub)

	req, _ := escalationFixture(t, a, b)
	// The approval claims a wider scope than the request asked about.
	req.ScopeHash = "sha256:0000"
	appRaw := buildApproval(t, req, a.cfg.NodeID, a.cfg.NodeID, sk, "grant")
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessApproval, appRaw)); status != 200 {
		t.Fatalf("approval not accepted at the door")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Fatalf("queued %d decisions for an approval whose scope does not match", got)
	}
}

// TestApprovalWithAClosedWindowIsRefused: the window the person set is the window.
func TestApprovalWithAClosedWindowIsRefused(t *testing.T) {
	a, b, k, _ := newWirePair(t)
	// No policy on b: the request is stored, and not answered. The approval is the
	// answer, and it does not need a policy to be honoured.
	pub, sk := newApproverKey(t)
	rosterWithApprover(t, a, b, k, a.cfg.NodeID, pub)

	req, _ := escalationFixture(t, a, b)
	now := time.Now().UTC()
	a2 := access.ApprovalSigned{
		ApprovalID: ids.UUIDv7(), RequestID: req.RequestID,
		Requester: access.Principal{Node: a.cfg.NodeID}, Dataset: req.Dataset,
		ScopeHash: req.ScopeHash, Holder: a.cfg.NodeID, DecidedByHost: a.cfg.NodeID,
		Decision:  "grant",
		NotBefore: ids.Format(now.Add(-2 * time.Hour)),
		NotAfter:  ids.Format(now.Add(-time.Hour)),
	}
	if err := a2.Sign(sk); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(a2)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessApproval, raw)); status != 200 {
		t.Fatalf("approval not accepted at the door")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Fatalf("queued %d decisions for an approval whose window has closed", got)
	}
}

// TestApprovalDenialIsAnswered: a person saying no is an answer, and the requester
// hears it instead of waiting on a question that has already been decided.
func TestApprovalDenialIsAnswered(t *testing.T) {
	a, b, k, _ := newWirePair(t)
	// No policy on b: the request is stored, and not answered. The approval is the
	// answer, and it does not need a policy to be honoured.
	pub, sk := newApproverKey(t)
	rosterWithApprover(t, a, b, k, a.cfg.NodeID, pub)

	req, _ := escalationFixture(t, a, b)
	appRaw := buildApproval(t, req, a.cfg.NodeID, a.cfg.NodeID, sk, "refuse")
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessApproval, appRaw)); status != 200 {
		t.Fatalf("approval not accepted at the door")
	}
	if got := len(queuedOfKind(b, envelope.KindAccessDecision)); got != 0 {
		t.Fatalf("a denial queued %d grants", got)
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("a denial queued %d results, want 1", len(results))
	}
	if res := decodeResult(t, results[0], a); res.Outcome != "refused" {
		t.Errorf("outcome = %q, want refused", res.Outcome)
	}
}
