package daemon

import (
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// queuedOfKind returns the rows of one kind node n has queued.
func queuedOfKind(n *wireNode, kind envelope.Kind) []*store.OutRecord {
	var out []*store.OutRecord
	for _, r := range n.st.ListOut(func(*store.OutRecord) bool { return true }) {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

// TestNonHolderForwardsToKeeper is Case B: a node that does not hold the dataset
// forwards the request to the Keeper rather than judging it.
func TestNonHolderForwardsToKeeper(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	// b holds "held" and nothing else. newWirePair makes a the keeper.
	b.policy = mustPolicy(t, `{"v":1,"datasets":{"held":{"default":"refuse"}}}`)

	req, reqRaw := wellFormedRequest(t) // dataset "ledger": not b's
	status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw))
	if status != 200 || ans.Reason != "" {
		t.Fatalf("request not accepted: status=%d reason=%q", status, ans.Reason)
	}

	redirects := queuedOfKind(b, envelope.KindAccessRedirect)
	if len(redirects) != 1 {
		t.Fatalf("queued %d redirects, want 1", len(redirects))
	}
	if redirects[0].Peer != a.cfg.NodeID {
		t.Errorf("redirect addressed to %q, want the keeper %q", redirects[0].Peer, a.cfg.NodeID)
	}
	red := decodeRedirect(t, redirects[0], a)
	if red.RequestID != req.RequestID {
		t.Errorf("redirect names %q, want %q", red.RequestID, req.RequestID)
	}
	if red.RequestFrom != a.cfg.NodeID {
		t.Errorf("redirect says the request came from %q, want %q", red.RequestFrom, a.cfg.NodeID)
	}
	// The original envelope has to travel with it: a signature alone cannot be
	// checked, because there is nothing to check it over.
	if len(red.RequestEnvelope) == 0 {
		t.Error("redirect carried no original envelope")
	}
	if red.RedirectedBy != b.cfg.NodeID {
		t.Errorf("redirected_by = %q, want %q", red.RedirectedBy, b.cfg.NodeID)
	}
	// A redirect must never look like a denial: the requester is told it moved.
	if sts := queuedOfKind(b, envelope.KindAccessStatus); len(sts) != 1 {
		t.Errorf("queued %d status messages, want 1 telling the requester it was forwarded", len(sts))
	}
}

// TestHolderDoesNotForward: a node that holds the dataset answers it, and forwarding
// a request it can answer would hand a peer's data question to a node with no
// standing to answer it.
func TestHolderDoesNotForward(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, grantingPolicy) // holds "ledger"

	req, reqRaw := wellFormedRequest(t) // dataset "ledger", b's
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	if got := queuedOfKind(b, envelope.KindAccessRedirect); len(got) != 0 {
		t.Fatalf("a node holding the dataset forwarded it (%d redirects)", len(got))
	}
	// And it answered.
	if got := queuedOfKind(b, envelope.KindAccessDecision); len(got) != 1 {
		t.Fatalf("queued %d decisions, want 1", len(got))
	}
	_ = req
}

// TestKeeperHasNobodyToForwardTo is the end of the chain. keeperNode excludes this
// node, so the Keeper's lookup has to come back empty - that is what makes a request
// for a dataset the Keeper does not hold a refusal by its own policy instead of a
// message sent in a circle.
func TestKeeperHasNobodyToForwardTo(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	// The fixture makes a the keeper and b an ordinary node.
	if !a.amKeeper() {
		t.Fatal("fixture: a is not the keeper")
	}
	if b.amKeeper() {
		t.Fatal("fixture: b is also the keeper")
	}
	if _, ok := a.keeperNode(); ok {
		t.Fatal("the keeper found a keeper to forward to; a request it cannot answer would loop")
	}
	k, ok := b.keeperNode()
	if !ok {
		t.Fatal("an ordinary node did not find the keeper")
	}
	if k.ID != a.cfg.NodeID {
		t.Fatalf("ordinary node's keeper is %q, want %q", k.ID, a.cfg.NodeID)
	}
}

// TestNoPolicyStillForwardsNothing guards the default: a node with no policy has no
// opinion and no forwarding duty.
func TestNoPolicyStillForwardsNothing(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	if b.policy != nil {
		t.Fatal("fixture has a policy")
	}
	_, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	if got := queuedOfKind(b, envelope.KindAccessRedirect); len(got) != 0 {
		t.Fatalf("a node with no policy forwarded %d requests", len(got))
	}
	if got := queuedOfKind(b, envelope.KindAccessStatus); len(got) != 0 {
		t.Fatalf("a node with no policy sent %d status messages", len(got))
	}
}

// decodeRedirect opens a queued redirect with the recipient's key.
func decodeRedirect(t *testing.T, r *store.OutRecord, recipient *wireNode) access.Redirect {
	t.Helper()
	e, err := envelope.Parse(r.Envelope)
	if err != nil {
		t.Fatalf("queued redirect is not an envelope: %v", err)
	}
	plain, err := envelope.Open(e.Payload, recipient.keys.Enc)
	if err != nil {
		t.Fatalf("redirect did not open with the recipient's key: %v", err)
	}
	var d access.Redirect
	if err := json.Unmarshal(plain, &d); err != nil {
		t.Fatalf("redirect payload is not a redirect: %v", err)
	}
	return d
}
