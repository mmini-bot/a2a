package daemon

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// redeemFor builds the access.redeem a requester sends after being granted.
func redeemFor(t *testing.T, requestID, grantID, node string) []byte {
	t.Helper()
	raw, err := json.Marshal(access.Redeem{
		RequestID: requestID, GrantID: grantID,
		RedeemedBy: access.Principal{Node: node},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// grantedID runs a request through the holder and returns the grant id it issued, so a
// redemption test starts from a grant that really exists rather than one it made up.
func grantedID(t *testing.T, a, b *wireNode) (requestID, grantID string) {
	t.Helper()
	b.policy = mustPolicy(t, grantingPolicy)
	req, reqRaw := wellFormedRequest(t)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)); status != 200 {
		t.Fatalf("request not accepted")
	}
	rows := accessDecisionsIn(b)
	if len(rows) != 1 {
		t.Fatalf("holder queued %d decisions, want 1", len(rows))
	}
	dec := decodeDecision(t, rows[0], a)
	if dec.Grant == nil {
		t.Fatal("the decision carried no grant")
	}
	return req.RequestID, dec.Grant.GrantID
}

// TestRedeemSpendsTheGrant is the happy path: a grant the holder issued, presented by
// the node it names, is spent and answered with a result.
func TestRedeemSpendsTheGrant(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	requestID, grantID := grantedID(t, a, b)

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, ans := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 || ans.Reason != "" {
		t.Fatalf("redeem not accepted: %d %q", status, ans.Reason)
	}
	if r, ok := b.st.GrantRedeemed(grantID); !ok {
		t.Fatal("the ledger does not record the grant as spent")
	} else if r.RedeemedBy != a.cfg.NodeID {
		t.Errorf("ledger says %q spent it, want %q", r.RedeemedBy, a.cfg.NodeID)
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("queued %d results, want 1", len(results))
	}
	res := decodeResult(t, results[0], a)
	if res.Outcome != "granted" {
		t.Errorf("outcome = %q, want granted", res.Outcome)
	}
	// This build attaches no data, and says so rather than leaving the field to be
	// misread as "delivered but empty".
	if res.Delivered {
		t.Error("result claims data was delivered, but this build attaches none")
	}
}

// TestRedeemTwiceIsRefused is single-use. The second presentation must not produce a
// second grant, and must say why.
func TestRedeemTwiceIsRefused(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	requestID, grantID := grantedID(t, a, b)

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("first redeem not accepted")
	}
	// A different envelope, same grant: the second use is refused by the ledger.
	raw2 := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw2)); status != 200 {
		t.Fatalf("second redeem not accepted at the door")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 2 {
		t.Fatalf("queued %d results, want 2 (one per presentation)", len(results))
	}
	if got := decodeResult(t, results[0], a); got.Outcome != "granted" {
		t.Errorf("first result = %q, want granted", got.Outcome)
	}
	second := decodeResult(t, results[1], a)
	if second.Outcome != "refused" {
		t.Fatalf("second result = %q, want refused", second.Outcome)
	}
	if second.Detail == "" {
		t.Error("a refusal with no detail leaves the requester unable to act on it")
	}
}

// TestRedeemByAnotherNodeIsRefused: a grant names one requester, and a grant id leaked
// to a third node must not be a grant that node can use.
func TestRedeemByAnotherNodeIsRefused(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	requestID, grantID := grantedID(t, a, b)

	// b issued the grant to a. Present it as though it were b's own: the envelope would
	// come from b and the redeem claims b, so the identity check passes and the
	// requester check is what has to catch it. The handler is called directly because a
	// node does not sync with itself.
	raw := redeemFor(t, requestID, grantID, b.cfg.NodeID)
	b.answerRedeem(b.cfg.NodeID, &envelope.Envelope{From: b.cfg.NodeID, Kind: envelope.KindAccessRedeem}, raw)
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("queued %d results, want 1", len(results))
	}
	if got := decodeResult(t, results[0], b); got.Outcome != "refused" {
		t.Errorf("a grant presented by a node it does not name was %q, want refused", got.Outcome)
	}
	if _, spent := b.st.GrantRedeemed(grantID); spent {
		t.Error("a refused redemption still marked the grant spent")
	}
}

// TestRedeemExpiredGrantIsRefused: a grant past its window is not a grant.
func TestRedeemExpiredGrantIsRefused(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	requestID, grantID := grantedID(t, a, b)

	// Move the recorded window into the past the way time would.
	g, ok := b.st.IssuedGrantByID(grantID)
	if !ok {
		t.Fatal("the issued grant is not on record")
	}
	g.NotAfter = time.Now().UTC().Add(-time.Minute)
	if err := b.st.PutIssuedGrant(g); err != nil {
		t.Fatal(err)
	}

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("redeem not accepted at the door")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("queued %d results, want 1", len(results))
	}
	if got := decodeResult(t, results[0], a); got.Outcome != "expired" {
		t.Errorf("outcome = %q, want expired", got.Outcome)
	}
	if _, spent := b.st.GrantRedeemed(grantID); spent {
		t.Error("an expired grant was marked spent")
	}
}

// TestRedeemUnknownGrantIsRefused: a grant id this node never issued has nothing behind
// it to spend.
func TestRedeemUnknownGrantIsRefused(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	b.policy = mustPolicy(t, grantingPolicy)

	raw := redeemFor(t, "01a27037-bb50-742c-ae80-5b2b62b0bceb", "01a27037-bb50-742c-ae80-5b2b62b0bcec", a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("redeem not accepted at the door")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("queued %d results, want 1", len(results))
	}
	if got := decodeResult(t, results[0], a); got.Outcome != "refused" {
		t.Errorf("outcome = %q, want refused", got.Outcome)
	}
}

// decodeResult opens a queued result with the recipient's key.
func decodeResult(t *testing.T, r *store.OutRecord, recipient *wireNode) access.Result {
	t.Helper()
	e, err := envelope.Parse(r.Envelope)
	if err != nil {
		t.Fatalf("queued result is not an envelope: %v", err)
	}
	plain, err := envelope.Open(e.Payload, recipient.keys.Enc)
	if err != nil {
		t.Fatalf("result did not open with the recipient's key: %v", err)
	}
	var res access.Result
	if err := json.Unmarshal(plain, &res); err != nil {
		t.Fatalf("result payload is not a result: %v", err)
	}
	return res
}

var _ = ids.Format
