package daemon

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// withHealthyVault configures b to use a local test vault whose /health is 200.
func withHealthyVault(t *testing.T, b *wireNode) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	spki, err := x509.MarshalPKIXPublicKey(srv.Certificate().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(spki)
	b.cfg.Vault = config.VaultConfig{URL: srv.URL, Aud: "vault-test", Pin: "sha256:" + hex.EncodeToString(sum[:])}
}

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
	withHealthyVault(t, b)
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
	// misread as "delivered but empty". It carries an export capability instead.
	if res.Delivered {
		t.Error("result claims data was delivered, but this build attaches none")
	}
	if res.Export == nil {
		t.Fatal("result carries no export ticket")
	}
	if err := res.Export.Validate(); err != nil {
		t.Fatalf("export ticket does not validate: %v", err)
	}
	pub := b.keys.Sign.Public().(ed25519.PublicKey)
	if !res.Export.Verify(pub) {
		t.Error("export ticket signature does not verify with the holder key")
	}
	if res.Export.Holder != b.cfg.NodeID || res.Export.Requester.Node != a.cfg.NodeID {
		t.Errorf("ticket parties = holder %q requester %q", res.Export.Holder, res.Export.Requester.Node)
	}
	if res.Export.Requester.Agent != "" {
		t.Errorf("ticket requester agent = %q, want node-bound (empty agent)", res.Export.Requester.Agent)
	}
	if res.Export.Aud != "vault-test" || res.Export.Dataset == "" || res.Export.ScopeHash == "" {
		t.Errorf("ticket metadata incomplete: aud=%q dataset=%q scope=%q", res.Export.Aud, res.Export.Dataset, res.Export.ScopeHash)
	}
	ticketRaw, _ := json.Marshal(res.Export)
	if strings.Contains(string(ticketRaw), `"sha256"`) {
		t.Error("export ticket must not carry a content hash")
	}
}

// TestRedeemTwiceReturnsOriginalTicket is idempotent retry: the same requester
// replaying the same redeem gets the original unexpired ticket and no second
// ticket is minted. A different requester is still refused (below).
func TestRedeemTwiceReturnsOriginalTicket(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	withHealthyVault(t, b)
	requestID, grantID := grantedID(t, a, b)

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("first redeem not accepted")
	}
	// A different envelope, same grant, same requester: return the original result.
	raw2 := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw2)); status != 200 {
		t.Fatalf("second redeem not accepted at the door")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 2 {
		t.Fatalf("queued %d results, want 2 (one per presentation)", len(results))
	}
	first := decodeResult(t, results[0], a)
	if first.Outcome != "granted" || first.Export == nil {
		t.Fatalf("first result outcome=%q export=%v, want granted with ticket", first.Outcome, first.Export != nil)
	}
	second := decodeResult(t, results[1], a)
	if second.Outcome != "granted" {
		t.Fatalf("second result = %q, want granted (idempotent retry)", second.Outcome)
	}
	if second.Export == nil || second.Export.ExportID != first.Export.ExportID {
		t.Fatalf("idempotent retry minted a different ticket: first=%v second=%v", first.Export, second.Export)
	}
}

// TestRedeemVaultUnavailableDoesNotSpend: without a healthy configured vault the
// holder does not spend the grant and tells the requester it can retry.
func TestRedeemVaultUnavailableDoesNotSpend(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	// Deliberately no vault configured: fail closed without spending.
	requestID, grantID := grantedID(t, a, b)

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("redeem not accepted at the door")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 1 {
		t.Fatalf("queued %d results, want 1", len(results))
	}
	got := decodeResult(t, results[0], a)
	if got.Outcome != "granted" {
		t.Fatalf("outcome = %q, want granted with vault_unavailable detail", got.Outcome)
	}
	if got.Export != nil {
		t.Fatal("vault_unavailable result must not carry an export ticket")
	}
	if got.Detail != vaultUnavailableDetail {
		t.Fatalf("detail = %q, want %q", got.Detail, vaultUnavailableDetail)
	}
	if _, spent := b.st.GrantRedeemed(grantID); spent {
		t.Fatal("vault_unavailable still marked the grant spent")
	}
}

// TestRedeemRetryAfterVaultRestored: a grant left unspent by vault_unavailable can
// be redeemed for a ticket once the vault health endpoint returns.
func TestRedeemRetryAfterVaultRestored(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	requestID, grantID := grantedID(t, a, b)

	raw := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw)); status != 200 {
		t.Fatalf("first redeem not accepted")
	}
	first := decodeResult(t, queuedOfKind(b, envelope.KindAccessResult)[0], a)
	if first.Detail != vaultUnavailableDetail {
		t.Fatalf("first detail = %q, want vault_unavailable", first.Detail)
	}
	withHealthyVault(t, b)
	raw2 := redeemFor(t, requestID, grantID, a.cfg.NodeID)
	if status, _ := principalSync(t, a, b, signAccess(t, a, b, envelope.KindAccessRedeem, raw2)); status != 200 {
		t.Fatalf("retry redeem not accepted")
	}
	results := queuedOfKind(b, envelope.KindAccessResult)
	if len(results) != 2 {
		t.Fatalf("queued %d results, want 2", len(results))
	}
	second := decodeResult(t, results[1], a)
	if second.Outcome != "granted" || second.Export == nil {
		t.Fatalf("retry after vault restored: outcome=%q export=%v", second.Outcome, second.Export != nil)
	}
	if _, spent := b.st.GrantRedeemed(grantID); !spent {
		t.Fatal("successful retry did not spend the grant")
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
