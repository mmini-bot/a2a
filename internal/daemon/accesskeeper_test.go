package daemon

import (
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// TestKeeperRefusesRedirectsItCannotTrust covers the checks answerRedirect makes
// before it decides anything. Each case is a way a forwarder could try to speak for
// somebody else or to make the Keeper judge something it has no standing over.
func TestKeeperRefusesRedirectsItCannotTrust(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	a.policy = mustPolicy(t, grantingPolicy) // a holds "ledger"
	req, _ := wellFormedRequest(t)

	good := access.Redirect{
		RequestID: req.RequestID, RedirectedBy: b.cfg.NodeID, RedirectReason: "not_holder",
		Request: req, RequestEnvelope: []byte(`{"kind":"access.request"}`),
		RequestFrom: b.cfg.NodeID,
	}
	env := &envelope.Envelope{From: b.cfg.NodeID, Kind: envelope.KindAccessRedirect}

	cases := []struct {
		name string
		mut  func(*access.Redirect)
		env  *envelope.Envelope
	}{
		// The envelope must come from the node the redirect names as forwarder,
		// otherwise anyone could attribute a request to a third party.
		{"forwarder mismatch", func(r *access.Redirect) { r.RedirectedBy = a.cfg.NodeID }, env},
		// A dataset the Keeper does not hold: there is nobody left to answer it.
		{"dataset not held", func(r *access.Redirect) { r.Request.Dataset = "not-mine"; r.Request.ScopeHash = "" }, env},
		// An envelope that does not verify against the requester it names.
		{"bad envelope", func(r *access.Redirect) { r.RequestEnvelope = []byte("not an envelope") }, env},
		// A request id that disagrees with the outer one.
		{"id mismatch", func(r *access.Redirect) {
			r.Request.RequestID = "01a27037-bb50-742c-ae80-5b2b62b0bcef"
		}, env},
	}
	for _, c := range cases {
		red := good
		c.mut(&red)
		plain, err := json.Marshal(red)
		if err != nil {
			t.Fatalf("%s: marshal: %v", c.name, err)
		}
		before := len(queuedOfKind(a, envelope.KindAccessDecision))
		a.answerRedirect(b.cfg.NodeID, c.env, plain)
		after := len(queuedOfKind(a, envelope.KindAccessDecision))
		if after != before {
			t.Errorf("%s: the keeper answered a redirect it should have refused", c.name)
		}
	}
}

// TestKeeperAnswersAProperlySignedRedirect is the positive case, built the way the
// chain really works: b receives a request from a, forwards it with a's original
// envelope, and the Keeper decides on a's behalf.
func TestKeeperAnswersAProperlySignedRedirect(t *testing.T) {
	a, b, _, _ := newWirePair(t)
	a.policy = mustPolicy(t, grantingPolicy)                                     // the keeper holds "ledger"
	b.policy = mustPolicy(t, `{"v":1,"datasets":{"held":{"default":"refuse"}}}`) // b does not

	// a asks b for a dataset b does not hold; b forwards to the keeper, which is a.
	_, reqRaw := wellFormedRequest(t)
	origEnv := signAccess(t, a, b, envelope.KindAccessRequest, reqRaw)
	if status, _ := principalSync(t, a, b, origEnv); status != 200 {
		t.Fatalf("request not accepted by b")
	}
	redirects := queuedOfKind(b, envelope.KindAccessRedirect)
	if len(redirects) != 1 {
		t.Fatalf("b queued %d redirects, want 1", len(redirects))
	}
	// Hand the redirect to the keeper the way the peer path would, keeping b's own
	// signing so the envelope's From matches RedirectedBy.
	redEnv := signAccess(t, b, a, envelope.KindAccessRedirect, payloadOf(t, redirects[0], a))
	if status, _ := principalSync(t, b, a, redEnv); status != 200 {
		t.Fatalf("keeper did not accept the redirect")
	}
	if got := len(queuedOfKind(a, envelope.KindAccessDecision)); got != 1 {
		t.Fatalf("keeper queued %d decisions, want 1", got)
	}
}

// payloadOf opens a queued row with the recipient's own key. It exists because a
// redirect built by b is sealed to the keeper, and the test has to read those bytes
// to re-send them as b would.
func payloadOf(t *testing.T, r *store.OutRecord, recipient *wireNode) []byte {
	t.Helper()
	e, err := envelope.Parse(r.Envelope)
	if err != nil {
		t.Fatalf("queued row is not an envelope: %v", err)
	}
	if e.To != recipient.cfg.NodeID {
		t.Fatalf("row addressed to %q, want %q", e.To, recipient.cfg.NodeID)
	}
	plain, err := envelope.Open(e.Payload, recipient.keys.Enc)
	if err != nil {
		t.Fatalf("row did not open with the recipient's key: %v", err)
	}
	return plain
}
