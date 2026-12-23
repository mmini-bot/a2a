package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func issueChallengeQuery(t *testing.T, p *delegationpolicy.Policy) dx.IssueQuery {
	t.Helper()
	rule := p.Rules[0]
	callerPub, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil {
		t.Fatal(err)
	}
	pd, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.UUIDv7()
	return dx.IssueQuery{V: 1, Type: dx.IssueQueryType, Domain: p.Domain, Issuer: "b", RuleID: rule.RuleID,
		CallerKID: identity.Fingerprint(callerPub),
		Action: dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: rid, IdempotencyKey: rid,
			SubjectNode: rule.SubjectNode, SubjectAgent: rule.SubjectAgent, RepresentedAgent: rule.RepresentedAgent,
			AudienceNode: rule.AudienceNode, DestinationNode: rule.AudienceNode, DestinationAgent: rule.DestinationAgent,
			Operation: rule.Operation, MessageKind: rule.MessageKind,
			PayloadDigest: "sha256:" + strings.Repeat("12", 32),
			Parameters:    dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}},
		RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: pd,
		ClientNonce: strings.Repeat("ab", 32), CreatedAt: ids.Format(time.Now().UTC())}
}

func TestDelegationIssueChallenge(t *testing.T) {
	var p *delegationpolicy.Policy
	_, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	p = installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		p.Rules[0].Issuer = "b"
		p.Rules[0].IssuerKey = b.pub.SignKey
	})
	store, err := delegationissuance.CreateStore(filepath.Join(b.dataDir, "state", "delegation-issuance"),
		filepath.Join(b.dataDir, "protected", "delegation-issuance.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationIssuerEnabled = true
	b.cfg.DelegationIssuerRuleID = "text"
	issuer, rule, err := b.loadDelegationIssuance()
	if err != nil {
		t.Fatal(err)
	}
	b.delegationIssuance, b.issuanceRule = issuer, rule
	t.Cleanup(func() { _ = issuer.Close() })

	q := issueChallengeQuery(t, p)
	body, _ := json.Marshal(q)
	w := httptest.NewRecorder()
	b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "a", body, &auth.Fields{})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	ch, err := dx.VerifyIssueChallenge(w.Body.Bytes(), b.keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.CheckQueryBindings(&q); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if len(ch.Challenge) != 64 || ch.IssuerKID != b.keys.KeyID() {
		t.Fatalf("challenge: %+v", ch)
	}

	badCases := map[string]func(*dx.IssueQuery){
		"issuer":         func(q *dx.IssueQuery) { q.Issuer = "a" },
		"caller":         func(q *dx.IssueQuery) { q.CallerKID = "sha256:" + strings.Repeat("00", 16) },
		"action":         func(q *dx.IssueQuery) { q.Action.Operation = "send.reply" },
		"request idem":   func(q *dx.IssueQuery) { q.Action.IdempotencyKey = ids.UUIDv7() },
		"heads":          func(q *dx.IssueQuery) { q.PolicySeq++ },
		"stale":          func(q *dx.IssueQuery) { q.CreatedAt = ids.Format(time.Now().Add(-time.Minute).UTC()) },
		"client nonce":   func(q *dx.IssueQuery) { q.ClientNonce = strings.Repeat("AB", 32) },
		"missing action": func(q *dx.IssueQuery) { q.Action.PayloadDigest = "bad" },
	}
	for name, mutate := range badCases {
		t.Run(name, func(t *testing.T) {
			bad := issueChallengeQuery(t, p)
			mutate(&bad)
			raw, _ := json.Marshal(bad)
			rec := httptest.NewRecorder()
			b.handleDelegationIssueChallenge(rec, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "a", raw, &auth.Fields{})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
	rec := httptest.NewRecorder()
	wrongPeer := issueChallengeQuery(t, p)
	raw, _ := json.Marshal(wrongPeer)
	b.handleDelegationIssueChallenge(rec, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "other", raw, &auth.Fields{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong peer status %d", rec.Code)
	}
	b.delegationIssuance = nil
	rec = httptest.NewRecorder()
	b.handleDelegationIssueChallenge(rec, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "a", body, &auth.Fields{})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled status %d", rec.Code)
	}
}

func TestDelegationIssueChallengeDisabledRule(t *testing.T) {
	_, b := capabilityPair(t, nil)
	installProtection(t, b, dp.RequiredFresh)
	installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		p.Rules[0].Issuer = "b"
		p.Rules[0].IssuerKey = b.pub.SignKey
		p.Rules[0].Enabled = false
	})
	store, err := delegationissuance.CreateStore(filepath.Join(b.dataDir, "state", "delegation-issuance"),
		filepath.Join(b.dataDir, "protected", "delegation-issuance.head"), b.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationIssuerEnabled = true
	b.cfg.DelegationIssuerRuleID = "text"
	if s, r, err := b.loadDelegationIssuance(); err == nil || s != nil || r != nil {
		t.Fatalf("disabled rule accepted: %v %v %v", s, r, err)
	}
}
