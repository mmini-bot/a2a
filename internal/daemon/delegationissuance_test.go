package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func issueChallengeQuery(t *testing.T, p *delegationpolicy.Policy) dx.IssueQuery {
	t.Helper()
	return issueChallengeQueryForRule(t, p, &p.Rules[0])
}

func issueChallengeQueryForRule(t *testing.T, p *delegationpolicy.Policy, rule *delegationpolicy.Rule) dx.IssueQuery {
	t.Helper()
	callerPub, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil {
		t.Fatal(err)
	}
	pd, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.UUIDv7()
	return dx.IssueQuery{V: 1, Type: dx.IssueQueryType, Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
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

func issueSigningKey(t *testing.T, b *reachNode) ed25519.PrivateKey {
	t.Helper()
	key, err := identity.LoadEd25519(filepath.Join(b.dataDir, "keys", "delegation-issuer.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issueNode(t *testing.T, state dp.State, capPolicy bool) (*reachNode, ed25519.PrivateKey, *ds.Store) {
	t.Helper()
	_, b, caller, status := issuePair(t, state, capPolicy)
	return b, caller, status
}

func issuePair(t *testing.T, state dp.State, capPolicy bool) (*reachNode, *reachNode, ed25519.PrivateKey, *ds.Store) {
	t.Helper()
	pub, caller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := capabilityPair(t, nil)
	installProtection(t, b, state)
	statusKey, err := identity.GenerateCoordinatorKey(filepath.Join(b.dataDir, "keys", "delegation-status.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	statusPub, err := identity.ParseSignKey(statusKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, err := identity.GenerateCoordinatorKey(filepath.Join(b.dataDir, "keys", "delegation-issuer.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	p := installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		p.Rules[0].CallerKey = identity.SignKeyString(pub)
		p.Rules[0].StatusNode, p.Rules[0].StatusKey = "b", statusKey
		if capPolicy {
			p.NotAfter = ids.Format(time.Now().Add(20 * time.Second))
		}
		p.Rules[0].Issuer = "b"
		p.Rules[0].IssuerKey = issuerPub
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
	protection := b.protection
	b.protection = nil
	if _, _, err := b.loadDelegationIssuance(); err == nil {
		t.Fatal("issuer started without protection")
	}
	b.protection = protection
	issuer, rule, err := b.loadDelegationIssuance()
	if err != nil {
		t.Fatal(err)
	}
	b.delegationIssuance, b.issuanceRule = issuer, rule
	t.Cleanup(func() { _ = issuer.Close() })

	status, err := ds.CreateStore(filepath.Join(b.dataDir, "state", "delegation-status"), filepath.Join(b.dataDir, "protected", "delegation-status.head"), b.keys.Sign, ds.Config{Domain: p.Domain, Issuer: "b", RuleID: "text", StatusNode: "b", StatusKID: identity.Fingerprint(statusPub)})
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Close(); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationStatusEnabled = true
	b.cfg.DelegationStatusRuleID = "text"
	status, err = b.loadDelegationStatus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = status.Close() })
	b.delegationStatus = status
	a.delegationPolicy = b.delegationPolicy
	return a, b, caller, status
}

func TestDelegationIssueChallenge(t *testing.T) {
	b, _, _ := issueNode(t, dp.RequiredFresh, false)
	p := b.delegationPolicy
	q := issueChallengeQuery(t, p)
	body, _ := json.Marshal(q)
	w := httptest.NewRecorder()
	b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), q.Action.SubjectNode, body, &auth.Fields{})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	issuerSigner := issueSigningKey(t, b)
	issuerPub := issuerSigner.Public().(ed25519.PublicKey)
	ch, err := dx.VerifyIssueChallenge(w.Body.Bytes(), issuerPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.CheckQueryBindings(&q); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if len(ch.Challenge) != 64 || ch.IssuerKID != identity.Fingerprint(issuerPub) {
		t.Fatalf("challenge: %+v", ch)
	}
	if issuerPub.Equal(b.keys.Sign.Public().(ed25519.PublicKey)) {
		t.Fatal("issuer key must differ from node key")
	}
	if _, err := dx.VerifyIssueChallenge(w.Body.Bytes(), b.keys.Sign.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("challenge verified with node key")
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

func TestDelegationIssuanceDedicatedKey(t *testing.T) {
	newIssuer := func(t *testing.T) *reachNode {
		t.Helper()
		_, b := capabilityPair(t, nil)
		installProtection(t, b, dp.RequiredFresh)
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
		return b
	}
	authorize := func(t *testing.T, b *reachNode, issuerKey string) {
		t.Helper()
		installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
			p.Rules[0].Issuer = "b"
			p.Rules[0].IssuerKey = issuerKey
		})
	}
	freshKey := func(t *testing.T) string {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(pub)
	}
	refuse := func(t *testing.T, b *reachNode) {
		t.Helper()
		if s, r, err := b.loadDelegationIssuance(); err == nil || s != nil || r != nil {
			t.Fatalf("accepted issuer key: %v %v %v", s, r, err)
		}
		if b.issuerSigningKey != nil {
			t.Fatal("refused issuer key was stored")
		}
	}
	keyPath := func(b *reachNode) string {
		return filepath.Join(b.dataDir, "keys", "delegation-issuer.ed25519")
	}

	t.Run("missing key", func(t *testing.T) {
		b := newIssuer(t)
		authorize(t, b, freshKey(t))
		refuse(t, b)
	})
	t.Run("policy mismatch", func(t *testing.T) {
		b := newIssuer(t)
		authorize(t, b, freshKey(t))
		if _, err := identity.GenerateCoordinatorKey(keyPath(b)); err != nil {
			t.Fatal(err)
		}
		refuse(t, b)
	})
	t.Run("node key", func(t *testing.T) {
		b := newIssuer(t)
		authorize(t, b, b.pub.SignKey)
		nodeKey, err := os.ReadFile(filepath.Join(b.dataDir, "keys", "node.ed25519"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath(b), nodeKey, 0o600); err != nil {
			t.Fatal(err)
		}
		refuse(t, b)
	})
	t.Run("valid", func(t *testing.T) {
		b := newIssuer(t)
		issuerPub, err := identity.GenerateCoordinatorKey(keyPath(b))
		if err != nil {
			t.Fatal(err)
		}
		authorize(t, b, issuerPub)
		store, rule, err := b.loadDelegationIssuance()
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if rule == nil || rule.IssuerKey != issuerPub || b.issuerSigningKey == nil {
			t.Fatalf("issuer key not loaded: %v", rule)
		}
		pub := b.issuerSigningKey.Public().(ed25519.PublicKey)
		if identity.SignKeyString(pub) != issuerPub || pub.Equal(b.keys.Sign.Public().(ed25519.PublicKey)) {
			t.Fatal("unexpected issuer key")
		}
	})
}

func issuePost(b *reachNode, peer string, body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	b.handleDelegationIssue(w, httptest.NewRequest("POST", delegationIssuePath, nil), peer, body, &auth.Fields{})
	return w
}

func signedIssue(t *testing.T, b *reachNode, caller ed25519.PrivateKey) (*dx.IssueRequest, []byte) {
	t.Helper()
	return signedIssueForRule(t, b, caller, &b.delegationPolicy.Rules[0])
}

func signedIssueForRule(t *testing.T, b *reachNode, caller ed25519.PrivateKey, rule *delegationpolicy.Rule) (*dx.IssueRequest, []byte) {
	t.Helper()
	q := issueChallengeQueryForRule(t, b.delegationPolicy, rule)
	body, _ := json.Marshal(q)
	w := httptest.NewRecorder()
	b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), q.Action.SubjectNode, body, &auth.Fields{})
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	req := &dx.IssueRequest{V: 1, Type: dx.IssueRequestType, Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID, CallerKID: q.CallerKID, Query: body, Challenge: w.Body.Bytes(), CreatedAt: ids.Now()}
	raw, err := dx.SignIssueRequest(req, caller)
	if err != nil {
		t.Fatal(err)
	}
	return req, raw
}

func TestDelegationIssueRetries(t *testing.T) {
	for _, state := range []dp.State{dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			capped := state == dp.RequiredBounded
			b, caller, status := issueNode(t, state, capped)
			req, body := signedIssue(t, b, caller)
			results := make(chan *httptest.ResponseRecorder, 4)
			for i := 0; i < cap(results); i++ {
				go func() { results <- issuePost(b, "a", body) }()
			}
			issuerPub := issueSigningKey(t, b).Public().(ed25519.PublicKey)
			var signed []byte
			for i := 0; i < cap(results); i++ {
				w := <-results
				if w.Code != 200 {
					t.Fatal(w.Code, w.Body.String())
				}
				resp, err := dx.VerifyIssueResponse(w.Body.Bytes(), issuerPub)
				if err != nil {
					t.Fatal(err)
				}
				if err := resp.CheckBindings(req); err != nil {
					t.Fatal(err)
				}
				if signed != nil && !bytes.Equal(signed, resp.Credential) {
					t.Fatal("retry changed credential")
				}
				signed = resp.Credential
			}
			c, err := credential.VerifyV2(signed, issuerPub)
			if err != nil {
				t.Fatal(err)
			}
			if c.IssuerKID != identity.Fingerprint(issuerPub) {
				t.Fatal("credential issuer kid", c.IssuerKID)
			}
			start, _ := ids.Parse(c.IssuedAt)
			want := ids.Format(start.Add(time.Minute))
			if capped {
				want = b.delegationPolicy.NotAfter
			}
			if c.NotBefore != c.IssuedAt || c.NotAfter != want {
				t.Fatal(c.NotBefore, c.NotAfter, want)
			}
			stored, digest, err := status.CredentialByRequestID(c.RequestID)
			if err != nil || !bytes.Equal(stored, signed) || digest != fmt.Sprintf("sha256:%x", sha256.Sum256(signed)) {
				t.Fatal("credential lookup", err)
			}
			summary, err := b.apiStatusSummary(nil, status)
			if err != nil || summary.(localapi.DelegationStatusSummary).RecordCount != 1 {
				t.Fatal(summary, err)
			}
			q, s := authorityQueries()
			q.ReceiverNode, q.Issuer, q.ID, q.RequestID, q.CredentialDigest, q.ActionDigest = c.AudienceNode, c.Issuer, c.ID, c.RequestID, digest, c.ActionDigest
			q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest = int64(c.RosterSeq), c.RosterDigest, int64(c.PolicySeq), c.PolicyDigest
			s.ReceiverNode, s.Issuer, s.RosterSeq, s.RosterDigest, s.PolicySeq, s.PolicyDigest = q.ReceiverNode, q.Issuer, q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest
			answer, err := status.StatusResponse(t.Context(), q, time.Now())
			if err != nil || answer.Decision != dx.DecisionActive {
				t.Fatal(answer, err)
			}
			snap, err := status.SnapshotResponse(t.Context(), s, time.Now())
			if err != nil || len(snap.ActiveCredentials) != 1 || snap.ActiveCredentials[0].CredentialDigest != digest {
				t.Fatal(snap, err)
			}
			statusPub, err := b.statusVerificationKey("b", q.Domain, q.Issuer, q.RuleID)
			if err != nil || statusPub.Equal(issuerPub) {
				t.Fatal("expected separate status key", err)
			}
			for _, path := range []string{delegationStatusPath, delegationSnapshotPath} {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("POST", path, nil)
				if path == delegationStatusPath {
					body, _ := json.Marshal(q)
					b.handleDelegationStatus(w, r, q.ReceiverNode, body, &auth.Fields{})
					_, err = dx.VerifyStatusResponse(w.Body.Bytes(), statusPub)
				} else {
					body, _ := json.Marshal(s)
					b.handleDelegationSnapshot(w, r, s.ReceiverNode, body, &auth.Fields{})
					_, err = dx.VerifySnapshotResponse(w.Body.Bytes(), statusPub)
				}
				if w.Code != 200 || err != nil {
					t.Fatal(path, w.Code, err)
				}
			}
			signedAt, _ := ids.Parse(req.CreatedAt)
			req.CreatedAt = ids.Format(signedAt.Add(time.Millisecond))
			changed, err := dx.SignIssueRequest(req, caller)
			if err != nil {
				t.Fatal(err)
			}
			if w := issuePost(b, "a", changed); w.Code != 409 {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestDelegationIssueRefusals(t *testing.T) {
	b, key, status := issueNode(t, dp.RequiredFresh, false)
	issuerSigner := issueSigningKey(t, b)
	req, raw := signedIssue(t, b, key)
	check := func(peer string, body []byte, code int) {
		t.Helper()
		w := issuePost(b, peer, body)
		if w.Code != code {
			t.Fatalf("want %d, got %d %s", code, w.Code, w.Body.String())
		}
		if count, err := status.RecordCount(); err != nil || count != 0 {
			t.Fatal(count, err)
		}
	}
	check("other", raw, 400)
	for name, mutate := range map[string]func(*dx.IssueRequest){
		"signature": func(r *dx.IssueRequest) { r.Sig = strings.Repeat("A", 86) + "==" },
		"issuer":    func(r *dx.IssueRequest) { r.Issuer = "other" },
		"rule":      func(r *dx.IssueRequest) { r.RuleID = "other" },
		"caller":    func(r *dx.IssueRequest) { r.CallerKID = b.keys.KeyID() },
		"domain":    func(r *dx.IssueRequest) { r.Domain = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := *req
			mutate(&bad)
			body, _ := json.Marshal(bad)
			if w := issuePost(b, "a", body); w.Code != 400 {
				t.Fatal(w.Code)
			}
		})
	}
	for _, name := range []string{"expired challenge", "future challenge", "stale query", "action", "heads"} {
		t.Run(name, func(t *testing.T) {
			bad := *req
			ch, _ := dx.ParseIssueChallenge(req.Challenge)
			q, _ := dx.ParseIssueQuery(req.Query)
			now := time.Now()
			switch name {
			case "expired challenge":
				ch.IssuedAt, ch.NotAfter = ids.Format(now.Add(-3*time.Second)), ids.Format(now.Add(-time.Second))
			case "future challenge":
				ch.IssuedAt, ch.NotAfter = ids.Format(now.Add(time.Minute)), ids.Format(now.Add(70*time.Second))
			case "stale query":
				q.CreatedAt = ids.Format(now.Add(-time.Minute))
			case "action":
				q.Action.DestinationAgent = "other"
			case "heads":
				q.PolicySeq++
				ch.PolicySeq = q.PolicySeq
			}
			ch.ActionDigest, _ = q.Action.Digest()
			ch.RequestDigest, _ = q.Digest()
			bad.Query, _ = json.Marshal(q)
			var err error
			bad.Challenge, err = dx.SignIssueChallenge(ch, issuerSigner)
			if err != nil {
				t.Fatal(err)
			}
			body, err := dx.SignIssueRequest(&bad, key)
			if err != nil {
				t.Fatal(err)
			}
			if w := issuePost(b, "a", body); w.Code != 400 {
				t.Fatal(w.Code)
			}
		})
	}
	b.delegationStatus = nil
	check("a", raw, 503)
	b.delegationStatus = status
	p := b.delegationPolicy
	refuseBoth := func() {
		t.Helper()
		check("a", raw, 503)
		w := httptest.NewRecorder()
		b.handleDelegationIssueChallenge(w, httptest.NewRequest("POST", delegationIssueChallengePath, nil), "a", req.Query, &auth.Fields{})
		if w.Code != 503 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	start, end := p.IssuedAt, p.NotAfter
	p.IssuedAt = ids.Format(time.Now().Add(time.Minute))
	refuseBoth()
	p.IssuedAt = start
	p.NotAfter = ids.Format(time.Now().Add(-time.Minute))
	refuseBoth()
	p.NotAfter = end
	p.Rules[0].Enabled = false
	refuseBoth()
	p.Rules[0].Enabled = true
	original := b.protection
	for _, state := range []dp.State{dp.Disabled, dp.Observe} {
		_, other := capabilityPair(t, nil)
		installProtection(t, other, state)
		b.protection = other.protection
		refuseBoth()
	}
	b.protection = original
	if err := status.SetRuleEnabled(false); err != nil {
		t.Fatal(err)
	}
	w := issuePost(b, "a", raw)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled status rule = %d: %s", w.Code, w.Body.String())
	}
	signedRefusal, err := dx.ParseDelegationError(w.Body.Bytes())
	if err != nil || signedRefusal.Code != dx.ErrorCodeRevoked || signedRefusal.Retryable {
		t.Fatalf("refusal body = %+v, %v", signedRefusal, err)
	}
	if count, err := status.RecordCount(); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	ch, _ := dx.ParseIssueChallenge(req.Challenge)
	if err := b.delegationIssuance.ConsumeChallenge(ch.Challenge, ch.RequestID, time.Now()); !errors.Is(err, delegationissuance.ErrConsumed) {
		t.Fatalf("refused challenge consume: %v", err)
	}
	if err := status.SetRuleEnabled(true); err != nil {
		t.Fatal(err)
	}
	// A persisted refusal is re-served even after the rule is re-enabled.
	w = issuePost(b, "a", raw)
	if w.Code != http.StatusForbidden {
		t.Fatal(w.Code, w.Body.String())
	}
	req2, raw2 := signedIssue(t, b, key)
	ch2, _ := dx.ParseIssueChallenge(req2.Challenge)
	if err := b.delegationIssuance.ConsumeChallenge(ch2.Challenge, ch2.RequestID, time.Now()); err != nil {
		t.Fatal(err)
	}
	check("a", raw2, 400)
	req3, raw3 := signedIssue(t, b, key)
	if _, created, err := delegationissuance.Issue(b.delegationIssuance, req3, time.Now()); err != nil || !created {
		t.Fatal(created, err)
	}
	check("a", raw3, 503)
}

func TestDelegationIssueRequestTimeAndRosterLock(t *testing.T) {
	b, key, status := issueNode(t, dp.RequiredFresh, false)
	for name, offset := range map[string]time.Duration{"stale": -time.Minute, "future": time.Minute} {
		t.Run(name, func(t *testing.T) {
			req, _ := signedIssue(t, b, key)
			req.CreatedAt = ids.Format(time.Now().Add(offset).UTC())
			body, err := dx.SignIssueRequest(req, key)
			if err != nil {
				t.Fatal(err)
			}
			if w := issuePost(b, "a", body); w.Code != 400 {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			if count, err := status.RecordCount(); err != nil || count != 0 {
				t.Fatal(count, err)
			}
		})
	}

	_, raw := signedIssue(t, b, key)
	b.delegationAuthMu.Lock()
	issueDone := make(chan int, 1)
	go func() { issueDone <- issuePost(b, "a", raw).Code }()
	rosterDone := make(chan struct{}, 1)
	go func() { b.installRoster([]byte("invalid"), nil, "test"); rosterDone <- struct{}{} }()
	select {
	case code := <-issueDone:
		t.Fatalf("issue bypassed roster lock: %d", code)
	case <-rosterDone:
		t.Fatal("roster install bypassed delegation lock")
	case <-time.After(100 * time.Millisecond):
	}
	b.delegationAuthMu.Unlock()
	if code := <-issueDone; code != 200 {
		t.Fatal(code)
	}
	<-rosterDone

	segmentDone := make(chan struct{}, 1)
	b.delegationAuthMu.Lock()
	go func() {
		b.applyRosterSegment("a", &exchange.RosterSegment{Versions: []json.RawMessage{json.RawMessage("invalid")}})
		segmentDone <- struct{}{}
	}()
	select {
	case <-segmentDone:
		t.Fatal("roster segment bypassed delegation lock")
	case <-time.After(100 * time.Millisecond):
	}
	b.delegationAuthMu.Unlock()
	<-segmentDone
}
