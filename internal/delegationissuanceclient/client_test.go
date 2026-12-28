package delegationissuanceclient

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestNewQueryAndPreflight(t *testing.T) {
	now := time.Now().UTC()
	pub, caller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := delegationpolicy.Rule{RuleID: "text", Enabled: true, Issuer: "b", IssuerKey: identity.SignKeyString(issuer),
		CallerKey: identity.SignKeyString(pub), SubjectNode: "a", SubjectAgent: "caller", RepresentedAgent: "operator",
		AudienceNode: "b", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh"}
	digest := "sha256:" + strings.Repeat("ab", 32)
	p := delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example", Seq: 1, RosterSeq: 1, RosterDigest: digest,
		IssuedAt: ids.Format(now.Add(-time.Minute)), NotAfter: ids.Format(now.Add(time.Minute)), Rules: []delegationpolicy.Rule{r}}
	id := ids.UUIDv7()
	a := dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: id, IdempotencyKey: id, SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
		Operation: r.Operation, MessageKind: r.MessageKind, PayloadDigest: digest, Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}}
	q, err := NewQuery(&p, &r, caller, a, "", "", now)
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewQuery(&p, &r, caller, a, id, "", now)
	if err != nil || again.ClientNonce == q.ClientNonce {
		t.Fatal("nonce", err)
	}
	nonce := strings.Repeat("01", 32)
	fixed, err := NewQuery(&p, &r, caller, a, id, nonce, now)
	if err != nil || fixed.ClientNonce != nonce {
		t.Fatal("fixed nonce", err)
	}
	reject := func(p delegationpolicy.Policy, r delegationpolicy.Rule, key ed25519.PrivateKey, a dx.Action, id, nonce string) {
		t.Helper()
		if got, err := NewQuery(&p, &r, key, a, id, nonce, now); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("expected invalid query", err)
		}
	}
	reject(p, r, caller, a, ids.UUIDv7(), "")
	reject(p, r, caller, a, id, strings.Repeat("A", 64))
	reject(p, r, caller, a, id, "ab")
	reject(p, r, other, a, id, nonce)
	reject(p, r, nil, a, id, nonce)
	for _, change := range []func(*dx.Action){
		func(a *dx.Action) { a.Domain = "other" }, func(a *dx.Action) { a.SubjectAgent = "other" },
		func(a *dx.Action) { a.IdempotencyKey = ids.UUIDv7() }, func(a *dx.Action) { a.MessageKind = "msg.task" },
		func(a *dx.Action) { a.PayloadDigest = "bad" }, func(a *dx.Action) { a.DestinationAgent = "other" },
	} {
		bad := a
		change(&bad)
		reject(p, r, caller, bad, id, nonce)
	}
	badRule := r
	badRule.MaxLifetimeSeconds++
	reject(p, badRule, caller, a, id, nonce)
	badRule.Enabled = false
	badPolicy := p
	badPolicy.Rules = []delegationpolicy.Rule{badRule}
	reject(badPolicy, badRule, caller, a, id, nonce)
	for _, change := range []func(*delegationpolicy.Policy){
		func(p *delegationpolicy.Policy) { p.NotAfter = ids.Format(now) }, func(p *delegationpolicy.Policy) { p.IssuedAt = ids.Format(now.Add(3 * time.Second)) },
		func(p *delegationpolicy.Policy) { p.Seq = 0 }, func(p *delegationpolicy.Policy) { p.RosterSeq = 0 },
	} {
		bad := p
		change(&bad)
		reject(bad, r, caller, a, id, nonce)
	}
	calls := 0
	transport := func(context.Context, string, []byte) ([]byte, error) { calls++; return nil, context.DeadlineExceeded }
	check := func(q *dx.IssueQuery, key ed25519.PublicKey, want error) {
		t.Helper()
		if got, err := Issue(t.Context(), q, &p, &r, caller, key, func() time.Time { return now }, transport); got != nil || !errors.Is(err, want) {
			t.Fatal("issue", err)
		}
	}
	check(nil, issuer, ErrInvalid)
	check(q, pub, ErrInvalid)
	for _, change := range []func(*dx.IssueQuery){
		func(q *dx.IssueQuery) { q.CreatedAt = ids.Format(now.Add(-6 * time.Second)) },
		func(q *dx.IssueQuery) { q.PolicySeq++ }, func(q *dx.IssueQuery) { q.ClientNonce = "" },
		func(q *dx.IssueQuery) { q.Action.RepresentedAgent = "other" }, func(q *dx.IssueQuery) { q.CallerKID = identity.Fingerprint(issuer) },
	} {
		bad := *q
		change(&bad)
		check(&bad, issuer, ErrInvalid)
	}
	if calls != 0 {
		t.Fatal("invalid input reached transport")
	}
	check(q, issuer, ErrTransport)
	if calls != 1 {
		t.Fatal("unexpected retry")
	}
}

func TestNewQueryRandReadFailure(t *testing.T) {
	now := time.Now().UTC()
	pub, caller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := delegationpolicy.Rule{RuleID: "text", Enabled: true, Issuer: "b", IssuerKey: identity.SignKeyString(issuer),
		CallerKey: identity.SignKeyString(pub), SubjectNode: "a", SubjectAgent: "caller", RepresentedAgent: "operator",
		AudienceNode: "b", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh"}
	digest := "sha256:" + strings.Repeat("ab", 32)
	p := delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example", Seq: 1, RosterSeq: 1, RosterDigest: digest,
		IssuedAt: ids.Format(now.Add(-time.Minute)), NotAfter: ids.Format(now.Add(time.Minute)), Rules: []delegationpolicy.Rule{r}}
	id := ids.UUIDv7()
	a := dx.Action{V: 1, Type: dx.ActionType, Domain: p.Domain, RequestID: id, IdempotencyKey: id, SubjectNode: r.SubjectNode, SubjectAgent: r.SubjectAgent,
		RepresentedAgent: r.RepresentedAgent, AudienceNode: r.AudienceNode, DestinationNode: r.AudienceNode, DestinationAgent: r.DestinationAgent,
		Operation: r.Operation, MessageKind: r.MessageKind, PayloadDigest: digest, Parameters: dx.Parameters{V: 1, Schema: "text", ContentType: dx.TextContentType}}

	orig := randRead
	defer func() { randRead = orig }()

	wantErr := errors.New("entropy unavailable")
	randRead = func([]byte) (int, error) { return 0, wantErr }
	if got, err := NewQuery(&p, &r, caller, a, "", "", now); got != nil || !errors.Is(err, ErrInvalid) || !errors.Is(err, wantErr) {
		t.Fatalf("expected fail-closed rand error, got (%v, %v)", got, err)
	}

	randRead = func(b []byte) (int, error) { return len(b) / 2, nil }
	if got, err := NewQuery(&p, &r, caller, a, "", "", now); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected fail-closed short read, got (%v, %v)", got, err)
	}

	// Explicit nonce does not invoke randRead.
	called := false
	randRead = func([]byte) (int, error) { called = true; return 0, wantErr }
	nonce := strings.Repeat("01", 32)
	got, err := NewQuery(&p, &r, caller, a, id, nonce, now)
	if err != nil || got == nil || got.ClientNonce != nonce || called {
		t.Fatalf("expected explicit nonce to succeed without randRead, got (%v, %v, called=%v)", got, err, called)
	}
}
