package delegationexchange

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

type ifixture struct {
	pub ed25519.PublicKey
	key ed25519.PrivateKey
	qs  IssueQuery
	ch  IssueChallenge
}

func newIssueFixture(t *testing.T) ifixture {
	t.Helper()
	pub, key := newKey(t)
	act := newTextAction(t)
	q := IssueQuery{
		V:            Version,
		Type:         IssueQueryType,
		Domain:       act.Domain,
		Issuer:       "hub",
		RuleID:       "rule-text",
		CallerKID:    "sha256:" + strings.Repeat("1a", 16),
		Action:       act,
		RosterSeq:    7,
		RosterDigest: hexDigest("ab"),
		PolicySeq:    3,
		PolicyDigest: hexDigest("cd"),
		ClientNonce:  strings.Repeat("ef", 32),
		CreatedAt:    "2026-12-20T10:00:00.000Z",
	}
	d, err := q.Digest()
	if err != nil {
		t.Fatalf("query digest: %v", err)
	}
	ad, err := q.Action.Digest()
	if err != nil {
		t.Fatalf("action digest: %v", err)
	}
	ch := IssueChallenge{
		V:             Version,
		Type:          IssueChallengeType,
		Domain:        q.Domain,
		Issuer:        q.Issuer,
		IssuerKID:     identity.Fingerprint(pub),
		SubjectNode:   q.Action.SubjectNode,
		SubjectAgent:  q.Action.SubjectAgent,
		CallerKID:     q.CallerKID,
		RuleID:        q.RuleID,
		RequestDigest: d,
		RequestID:     q.Action.RequestID,
		ActionDigest:  ad,
		RosterSeq:     q.RosterSeq,
		RosterDigest:  q.RosterDigest,
		PolicySeq:     q.PolicySeq,
		PolicyDigest:  q.PolicyDigest,
		ClientNonce:   q.ClientNonce,
		Challenge:     strings.Repeat("12", 32),
		IssuedAt:      "2026-12-20T10:00:05.000Z",
		NotAfter:      "2026-12-20T10:00:30.000Z",
	}
	return ifixture{pub: pub, key: key, qs: q, ch: ch}
}

func TestIssueQueryParseAndDigest(t *testing.T) {
	f := newIssueFixture(t)
	raw, err := json.Marshal(f.qs)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseIssueQuery(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.Action.RequestID != f.qs.Action.RequestID || q.Action.Operation != "send.text" {
		t.Fatalf("parsed query differs: %+v", q)
	}
	d, err := q.Digest()
	if err != nil || d != f.ch.RequestDigest {
		t.Fatalf("digest: %v %s", err, d)
	}
	// A re-marshaled (whitespace changed) query keeps the digest.
	spaced := []byte(strings.Replace(string(raw), `"v":1`, `"v": 1`, 1))
	q2, err := ParseIssueQuery(spaced)
	if err != nil {
		t.Fatal(err)
	}
	if d2, _ := q2.Digest(); d2 != d {
		t.Fatalf("digest changed with whitespace")
	}
	// White space inside the embedded action does not change the digest either.
	nested := strings.Replace(string(raw), `"payload_digest":"`, `"payload_digest": "`, 1)
	q3, err := ParseIssueQuery([]byte(nested))
	if err != nil {
		t.Fatal(err)
	}
	if d3, _ := q3.Digest(); d3 != d {
		t.Fatalf("digest changed with nested whitespace")
	}
}

func TestIssueQueryStrictShape(t *testing.T) {
	f := newIssueFixture(t)
	raw, _ := json.Marshal(f.qs)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = true
	expectIssueQueryRefused(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = f.qs.Domain
	delete(bad, "domain")
	expectIssueQueryRefused(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range issueQMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectIssueQueryRefused(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectIssueQueryRefused(t, "null "+name, mustJSON(t, bad))
	}
	bad = clone(t, doc)
	bad["action"] = "not-an-object"
	expectIssueQueryRefused(t, "string action", mustJSON(t, bad))

	// The embedded action is validated as an action.
	bad = clone(t, doc)
	act := clone(t, doc["action"].(map[string]any))
	act["payload_digest"] = "sha256:12"
	bad["action"] = act
	expectIssueQueryRefused(t, "bad nested action digest", mustJSON(t, bad))

	bad = clone(t, doc)
	act = clone(t, doc["action"].(map[string]any))
	act["Domain"] = "evil.test"
	bad["action"] = act
	expectIssueQueryRefused(t, "nested action domain case", mustJSON(t, bad))

	bad = clone(t, doc)
	act = clone(t, doc["action"].(map[string]any))
	act["domain"] = "other.test"
	bad["action"] = act
	expectIssueQueryRefused(t, "nested action domain differs", mustJSON(t, bad))

	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectIssueQueryRefused(t, "duplicate member", []byte(dup))
	expectIssueQueryRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...))
}

func TestIssueQueryValidation(t *testing.T) {
	f := newIssueFixture(t)
	cases := []struct {
		name string
		fn   func(q *IssueQuery)
	}{
		{"version", func(q *IssueQuery) { q.V = 2 }},
		{"type", func(q *IssueQuery) { q.Type = IssueChallengeType }},
		{"empty domain", func(q *IssueQuery) { q.Domain = ""; q.Action.Domain = "" }},
		{"bad issuer", func(q *IssueQuery) { q.Issuer = "Hub_1" }},
		{"empty rule", func(q *IssueQuery) { q.RuleID = "" }},
		{"bad caller kid", func(q *IssueQuery) { q.CallerKID = "sha256:abc" }},
		{"zero roster seq", func(q *IssueQuery) { q.RosterSeq = 0 }},
		{"negative roster seq", func(q *IssueQuery) { q.RosterSeq = -1 }},
		{"bad roster digest", func(q *IssueQuery) { q.RosterDigest = "sha256:12" }},
		{"zero policy seq", func(q *IssueQuery) { q.PolicySeq = 0 }},
		{"negative policy seq", func(q *IssueQuery) { q.PolicySeq = -1 }},
		{"bad policy digest", func(q *IssueQuery) { q.PolicyDigest = "sha256:12" }},
		{"short client nonce", func(q *IssueQuery) { q.ClientNonce = strings.Repeat("ef", 31) }},
		{"uppercase client nonce", func(q *IssueQuery) { q.ClientNonce = strings.ToUpper(q.ClientNonce) }},
		{"bad created_at", func(q *IssueQuery) { q.CreatedAt = "2026-12-20T10:00:00Z" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := f.qs
			c.fn(&q)
			if _, err := ParseIssueQuery(mustJSON(t, q)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %s: %v", c.name, err)
			}
		})
	}
}

func (f ifixture) signedChallenge(t *testing.T) []byte {
	t.Helper()
	raw, err := SignIssueChallenge(&f.ch, f.key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func TestIssueChallengeSignVerify(t *testing.T) {
	f := newIssueFixture(t)
	raw := f.signedChallenge(t)
	c, err := ParseIssueChallenge(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := VerifyIssueChallenge(raw, f.pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := c.CheckQueryBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	otherPub, _ := newKey(t)
	if _, err := VerifyIssueChallenge(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: %v", err)
	}
	_, otherKey := newKey(t)
	if _, err := SignIssueChallenge(&f.ch, otherKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key: %v", err)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["challenge"] = strings.Repeat("34", 32)
	tampered := mustJSON(t, doc)
	if _, err := ParseIssueChallenge(tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIssueChallenge(tampered, f.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered challenge verification: %v", err)
	}
}

func TestIssueChallengeStrictShape(t *testing.T) {
	f := newIssueFixture(t)
	raw := f.signedChallenge(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectIssueChallengeRefused(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = f.ch.Domain
	delete(bad, "domain")
	expectIssueChallengeRefused(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range issueCMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectIssueChallengeRefused(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectIssueChallengeRefused(t, "null "+name, mustJSON(t, bad))
	}
	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectIssueChallengeRefused(t, "duplicate member", []byte(dup))
	expectIssueChallengeRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...))
}

func TestIssueChallengeValidation(t *testing.T) {
	f := newIssueFixture(t)
	cases := []struct {
		name string
		fn   func(c *IssueChallenge)
	}{
		{"version", func(c *IssueChallenge) { c.V = 2 }},
		{"type", func(c *IssueChallenge) { c.Type = IssueQueryType }},
		{"empty domain", func(c *IssueChallenge) { c.Domain = "" }},
		{"bad issuer", func(c *IssueChallenge) { c.Issuer = "Hub_1" }},
		{"bad subject node", func(c *IssueChallenge) { c.SubjectNode = "" }},
		{"bad subject agent", func(c *IssueChallenge) { c.SubjectAgent = "Agent A" }},
		{"bad issuer kid", func(c *IssueChallenge) { c.IssuerKID = "sha256:abc" }},
		{"bad caller kid", func(c *IssueChallenge) { c.CallerKID = "sha256:abc" }},
		{"empty rule", func(c *IssueChallenge) { c.RuleID = "" }},
		{"bad request digest", func(c *IssueChallenge) { c.RequestDigest = "sha256:12" }},
		{"bad action digest", func(c *IssueChallenge) { c.ActionDigest = "sha256:12" }},
		{"bad request id", func(c *IssueChallenge) { c.RequestID = "nope" }},
		{"uppercase request id", func(c *IssueChallenge) { c.RequestID = strings.ToUpper(c.RequestID) }},
		{"zero roster seq", func(c *IssueChallenge) { c.RosterSeq = 0 }},
		{"negative roster seq", func(c *IssueChallenge) { c.RosterSeq = -1 }},
		{"bad roster digest", func(c *IssueChallenge) { c.RosterDigest = "sha256:12" }},
		{"zero policy seq", func(c *IssueChallenge) { c.PolicySeq = 0 }},
		{"negative policy seq", func(c *IssueChallenge) { c.PolicySeq = -1 }},
		{"bad policy digest", func(c *IssueChallenge) { c.PolicyDigest = "sha256:12" }},
		{"bad client nonce", func(c *IssueChallenge) { c.ClientNonce = strings.Repeat("ef", 31) }},
		{"bad challenge", func(c *IssueChallenge) { c.Challenge = strings.Repeat("ZZ", 32) }},
		{"bad issued_at", func(c *IssueChallenge) { c.IssuedAt = "2026-12-20T10:00:05Z" }},
		{"not_after equals issued_at", func(c *IssueChallenge) { c.NotAfter = c.IssuedAt }},
		{"lifetime over 30 seconds", func(c *IssueChallenge) { c.NotAfter = "2026-12-20T10:00:35.001Z" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc := f.ch
			c.fn(&cc)
			if _, err := SignIssueChallenge(&cc, f.key); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %s: %v", c.name, err)
			}
		})
	}
	// Exactly 30 seconds is allowed.
	cc := f.ch
	cc.NotAfter = "2026-12-20T10:00:35.000Z"
	if _, err := SignIssueChallenge(&cc, f.key); err != nil {
		t.Fatalf("30 second lifetime refused: %v", err)
	}
}

func TestIssueChallengeBindings(t *testing.T) {
	f := newIssueFixture(t)
	raw := f.signedChallenge(t)
	c, err := VerifyIssueChallenge(raw, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckQueryBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if err := c.CheckQueryBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query accepted: %v", err)
	}
	mutations := []struct {
		name string
		fn   func(c *IssueChallenge)
	}{
		{"request digest", func(c *IssueChallenge) { c.RequestDigest = hexDigest("98") }},
		{"domain", func(c *IssueChallenge) { c.Domain = "other.test" }},
		{"issuer", func(c *IssueChallenge) { c.Issuer = "node-c" }},
		{"rule", func(c *IssueChallenge) { c.RuleID = "rule-other" }},
		{"caller kid", func(c *IssueChallenge) { c.CallerKID = "sha256:" + strings.Repeat("1b", 16) }},
		{"subject node", func(c *IssueChallenge) { c.SubjectNode = "node-c" }},
		{"subject agent", func(c *IssueChallenge) { c.SubjectAgent = "agent-c" }},
		{"request id", func(c *IssueChallenge) { c.RequestID = ids.UUIDv7() }},
		{"action digest", func(c *IssueChallenge) { c.ActionDigest = hexDigest("97") }},
		{"roster seq", func(c *IssueChallenge) { c.RosterSeq = 8 }},
		{"roster digest", func(c *IssueChallenge) { c.RosterDigest = hexDigest("96") }},
		{"policy seq", func(c *IssueChallenge) { c.PolicySeq = 4 }},
		{"policy digest", func(c *IssueChallenge) { c.PolicyDigest = hexDigest("95") }},
		{"client nonce", func(c *IssueChallenge) { c.ClientNonce = strings.Repeat("34", 32) }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			cc := *c
			m.fn(&cc)
			if err := cc.CheckQueryBindings(&f.qs); !errors.Is(err, ErrInvalid) {
				t.Fatalf("binding %s accepted: %v", m.name, err)
			}
		})
	}
}

func expectIssueQueryRefused(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseIssueQuery(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: accepted or wrong error: %v", name, err)
	}
}

func expectIssueChallengeRefused(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseIssueChallenge(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: accepted or wrong error: %v", name, err)
	}
}

func TestIdentityText(t *testing.T) {
	v := newIssueFixture(t).qs
	v.Domain, v.RuleID = "example.test", "rule-1"
	v.Action.Domain = v.Domain
	if err := v.validate(); err != nil {
		t.Fatal(err)
	}
	limit := strings.Repeat("\u00e9", 64) // 128 bytes
	for field, target := range map[string]*string{"domain": &v.Domain, "rule_id": &v.RuleID} {
		original := *target
		for _, value := range []string{"", "\xff", "a b", "a\tb", "a\x00b", "a\u2003b", "a\u00a0b", "a\u3000b", "a\u009fb", limit + "a"} {
			*target = value
			v.Action.Domain = v.Domain
			if err := v.validate(); err == nil {
				t.Errorf("accepted %s %q", field, value)
			}
		}
		*target = limit
		v.Action.Domain = v.Domain
		if err := v.validate(); err != nil {
			t.Errorf("128-byte %s: %v", field, err)
		}
		*target = original
		v.Action.Domain = v.Domain
	}
}
