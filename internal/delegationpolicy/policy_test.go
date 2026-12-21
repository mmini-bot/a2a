package delegationpolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type fixture struct {
	policyKey ed25519.PrivateKey
	policyPub ed25519.PublicKey
	policy    Policy
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return pub, priv
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	policyPub, policyKey := newKey(t)
	issuerPub, _ := newKey(t)
	callerPub, _ := newKey(t)
	statusPub, _ := newKey(t)
	f := fixture{policyKey: policyKey, policyPub: policyPub}
	f.policy = Policy{
		V:            Version,
		Type:         DocType,
		Domain:       "example.test",
		Seq:          1,
		Prev:         "",
		RosterSeq:    7,
		RosterDigest: "sha256:" + strings.Repeat("ab", 32),
		IssuedAt:     "2026-12-20T10:00:00.000Z",
		NotAfter:     "2026-12-21T10:00:00.000Z",
		KeyID:        identity.Fingerprint(policyPub),
		Rules: []Rule{{
			RuleID:             "rule-text",
			Enabled:            true,
			Issuer:             "hub",
			IssuerKey:          identity.SignKeyString(issuerPub),
			SubjectNode:        "node-a",
			SubjectAgent:       "agent-a",
			CallerKey:          identity.SignKeyString(callerPub),
			RepresentedAgent:   "agent-a",
			AudienceNode:       "node-b",
			DestinationAgent:   "agent-b",
			Operation:          "send.text",
			MessageKind:        "msg.text",
			MaxLifetimeSeconds: 60,
			Freshness:          "fresh",
			StatusNode:         "hub",
			StatusKey:          identity.SignKeyString(statusPub),
			MaxDepth:           0,
		}},
	}
	return f
}

func (f fixture) signed(t *testing.T) []byte {
	t.Helper()
	raw, err := Sign(&f.policy, f.policyKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func (f fixture) withRule(t *testing.T, mutate func(r *Rule)) []byte {
	t.Helper()
	p := f.policy
	p.Rules = []Rule{f.policy.Rules[0]}
	mutate(&p.Rules[0])
	raw, err := Sign(&p, f.policyKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func cloneMap(t *testing.T, src map[string]any) map[string]any {
	t.Helper()
	raw := mustJSON(t, src)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func expectRefused(t *testing.T, name string, raw []byte, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := Verify(raw, pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: accepted or wrong error: %v", name, err)
	}
}

func TestSignParseVerify(t *testing.T) {
	f := newFixture(t)
	raw := f.signed(t)
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, canonical) {
		t.Fatal("signed document is not canonical JCS")
	}
	if p, err := Parse(raw); err != nil || p.Seq != 1 || len(p.Rules) != 1 {
		t.Fatalf("parse: %v", err)
	}
	p, err := Verify(raw, f.policyPub)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if p.Rules[0].Operation != "send.text" || p.Rules[0].MaxLifetimeSeconds != 60 {
		t.Fatalf("unexpected rule: %+v", p.Rules[0])
	}
	// A different pinned key must be refused even though the signature is intact.
	otherPub, _ := newKey(t)
	if _, err := Verify(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: got %v", err)
	}
}

func TestVerifyRefusesTampering(t *testing.T) {
	f := newFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["domain"] = "evil.test"
	tampered := mustJSON(t, doc)
	expectRefused(t, "tampered domain", tampered, f.policyPub)
}

func TestWrongKeyIDRefused(t *testing.T) {
	f := newFixture(t)
	_, otherPriv := newKey(t)
	if _, err := Sign(&f.policy, otherPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key: got %v", err)
	}
	p := f.policy
	p.Rules = []Rule{f.policy.Rules[0]}
	p.KeyID = identity.Fingerprint(otherPriv.Public().(ed25519.PublicKey))
	if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key_id: got %v", err)
	}
}

func TestDigestStability(t *testing.T) {
	f := newFixture(t)
	p1, err := Parse(f.signed(t))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := p1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if !digestRe.MatchString(d1) {
		t.Fatalf("bad digest %q", d1)
	}
	// Digest must equal H(JCS(received policy without sig)).
	var doc map[string]any
	if err := json.Unmarshal(f.signed(t), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if want := "sha256:" + hex.EncodeToString(sum[:]); d1 != want {
		t.Fatalf("digest %s does not match received bytes %s", d1, want)
	}
	p2, err := Verify(f.signed(t), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := p2.Digest()
	if d1 != d2 {
		t.Fatalf("digest changed on reparse: %s != %s", d1, d2)
	}
	p := f.policy
	p.Rules = []Rule{f.policy.Rules[0]}
	p.Seq = 2
	p.Prev = d1
	nextRaw, err := Sign(&p, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	p3, err := Verify(nextRaw, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if d3, _ := p3.Digest(); d3 == d1 {
		t.Fatal("digest did not change with the body")
	}
}

func TestStrictDocumentShape(t *testing.T) {
	f := newFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := cloneMap(t, doc)
	bad["extra"] = true
	expectRefused(t, "unknown member", mustJSON(t, bad), f.policyPub)

	bad = cloneMap(t, doc)
	delete(bad, "domain")
	bad["Domain"] = "example.test"
	expectRefused(t, "wrong-case member", mustJSON(t, bad), f.policyPub)

	for _, name := range []string{"v", "type", "seq", "prev", "key_id", "rules", "sig", "domain"} {
		bad = cloneMap(t, doc)
		delete(bad, name)
		expectRefused(t, "missing "+name, mustJSON(t, bad), f.policyPub)
	}
	bad = cloneMap(t, doc)
	bad["domain"] = nil
	expectRefused(t, "null domain", mustJSON(t, bad), f.policyPub)
	bad = cloneMap(t, doc)
	bad["prev"] = nil
	expectRefused(t, "null prev", mustJSON(t, bad), f.policyPub)
	bad = cloneMap(t, doc)
	bad["seq"] = "1"
	expectRefused(t, "string seq", mustJSON(t, bad), f.policyPub)
	bad = cloneMap(t, doc)
	bad["rules"] = map[string]any{}
	expectRefused(t, "object rules", mustJSON(t, bad), f.policyPub)

	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	if dup == string(raw) {
		t.Fatal("duplicate injection failed")
	}
	expectRefused(t, "duplicate member", []byte(dup), f.policyPub)
	expectRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...), f.policyPub)
}

func TestRuleShapeStrict(t *testing.T) {
	f := newFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rule := doc["rules"].([]any)[0].(map[string]any)

	badRule := cloneMap(t, rule)
	badRule["note"] = "x"
	bad := cloneMap(t, doc)
	bad["rules"] = []any{badRule}
	expectRefused(t, "unknown rule member", mustJSON(t, bad), f.policyPub)

	for _, name := range []string{"rule_id", "enabled", "issuer_key", "caller_key", "status_key", "operation", "max_depth"} {
		badRule = cloneMap(t, rule)
		delete(badRule, name)
		bad = cloneMap(t, doc)
		bad["rules"] = []any{badRule}
		expectRefused(t, "rule missing "+name, mustJSON(t, bad), f.policyPub)
	}
	badRule = cloneMap(t, rule)
	badRule["enabled"] = nil
	bad = cloneMap(t, doc)
	bad["rules"] = []any{badRule}
	expectRefused(t, "rule null enabled", mustJSON(t, bad), f.policyPub)
}

func TestBodyValidation(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		fn   func(p *Policy)
	}{
		{"version", func(p *Policy) { p.V = 2 }},
		{"type", func(p *Policy) { p.Type = "delegation.credential" }},
		{"empty domain", func(p *Policy) { p.Domain = "" }},
		{"seq zero", func(p *Policy) { p.Seq = 0 }},
		{"prev on first", func(p *Policy) { p.Prev = "sha256:" + strings.Repeat("cd", 32) }},
		{"bad prev", func(p *Policy) { p.Seq = 2; p.Prev = "sha256:xyz" }},
		{"roster seq zero", func(p *Policy) { p.RosterSeq = 0 }},
		{"bad roster digest", func(p *Policy) { p.RosterDigest = "sha256:12" }},
		{"bad issued_at", func(p *Policy) { p.IssuedAt = "2026-12-20 10:00:00" }},
		{"issued_at without ms", func(p *Policy) { p.IssuedAt = "2026-12-20T10:00:00Z" }},
		{"not_after equals issued", func(p *Policy) { p.NotAfter = p.IssuedAt }},
		{"bad key id", func(p *Policy) { p.KeyID = "sha256:zz" }},
		{"no rules", func(p *Policy) { p.Rules = nil }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := f.policy
			p.Rules = []Rule{f.policy.Rules[0]}
			c.fn(&p)
			if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Sign accepted %s: %v", c.name, err)
			}
		})
	}
}

func TestRuleValidation(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		fn   func(r *Rule)
	}{
		{"empty rule id", func(r *Rule) { r.RuleID = "" }},
		{"bad issuer node", func(r *Rule) { r.Issuer = "Bad_Node" }},
		{"bad subject node", func(r *Rule) { r.SubjectNode = "" }},
		{"bad audience node", func(r *Rule) { r.AudienceNode = "node b" }},
		{"bad status node", func(r *Rule) { r.StatusNode = "HUB" }},
		{"bad subject agent", func(r *Rule) { r.SubjectAgent = "Agent A" }},
		{"bad represented agent", func(r *Rule) { r.RepresentedAgent = "" }},
		{"bad destination agent", func(r *Rule) { r.DestinationAgent = "a/b" }},
		{"issuer equals subject", func(r *Rule) { r.Issuer = r.SubjectNode }},
		{"uppercase key", func(r *Rule) { r.IssuerKey = strings.ToUpper(r.IssuerKey) }},
		{"key without prefix", func(r *Rule) { r.CallerKey = strings.TrimPrefix(r.CallerKey, "ed25519:") }},
		{"short key", func(r *Rule) { r.StatusKey = "ed25519:" + strings.Repeat("ab", 31) }},
		{"caller key repeats issuer key", func(r *Rule) { r.CallerKey = r.IssuerKey }},
		{"status key repeats caller key", func(r *Rule) { r.StatusKey = r.CallerKey }},
		{"unknown operation", func(r *Rule) { r.Operation = "send.file" }},
		{"kind mismatch", func(r *Rule) { r.MessageKind = "msg.task" }},
		{"bounded task", func(r *Rule) {
			r.Operation = "send.task"
			r.MessageKind = "msg.task"
			r.Freshness = "bounded"
		}},
		{"unknown freshness", func(r *Rule) { r.Freshness = "disabled" }},
		{"lifetime zero", func(r *Rule) { r.MaxLifetimeSeconds = 0 }},
		{"lifetime over 120", func(r *Rule) { r.MaxLifetimeSeconds = 121 }},
		{"max depth one", func(r *Rule) { r.MaxDepth = 1 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := f.policy
			p.Rules = []Rule{f.policy.Rules[0]}
			c.fn(&p.Rules[0])
			if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Sign accepted %s: %v", c.name, err)
			}
		})
	}
	// A bounded send.text rule is accepted.
	if _, err := Sign(&Policy{
		V: f.policy.V, Type: f.policy.Type, Domain: f.policy.Domain, Seq: 1,
		Prev: f.policy.Prev, RosterSeq: f.policy.RosterSeq, RosterDigest: f.policy.RosterDigest,
		IssuedAt: f.policy.IssuedAt, NotAfter: f.policy.NotAfter, KeyID: f.policy.KeyID,
		Rules: []Rule{func() Rule { r := f.policy.Rules[0]; r.Freshness = "bounded"; return r }()},
	}, f.policyKey); err != nil {
		t.Fatalf("bounded send.text refused: %v", err)
	}
}

func TestPolicyKeyMustDifferFromIssuerKey(t *testing.T) {
	f := newFixture(t)
	p := f.policy
	p.Rules = []Rule{f.policy.Rules[0]}
	p.Rules[0].IssuerKey = identity.SignKeyString(f.policyPub)
	if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("issuer key equal to policy key accepted: %v", err)
	}
}

func TestCrossRuleKeyPurposeConflict(t *testing.T) {
	f := newFixture(t)
	r := f.policy.Rules[0]
	r2 := r
	r2.RuleID = "rule-2"
	r2.DestinationAgent = "agent-c"
	issuerPub, _ := newKey(t)
	r2.IssuerKey = identity.SignKeyString(issuerPub)
	// rule-1's issuer key is re-registered as rule-2's caller key.
	r2.CallerKey = r.IssuerKey
	p := f.policy
	p.Rules = []Rule{r, r2}
	if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-rule purpose conflict accepted: %v", err)
	}
}

func TestDuplicateRuleID(t *testing.T) {
	f := newFixture(t)
	r := f.policy.Rules[0]
	r2 := r
	r2.DestinationAgent = "agent-c"
	callerPub, _ := newKey(t)
	r2.CallerKey = identity.SignKeyString(callerPub)
	p := f.policy
	p.Rules = []Rule{r, r2}
	if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate rule_id accepted: %v", err)
	}
}

func TestOverlappingEnabledRules(t *testing.T) {
	f := newFixture(t)
	r := f.policy.Rules[0]
	r2 := r
	r2.RuleID = "rule-2"
	issuerPub, _ := newKey(t)
	callerPub, _ := newKey(t)
	statusPub, _ := newKey(t)
	r2.IssuerKey = identity.SignKeyString(issuerPub)
	r2.CallerKey = identity.SignKeyString(callerPub)
	r2.StatusKey = identity.SignKeyString(statusPub)
	p := f.policy
	p.Rules = []Rule{r, r2}
	if _, err := Sign(&p, f.policyKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("overlapping enabled rules accepted: %v", err)
	}
	// Disabled duplicate is allowed.
	r2.Enabled = false
	p.Rules = []Rule{r, r2}
	if _, err := Sign(&p, f.policyKey); err != nil {
		t.Fatalf("disabled duplicate refused: %v", err)
	}
	// A different operation is a different tuple.
	r2.Enabled = true
	r2.Operation = "send.task"
	r2.MessageKind = "msg.task"
	p.Rules = []Rule{r, r2}
	if _, err := Sign(&p, f.policyKey); err != nil {
		t.Fatalf("distinct operation refused: %v", err)
	}
}

func TestCheckSuccessor(t *testing.T) {
	f := newFixture(t)
	p1 := f.policy
	raw, err := Sign(&p1, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	verified1, err := Verify(raw, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	d1, _ := verified1.Digest()

	next := func(mut func(p *Policy)) *Policy {
		p := f.policy
		p.Rules = []Rule{f.policy.Rules[0]}
		p.Seq = 2
		p.Prev = d1
		if mut != nil {
			mut(&p)
		}
		return &p
	}
	if err := CheckSuccessor(verified1, next(nil)); err != nil {
		t.Fatalf("valid successor refused: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.Prev = "" })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty prev accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.Prev = "sha256:" + strings.Repeat("00", 32) })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong prev accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.Seq = 3 })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("skipped seq accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.Domain = "other.test" })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("domain change accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.RosterSeq = 3 })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("roster_seq rollback accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.RosterDigest = "sha256:" + strings.Repeat("cd", 32) })); !errors.Is(err, ErrInvalid) {
		t.Fatalf("same roster_seq with a new digest accepted: %v", err)
	}
	if err := CheckSuccessor(verified1, next(func(p *Policy) { p.RosterSeq = 9 })); err != nil {
		t.Fatalf("roster_seq advance refused: %v", err)
	}
	if err := CheckSuccessor(verified1, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil successor accepted: %v", err)
	}
}

func TestIdentityText(t *testing.T) {
	v := newFixture(t).policy
	v.Domain, v.Rules[0].RuleID = "example.test", "rule-1"
	if err := v.validateBody(); err != nil {
		t.Fatal(err)
	}
	limit := strings.Repeat("\u00e9", 64) // 128 bytes
	for field, target := range map[string]*string{"domain": &v.Domain, "rule_id": &v.Rules[0].RuleID} {
		original := *target
		for _, value := range []string{"", "\xff", "a b", "a\tb", "a\x00b", "a\u2003b", "a\u00a0b", "a\u3000b", "a\u009fb", limit + "a"} {
			*target = value
			if err := v.validateBody(); err == nil {
				t.Errorf("accepted %s %q", field, value)
			}
		}
		*target = limit
		if err := v.validateBody(); err != nil {
			t.Errorf("128-byte %s: %v", field, err)
		}
		*target = original
	}
}
