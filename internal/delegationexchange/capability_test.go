package delegationexchange

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
)

type cfixture struct {
	pub ed25519.PublicKey
	key ed25519.PrivateKey
	qs  CapabilityQuery
	cap Capability
}

func newCapFixture(t *testing.T) cfixture {
	t.Helper()
	pub, key := newKey(t)
	q := CapabilityQuery{
		V:                Version,
		Type:             CapabilityQueryType,
		Domain:           "example.test",
		From:             "node-a",
		To:               "node-b",
		Challenge:        strings.Repeat("ef", 32),
		SubjectAgent:     "agent-a",
		RepresentedAgent: "agent-a",
		Operation:        "send.text",
		MessageKind:      "msg.text",
		DestinationAgent: "agent-b",
		CreatedAt:        "2026-12-20T10:00:00.000Z",
	}
	digest, err := q.Digest()
	if err != nil {
		t.Fatalf("query digest: %v", err)
	}
	c := Capability{
		V:                  Version,
		Type:               CapabilityType,
		Domain:             q.Domain,
		ReceiverNode:       q.To,
		RequesterNode:      q.From,
		Challenge:          q.Challenge,
		RequestDigest:      digest,
		SubjectAgent:       q.SubjectAgent,
		RepresentedAgent:   q.RepresentedAgent,
		Operation:          q.Operation,
		MessageKind:        q.MessageKind,
		DestinationAgent:   q.DestinationAgent,
		ProtocolVersions:   []int64{1},
		CredentialVersions: []int64{2},
		Freshness:          []string{"fresh", "bounded"},
		Protection:         ProtectionRequiredFresh,
		RosterSeq:          7,
		RosterDigest:       hexDigest("ab"),
		PolicySeq:          3,
		PolicyDigest:       hexDigest("cd"),
		IssuedAt:           "2026-12-20T10:00:05.000Z",
		NotAfter:           "2026-12-20T10:04:05.000Z",
		KeyID:              identity.Fingerprint(pub),
	}
	return cfixture{pub: pub, key: key, qs: q, cap: c}
}

func (f cfixture) queryRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(f.qs)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f cfixture) signed(t *testing.T) []byte {
	t.Helper()
	raw, err := SignCapability(&f.cap, f.key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func TestCapabilityQueryParseAndDigest(t *testing.T) {
	f := newCapFixture(t)
	q, err := ParseCapabilityQuery(f.queryRaw(t))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if q.Challenge != f.qs.Challenge || q.Operation != "send.text" {
		t.Fatalf("parsed query differs: %+v", q)
	}
	d, err := q.Digest()
	if err != nil || d != f.cap.RequestDigest {
		t.Fatalf("digest: %v %s", err, d)
	}
}

func TestCapabilityQueryStrictShape(t *testing.T) {
	f := newCapFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(f.queryRaw(t), &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = true
	expectCapQueryRefused(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = "example.test"
	delete(bad, "domain")
	expectCapQueryRefused(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range capQMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectCapQueryRefused(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectCapQueryRefused(t, "null "+name, mustJSON(t, bad))
	}
	bad = clone(t, doc)
	bad["v"] = "1"
	expectCapQueryRefused(t, "string version", mustJSON(t, bad))

	dup := strings.Replace(string(f.queryRaw(t)), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectCapQueryRefusedRaw(t, "duplicate member", []byte(dup))
	expectCapQueryRefusedRaw(t, "trailing data", append(append([]byte{}, f.queryRaw(t)...), []byte("{}")...))
}

func TestCapabilityQueryValidation(t *testing.T) {
	f := newCapFixture(t)
	cases := []struct {
		name string
		fn   func(q *CapabilityQuery)
	}{
		{"version", func(q *CapabilityQuery) { q.V = 2 }},
		{"type", func(q *CapabilityQuery) { q.Type = CapabilityType }},
		{"empty domain", func(q *CapabilityQuery) { q.Domain = "" }},
		{"bad from", func(q *CapabilityQuery) { q.From = "Node_A" }},
		{"bad to", func(q *CapabilityQuery) { q.To = "" }},
		{"bad subject agent", func(q *CapabilityQuery) { q.SubjectAgent = "Agent A" }},
		{"bad represented agent", func(q *CapabilityQuery) { q.RepresentedAgent = "" }},
		{"bad destination agent", func(q *CapabilityQuery) { q.DestinationAgent = "a/b" }},
		{"unknown operation", func(q *CapabilityQuery) { q.Operation = "send.file" }},
		{"kind mismatch", func(q *CapabilityQuery) { q.MessageKind = "msg.task" }},
		{"bad challenge", func(q *CapabilityQuery) { q.Challenge = strings.Repeat("ef", 31) }},
		{"uppercase challenge", func(q *CapabilityQuery) { q.Challenge = strings.ToUpper(q.Challenge) }},
		{"bad created_at", func(q *CapabilityQuery) { q.CreatedAt = "2026-12-20T10:00:00Z" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := f.qs
			c.fn(&q)
			raw, _ := json.Marshal(q)
			if _, err := ParseCapabilityQuery(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %s: %v", c.name, err)
			}
		})
	}
}

func TestCapabilitySignVerify(t *testing.T) {
	f := newCapFixture(t)
	raw := f.signed(t)
	c, err := ParseCapability(raw)
	if err != nil || c.Protection != ProtectionRequiredFresh {
		t.Fatalf("parse: %v", err)
	}
	if _, err := VerifyCapability(raw, f.pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := c.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	otherPub, _ := newKey(t)
	if _, err := VerifyCapability(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: %v", err)
	}
	_, otherKey := newKey(t)
	if _, err := SignCapability(&f.cap, otherKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key: %v", err)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["protection"] = ProtectionDisabled
	expectCapRefused(t, "tampered protection", mustJSON(t, doc), f.pub)
}

func TestCapabilityStrictShape(t *testing.T) {
	f := newCapFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectCapRefused(t, "unknown member", mustJSON(t, bad), f.pub)

	bad = clone(t, doc)
	bad["Protection"] = ProtectionRequiredFresh
	delete(bad, "protection")
	expectCapRefused(t, "wrong-case member", mustJSON(t, bad), f.pub)

	for _, name := range capRMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectCapRefused(t, "missing "+name, mustJSON(t, bad), f.pub)
		bad = clone(t, doc)
		bad[name] = nil
		expectCapRefused(t, "null "+name, mustJSON(t, bad), f.pub)
	}
	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectCapRefused(t, "duplicate member", []byte(dup), f.pub)
	expectCapRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...), f.pub)
}

func TestCapabilityValidation(t *testing.T) {
	f := newCapFixture(t)
	cases := []struct {
		name string
		fn   func(c *Capability)
	}{
		{"version", func(c *Capability) { c.V = 2 }},
		{"type", func(c *Capability) { c.Type = CapabilityQueryType }},
		{"empty domain", func(c *Capability) { c.Domain = "" }},
		{"bad receiver", func(c *Capability) { c.ReceiverNode = "Bad_Node" }},
		{"bad requester", func(c *Capability) { c.RequesterNode = "" }},
		{"bad challenge", func(c *Capability) { c.Challenge = strings.Repeat("ZZ", 32) }},
		{"bad request digest", func(c *Capability) { c.RequestDigest = "sha256:12" }},
		{"bad subject agent", func(c *Capability) { c.SubjectAgent = "Agent A" }},
		{"bad represented agent", func(c *Capability) { c.RepresentedAgent = "" }},
		{"bad destination agent", func(c *Capability) { c.DestinationAgent = "a/b" }},
		{"unknown operation", func(c *Capability) { c.Operation = "send.file" }},
		{"kind mismatch", func(c *Capability) { c.MessageKind = "msg.reply" }},
		{"protocol versions empty", func(c *Capability) { c.ProtocolVersions = []int64{} }},
		{"protocol version zero", func(c *Capability) { c.ProtocolVersions = []int64{0} }},
		{"protocol version negative", func(c *Capability) { c.ProtocolVersions = []int64{-1} }},
		{"protocol version repeated", func(c *Capability) { c.ProtocolVersions = []int64{1, 1} }},
		{"credential versions empty", func(c *Capability) { c.CredentialVersions = nil }},
		{"credential version zero", func(c *Capability) { c.CredentialVersions = []int64{0} }},
		{"credential version repeated", func(c *Capability) { c.CredentialVersions = []int64{2, 2} }},
		{"freshness empty", func(c *Capability) { c.Freshness = []string{} }},
		{"freshness unknown class", func(c *Capability) { c.Freshness = []string{"fresh", "stale"} }},
		{"freshness repeated", func(c *Capability) { c.Freshness = []string{"fresh", "fresh"} }},
		{"protection unknown", func(c *Capability) { c.Protection = "required" }},
		{"roster seq zero", func(c *Capability) { c.RosterSeq = 0 }},
		{"bad roster digest", func(c *Capability) { c.RosterDigest = "sha256:12" }},
		{"policy seq zero", func(c *Capability) { c.PolicySeq = 0 }},
		{"bad policy digest", func(c *Capability) { c.PolicyDigest = "sha256:12" }},
		{"bad issued_at", func(c *Capability) { c.IssuedAt = "2026-12-20T10:00:05Z" }},
		{"not_after equals issued_at", func(c *Capability) { c.NotAfter = c.IssuedAt }},
		{"lifetime over 300 seconds", func(c *Capability) { c.NotAfter = "2026-12-20T10:05:05.001Z" }},
		{"bad key id", func(c *Capability) { c.KeyID = "sha256:abc" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc := f.cap
			cc.ProtocolVersions = append([]int64(nil), f.cap.ProtocolVersions...)
			cc.CredentialVersions = append([]int64(nil), f.cap.CredentialVersions...)
			cc.Freshness = append([]string(nil), f.cap.Freshness...)
			c.fn(&cc)
			if _, err := SignCapability(&cc, f.key); !errors.Is(err, ErrInvalid) {
				t.Fatalf("SignCapability accepted %s: %v", c.name, err)
			}
		})
	}
	// Exactly 300 seconds is allowed.
	cc := f.cap
	cc.NotAfter = "2026-12-20T10:05:05.000Z"
	if _, err := SignCapability(&cc, f.key); err != nil {
		t.Fatalf("300 second lifetime refused: %v", err)
	}
	// Each protection state and other freshness subsets are valid.
	for _, prot := range []string{ProtectionDisabled, ProtectionObserve, ProtectionRequiredBounded} {
		cc = f.cap
		cc.Protection = prot
		cc.Freshness = []string{"disabled"}
		if _, err := SignCapability(&cc, f.key); err != nil {
			t.Fatalf("protection %s refused: %v", prot, err)
		}
	}
}

func TestCapabilityBindings(t *testing.T) {
	f := newCapFixture(t)
	raw := f.signed(t)
	c, err := VerifyCapability(raw, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if err := c.CheckBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query accepted: %v", err)
	}
	mutations := []struct {
		name string
		fn   func(c *Capability)
	}{
		{"request digest", func(c *Capability) { c.RequestDigest = hexDigest("98") }},
		{"domain", func(c *Capability) { c.Domain = "other.test" }},
		{"receiver", func(c *Capability) { c.ReceiverNode = "node-c" }},
		{"requester", func(c *Capability) { c.RequesterNode = "node-c" }},
		{"challenge", func(c *Capability) { c.Challenge = strings.Repeat("12", 32) }},
		{"subject agent", func(c *Capability) { c.SubjectAgent = "agent-c" }},
		{"represented agent", func(c *Capability) { c.RepresentedAgent = "agent-c" }},
		{"operation", func(c *Capability) {
			c.Operation = "send.task"
			c.MessageKind = "msg.task"
		}},
		{"message kind", func(c *Capability) { c.MessageKind = "msg.reply" }},
		{"destination", func(c *Capability) { c.DestinationAgent = "agent-c" }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			cc := *c
			m.fn(&cc)
			if err := cc.CheckBindings(&f.qs); !errors.Is(err, ErrInvalid) {
				t.Fatalf("binding %s accepted: %v", m.name, err)
			}
		})
	}
}

func expectCapQueryRefused(t *testing.T, name string, raw []byte) {
	t.Helper()
	expectCapQueryRefusedRaw(t, name, raw)
}

func expectCapQueryRefusedRaw(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseCapabilityQuery(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: query accepted or wrong error: %v", name, err)
	}
}

func expectCapRefused(t *testing.T, name string, raw []byte, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := VerifyCapability(raw, pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: capability accepted or wrong error: %v", name, err)
	}
}
