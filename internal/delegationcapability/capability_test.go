package delegationcapability

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	x "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var epoch = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
var priv = ed25519.NewKeyFromSeed(make([]byte, 32))

func fixture(t *testing.T, edit func(*x.Capability), domain ...string) QualifyRequest {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	q := &x.CapabilityQuery{
		V:                1,
		Type:             x.CapabilityQueryType,
		Domain:           "example.test",
		From:             "node-a",
		To:               "node-b",
		Challenge:        strings.Repeat("a", 64),
		SubjectAgent:     "agent-a",
		RepresentedAgent: "agent-b",
		Operation:        "send.text",
		MessageKind:      "msg.text",
		DestinationAgent: "agent-c",
		CreatedAt:        ids.Format(epoch),
	}
	if len(domain) > 0 {
		q.Domain = domain[0]
	}
	d, err := q.Digest()
	if err != nil {
		t.Fatal(err)
	}
	h := Heads{1, "sha256:" + strings.Repeat("b", 64), 2, "sha256:" + strings.Repeat("c", 64)}
	c := &x.Capability{
		V:                  1,
		Type:               x.CapabilityType,
		Domain:             q.Domain,
		RequesterNode:      q.From,
		ReceiverNode:       q.To,
		Challenge:          q.Challenge,
		RequestDigest:      d,
		SubjectAgent:       q.SubjectAgent,
		RepresentedAgent:   q.RepresentedAgent,
		Operation:          q.Operation,
		MessageKind:        q.MessageKind,
		DestinationAgent:   q.DestinationAgent,
		ProtocolVersions:   []int64{3, 1},
		CredentialVersions: []int64{1, 2},
		Freshness:          []string{"fresh"},
		Protection:         x.ProtectionRequiredFresh,
		RosterSeq:          h.RosterSeq,
		RosterDigest:       h.RosterDigest,
		PolicySeq:          h.PolicySeq,
		PolicyDigest:       h.PolicyDigest,
		IssuedAt:           q.CreatedAt,
		NotAfter:           ids.Format(epoch.Add(300 * time.Second)),
		KeyID:              identity.Fingerprint(pub),
	}
	if edit != nil {
		edit(c)
	}
	raw, err := x.SignCapability(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	return QualifyRequest{delegationclock.TrustedTime{Now: epoch, Uncertainty: time.Second}, q, raw, pub, q.To, q.From, Requirement{x.ProtectionRequiredFresh, "fresh", 1, 2}, h}
}

func accept(t *testing.T, r QualifyRequest) *Acceptance {
	t.Helper()
	a, err := Qualify(r)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func withheld(t *testing.T, r QualifyRequest, want error) {
	t.Helper()
	if a, err := Qualify(r); a != nil || !errors.Is(err, want) {
		t.Fatalf("got %v, %v; want withheld with %v", a, err, want)
	}
}

func TestSignedResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*x.Capability)
		want error
	}{
		{"disabled", func(c *x.Capability) { c.Protection = x.ProtectionDisabled }, ErrUnprotected},
		{"observe", func(c *x.Capability) { c.Protection = x.ProtectionObserve }, ErrUnprotected},
		{"mode", func(c *x.Capability) { c.Protection = x.ProtectionRequiredBounded }, ErrProtectionMismatch},
		{"freshness", func(c *x.Capability) { c.Freshness = []string{"bounded"} }, ErrUnsupported},
		{"protocol", func(c *x.Capability) { c.ProtocolVersions = []int64{2} }, ErrUnsupported},
		{"credential", func(c *x.Capability) { c.CredentialVersions = []int64{1} }, ErrUnsupported},
		{"challenge", func(c *x.Capability) { c.Challenge = strings.Repeat("d", 64) }, ErrInvalid},
		{"digest", func(c *x.Capability) { c.RequestDigest = c.PolicyDigest }, ErrInvalid},
		{"domain", func(c *x.Capability) { c.Domain = "other" }, ErrInvalid},
		{"subject", func(c *x.Capability) { c.SubjectAgent = "other" }, ErrInvalid},
		{"represented", func(c *x.Capability) { c.RepresentedAgent = "other" }, ErrInvalid},
		{"destination", func(c *x.Capability) { c.DestinationAgent = "other" }, ErrInvalid},
		{"action", func(c *x.Capability) { c.Operation = "send.task"; c.MessageKind = "msg.task" }, ErrInvalid},
		{"receiver", func(c *x.Capability) { c.ReceiverNode = "other" }, ErrIdentity},
		{"requester", func(c *x.Capability) { c.RequesterNode = "other" }, ErrIdentity},
		{"before query", func(c *x.Capability) {
			c.IssuedAt = ids.Format(epoch.Add(-time.Second))
			c.NotAfter = ids.Format(epoch.Add(time.Minute))
		}, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) { withheld(t, fixture(t, tc.edit), tc.want) })
	}
	if !errors.Is(ErrProtectionMismatch, ErrUnprotected) {
		t.Fatal("mode mismatch must withhold")
	}
	r := fixture(t, func(c *x.Capability) { c.Protection = x.ProtectionRequiredBounded; c.Freshness = []string{"bounded"} })
	r.Requirement.Protection = x.ProtectionRequiredBounded
	withheld(t, r, ErrInvalid)
	r.Requirement.Freshness = "bounded"
	accept(t, r)
}

func TestInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*QualifyRequest)
		want error
	}{
		{"missing", func(r *QualifyRequest) { r.ResponseRaw = nil }, ErrInvalid},
		{"truncated", func(r *QualifyRequest) { r.ResponseRaw = r.ResponseRaw[:100] }, ErrInvalid},
		{"nil query", func(r *QualifyRequest) { r.Query = nil }, ErrInvalid},
		{"bad key", func(r *QualifyRequest) { r.ReceiverKey = nil }, ErrInvalid},
		{"wrong key", func(r *QualifyRequest) { r.ReceiverKey = make([]byte, 32) }, ErrInvalid},
		{"replay", func(r *QualifyRequest) { r.Query.Challenge = strings.Repeat("f", 64) }, ErrInvalid},
		{"query digest", func(r *QualifyRequest) { r.Query.CreatedAt = ids.Format(epoch.Add(-time.Second)) }, ErrInvalid},
		{"to", func(r *QualifyRequest) { r.Query.To = "other" }, ErrIdentity},
		{"from", func(r *QualifyRequest) { r.Query.From = "other" }, ErrIdentity},
		{"receiver", func(r *QualifyRequest) { r.ExpectedReceiver = "other" }, ErrIdentity},
		{"requester", func(r *QualifyRequest) { r.ExpectedRequester = "other" }, ErrIdentity},
		{"roster", func(r *QualifyRequest) { r.Heads.RosterSeq++ }, ErrHeadMismatch},
		{"policy", func(r *QualifyRequest) { r.Heads.PolicySeq++ }, ErrHeadMismatch},
		{"roster digest", func(r *QualifyRequest) { r.Heads.RosterDigest = r.Heads.PolicyDigest }, ErrHeadMismatch},
		{"policy digest", func(r *QualifyRequest) { r.Heads.PolicyDigest = r.Heads.RosterDigest }, ErrHeadMismatch},
		{"clock", func(r *QualifyRequest) { r.Trusted.Now = time.Time{} }, ErrInvalid},
		{"uncertainty", func(r *QualifyRequest) { r.Trusted.Uncertainty = -1 }, ErrInvalid},
		{"mode", func(r *QualifyRequest) { r.Requirement.Protection = "observe" }, ErrInvalid},
		{"class", func(r *QualifyRequest) { r.Requirement.Freshness = "quota" }, ErrInvalid},
		{"protocol", func(r *QualifyRequest) { r.Requirement.ProtocolVersion = 2 }, ErrInvalid},
		{"credential", func(r *QualifyRequest) { r.Requirement.CredentialVersion = 0 }, ErrInvalid},
		{"empty", func(r *QualifyRequest) { r.Requirement = Requirement{} }, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) { r := fixture(t, nil); tc.edit(&r); withheld(t, r, tc.want) })
	}
}

func TestMalformed(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{
		{"extra", true}, {"sig", strings.Repeat("A", 86) + "=="},
		{"not_after", epoch.Add(300*time.Second + 1).Format(time.RFC3339Nano)},
		{"not_after", ids.Format(epoch.Add(300*time.Second + time.Millisecond))},
		{"not_after", ids.Format(epoch)}, {"not_after", ids.Format(epoch.Add(-time.Second))},
		{"issued_at", ids.Format(time.Time{})},
		{"protocol_versions", nil}, {"credential_versions", nil}, {"freshness", nil},
		{"protocol_versions", []int{1, 1}}, {"credential_versions", []int{2, 2}}, {"freshness", []string{"fresh", "fresh"}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			r := fixture(t, nil)
			var doc map[string]any
			if err := json.Unmarshal(r.ResponseRaw, &doc); err != nil {
				t.Fatal(err)
			}
			if tc.value == nil {
				delete(doc, tc.field)
			} else {
				doc[tc.field] = tc.value
			}
			// Sign malformed documents too, so signature failure cannot mask
			// a regression in strict decoding.
			if tc.field != "sig" {
				delete(doc, "sig")
				body, err := jcs.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				doc["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			r.ResponseRaw = raw
			withheld(t, r, ErrInvalid)
		})
	}
}

func TestTime(t *testing.T) {
	r := fixture(t, nil)
	a := accept(t, r)
	d, _ := r.Query.Digest()
	if a.Key() != key(r.Query, r.Heads) || a.Requirement != r.Requirement || a.RequestDigest != d || a.KeyID != identity.Fingerprint(r.ReceiverKey) || a.IssuedAt != epoch || a.NotAfter != epoch.Add(5*time.Minute) || a.ExpiresAt != a.NotAfter {
		t.Fatal(a)
	}
	r.Trusted.Now = epoch.Add(-3 * time.Second)
	if a = accept(t, r); a.ExpiresAt != r.Trusted.Now.Add(5*time.Minute) {
		t.Fatal(a)
	}
	r.Trusted.Now = r.Trusted.Now.Add(-1)
	withheld(t, r, ErrFuture)
	r.Trusted.Now = a.NotAfter.Add(-time.Second)
	withheld(t, r, ErrExpired)
	r.Trusted.Now = r.Trusted.Now.Add(-1)
	accept(t, r)
}

func operationFixture(t *testing.T, operation, kind string, freshness []string, protection string, requirement Requirement) QualifyRequest {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	base := fixture(t, nil)
	base.Query.Operation = operation
	base.Query.MessageKind = kind
	d, err := base.Query.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c := &x.Capability{
		V: 1, Type: x.CapabilityType, Domain: base.Query.Domain,
		RequesterNode: base.Query.From, ReceiverNode: base.Query.To,
		Challenge: base.Query.Challenge, RequestDigest: d,
		SubjectAgent: base.Query.SubjectAgent, RepresentedAgent: base.Query.RepresentedAgent,
		Operation: operation, MessageKind: kind, DestinationAgent: base.Query.DestinationAgent,
		ProtocolVersions: []int64{1}, CredentialVersions: []int64{2},
		Freshness: freshness, Protection: protection,
		RosterSeq: base.Heads.RosterSeq, RosterDigest: base.Heads.RosterDigest,
		PolicySeq: base.Heads.PolicySeq, PolicyDigest: base.Heads.PolicyDigest,
		IssuedAt: base.Query.CreatedAt, NotAfter: ids.Format(epoch.Add(300 * time.Second)),
		KeyID: identity.Fingerprint(pub),
	}
	raw, err := x.SignCapability(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	base.ResponseRaw, base.Requirement = raw, requirement
	return base
}

func TestOperationFreshnessEligibility(t *testing.T) {
	bounded := Requirement{x.ProtectionRequiredBounded, "bounded", 1, 2}
	for _, tc := range [][2]string{{"send.task", "msg.task"}, {"send.reply", "msg.reply"}} {
		r := operationFixture(t, tc[0], tc[1], []string{"bounded"}, x.ProtectionRequiredBounded, bounded)
		withheld(t, r, ErrNotEligible)
		if _, ok := NewCache().Get(r.Query, r.ExpectedReceiver, r.ExpectedRequester, bounded, r.Heads, r.Trusted); ok {
			t.Fatal("ineligible query hit cache")
		}
	}
	fresh := Requirement{x.ProtectionRequiredFresh, "fresh", 1, 2}
	for _, tc := range [][2]string{{"send.task", "msg.task"}, {"send.reply", "msg.reply"}, {"send.text", "msg.text"}} {
		r := operationFixture(t, tc[0], tc[1], []string{"fresh"}, x.ProtectionRequiredFresh, fresh)
		a := accept(t, r)
		c := NewCache()
		if err := c.Put(a, r.Trusted); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.Get(r.Query, r.ExpectedReceiver, r.ExpectedRequester, bounded, r.Heads, r.Trusted); ok {
			t.Fatal("bounded requirement hit fresh cache entry")
		}
	}
	// Contradictory protection/freshness pairs are invalid rather than cacheable.
	bad := []Requirement{
		{x.ProtectionRequiredFresh, "bounded", 1, 2},
		{x.ProtectionRequiredBounded, "fresh", 1, 2},
	}
	for _, want := range bad {
		r := operationFixture(t, "send.text", "msg.text", []string{want.Freshness}, want.Protection, want)
		withheld(t, r, ErrInvalid)
	}
	r := operationFixture(t, "send.text", "msg.text", []string{"bounded"}, x.ProtectionRequiredBounded, bounded)
	a := accept(t, r)
	c := NewCache()
	if err := c.Put(a, r.Trusted); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get(r.Query, r.ExpectedReceiver, r.ExpectedRequester, Requirement{x.ProtectionRequiredBounded, "fresh", 1, 2}, r.Heads, r.Trusted); ok {
		t.Fatal("contradictory requirement hit cache")
	}
}
