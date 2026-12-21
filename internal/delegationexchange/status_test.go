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

type sfixture struct {
	pub  ed25519.PublicKey
	key  ed25519.PrivateKey
	qs   StatusQuery
	resp StatusResponse
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return pub, priv
}

func hexDigest(pair string) string { return "sha256:" + strings.Repeat(pair, 32) }

func newStatusFixture(t *testing.T) sfixture {
	t.Helper()
	pub, key := newKey(t)
	q := StatusQuery{
		V:                Version,
		Type:             StatusQueryType,
		Domain:           "example.test",
		ReceiverNode:     "node-b",
		StatusNode:       "hub",
		Issuer:           "node-a",
		RuleID:           "rule-text",
		ID:               ids.UUIDv7(),
		CredentialDigest: hexDigest("11"),
		RequestID:        ids.UUIDv7(),
		ActionDigest:     hexDigest("22"),
		RosterSeq:        7,
		RosterDigest:     hexDigest("ab"),
		PolicySeq:        3,
		PolicyDigest:     hexDigest("cd"),
		Challenge:        strings.Repeat("ef", 32),
		CreatedAt:        "2026-12-20T10:00:00.000Z",
	}
	digest, err := q.Digest()
	if err != nil {
		t.Fatalf("query digest: %v", err)
	}
	r := StatusResponse{
		V:                  Version,
		Type:               StatusType,
		Domain:             q.Domain,
		StatusNode:         q.StatusNode,
		StatusKID:          identity.Fingerprint(pub),
		ReceiverNode:       q.ReceiverNode,
		Issuer:             q.Issuer,
		RuleID:             q.RuleID,
		ID:                 q.ID,
		RequestDigest:      digest,
		Challenge:          q.Challenge,
		CredentialDigest:   q.CredentialDigest,
		RequestID:          q.RequestID,
		ActionDigest:       q.ActionDigest,
		RosterSeq:          q.RosterSeq,
		RosterDigest:       q.RosterDigest,
		PolicySeq:          q.PolicySeq,
		PolicyDigest:       q.PolicyDigest,
		RevocationSequence: 4,
		Decision:           DecisionActive,
		IssuedAt:           "2026-12-20T10:00:05.000Z",
		NotAfter:           "2026-12-20T10:00:14.000Z",
	}
	return sfixture{pub: pub, key: key, qs: q, resp: r}
}

func (f sfixture) queryRaw(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(f.qs)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f sfixture) signed(t *testing.T) []byte {
	t.Helper()
	raw, err := SignStatusResponse(&f.resp, f.key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func TestStatusQueryParseAndDigest(t *testing.T) {
	f := newStatusFixture(t)
	raw := f.queryRaw(t)
	q, err := ParseStatusQuery(raw)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if q.Challenge != f.qs.Challenge || q.ID != f.qs.ID {
		t.Fatalf("parsed query differs: %+v", q)
	}
	d, err := q.Digest()
	if err != nil || d != f.resp.RequestDigest {
		t.Fatalf("digest: %v %s", err, d)
	}
}

func TestStatusQueryStrictShape(t *testing.T) {
	f := newStatusFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(f.queryRaw(t), &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = true
	expectQueryRefused(t, "unknown member", bad)

	bad = clone(t, doc)
	delete(bad, "challenge")
	expectQueryRefused(t, "missing challenge", bad)

	for _, name := range []string{"v", "type", "domain", "receiver_node", "status_node",
		"issuer", "rule_id", "id", "credential_digest", "request_id", "action_digest",
		"roster_seq", "roster_digest", "policy_seq", "policy_digest", "challenge", "created_at"} {
		bad = clone(t, doc)
		delete(bad, name)
		expectQueryRefused(t, "missing "+name, bad)
		bad = clone(t, doc)
		bad[name] = nil
		expectQueryRefused(t, "null "+name, bad)
	}

	bad = clone(t, doc)
	bad["Domain"] = "example.test"
	delete(bad, "domain")
	expectQueryRefused(t, "wrong-case member", bad)

	bad = clone(t, doc)
	bad["roster_seq"] = "7"
	expectQueryRefused(t, "string seq", bad)

	dup := strings.Replace(string(f.queryRaw(t)), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectQueryRefusedRaw(t, "duplicate member", []byte(dup))
	expectQueryRefusedRaw(t, "trailing data", append(append([]byte{}, f.queryRaw(t)...), []byte("{}")...))
}

func TestStatusQueryValidation(t *testing.T) {
	f := newStatusFixture(t)
	cases := []struct {
		name string
		fn   func(q *StatusQuery)
	}{
		{"version", func(q *StatusQuery) { q.V = 2 }},
		{"type", func(q *StatusQuery) { q.Type = StatusType }},
		{"empty domain", func(q *StatusQuery) { q.Domain = "" }},
		{"bad receiver", func(q *StatusQuery) { q.ReceiverNode = "Bad_Node" }},
		{"bad status node", func(q *StatusQuery) { q.StatusNode = "" }},
		{"bad issuer", func(q *StatusQuery) { q.Issuer = "node a" }},
		{"empty rule", func(q *StatusQuery) { q.RuleID = "" }},
		{"bad id", func(q *StatusQuery) { q.ID = strings.ToUpper(q.ID) }},
		{"not uuidv7 id", func(q *StatusQuery) { q.ID = "not-a-uuid" }},
		{"bad credential digest", func(q *StatusQuery) { q.CredentialDigest = "sha256:12" }},
		{"bad action digest", func(q *StatusQuery) { q.ActionDigest = strings.Repeat("ab", 32) }},
		{"bad request id", func(q *StatusQuery) { q.RequestID = "" }},
		{"zero roster seq", func(q *StatusQuery) { q.RosterSeq = 0 }},
		{"zero policy seq", func(q *StatusQuery) { q.PolicySeq = -1 }},
		{"bad policy digest", func(q *StatusQuery) { q.PolicyDigest = "sha256:ABCD" }},
		{"short challenge", func(q *StatusQuery) { q.Challenge = strings.Repeat("ef", 31) }},
		{"uppercase challenge", func(q *StatusQuery) { q.Challenge = strings.ToUpper(q.Challenge) }},
		{"bad created_at", func(q *StatusQuery) { q.CreatedAt = "2026-12-20T10:00:00Z" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := f.qs
			c.fn(&q)
			raw, _ := json.Marshal(q)
			if _, err := ParseStatusQuery(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("ParseStatusQuery accepted %s: %v", c.name, err)
			}
		})
	}
}

func TestStatusResponseSignVerify(t *testing.T) {
	f := newStatusFixture(t)
	raw := f.signed(t)
	r, err := ParseStatusResponse(raw)
	if err != nil || r.Decision != DecisionActive {
		t.Fatalf("parse: %v", err)
	}
	if _, err := VerifyStatusResponse(raw, f.pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := r.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	otherPub, _ := newKey(t)
	if _, err := VerifyStatusResponse(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: %v", err)
	}
	_, otherKey := newKey(t)
	if _, err := SignStatusResponse(&f.resp, otherKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key: %v", err)
	}
	// Tampering after signing must not verify.
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["decision"] = DecisionRevoked
	expectRespRefused(t, "tampered decision", mustJSON(t, doc), f.pub)
}

func TestStatusResponseStrictShape(t *testing.T) {
	f := newStatusFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectRespRefused(t, "unknown member", mustJSON(t, bad), f.pub)

	bad = clone(t, doc)
	bad["Decision"] = DecisionActive
	delete(bad, "decision")
	expectRespRefused(t, "wrong-case member", mustJSON(t, bad), f.pub)

	for _, name := range []string{"v", "type", "domain", "status_node", "status_kid",
		"receiver_node", "issuer", "rule_id", "id", "request_digest", "challenge",
		"credential_digest", "request_id", "action_digest", "roster_seq",
		"roster_digest", "policy_seq", "policy_digest", "revocation_sequence",
		"decision", "issued_at", "not_after", "sig"} {
		bad = clone(t, doc)
		delete(bad, name)
		expectRespRefused(t, "missing "+name, mustJSON(t, bad), f.pub)
		bad = clone(t, doc)
		bad[name] = nil
		expectRespRefused(t, "null "+name, mustJSON(t, bad), f.pub)
	}

	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectRespRefused(t, "duplicate member", []byte(dup), f.pub)
	expectRespRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...), f.pub)
}

func TestStatusResponseValidation(t *testing.T) {
	f := newStatusFixture(t)
	cases := []struct {
		name string
		fn   func(r *StatusResponse)
	}{
		{"version", func(r *StatusResponse) { r.V = 3 }},
		{"type", func(r *StatusResponse) { r.Type = StatusQueryType }},
		{"empty domain", func(r *StatusResponse) { r.Domain = "" }},
		{"bad status node", func(r *StatusResponse) { r.StatusNode = "" }},
		{"bad receiver", func(r *StatusResponse) { r.ReceiverNode = "Node_B" }},
		{"bad issuer", func(r *StatusResponse) { r.Issuer = "node a" }},
		{"empty rule", func(r *StatusResponse) { r.RuleID = "" }},
		{"bad id", func(r *StatusResponse) { r.ID = strings.ToUpper(r.ID) }},
		{"bad status kid", func(r *StatusResponse) { r.StatusKID = "sha256:abc" }},
		{"bad request digest", func(r *StatusResponse) { r.RequestDigest = "sha256:12" }},
		{"bad credential digest", func(r *StatusResponse) { r.CredentialDigest = "x" }},
		{"bad request id", func(r *StatusResponse) { r.RequestID = "nope" }},
		{"bad action digest", func(r *StatusResponse) { r.ActionDigest = "sha256:" }},
		{"zero roster seq", func(r *StatusResponse) { r.RosterSeq = 0 }},
		{"bad roster digest", func(r *StatusResponse) { r.RosterDigest = "sha256:12" }},
		{"zero policy seq", func(r *StatusResponse) { r.PolicySeq = 0 }},
		{"bad policy digest", func(r *StatusResponse) { r.PolicyDigest = "sha256:12" }},
		{"negative revocation sequence", func(r *StatusResponse) { r.RevocationSequence = -1 }},
		{"bad decision", func(r *StatusResponse) { r.Decision = "ok" }},
		{"bad challenge", func(r *StatusResponse) { r.Challenge = strings.Repeat("ZZ", 32) }},
		{"bad issued_at", func(r *StatusResponse) { r.IssuedAt = "2026-12-20T10:00:05Z" }},
		{"not_after equals issued_at", func(r *StatusResponse) { r.NotAfter = r.IssuedAt }},
		{"lifetime over ten seconds", func(r *StatusResponse) { r.NotAfter = "2026-12-20T10:00:15.001Z" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := f.resp
			c.fn(&r)
			if _, err := SignStatusResponse(&r, f.key); !errors.Is(err, ErrInvalid) {
				t.Fatalf("SignStatusResponse accepted %s: %v", c.name, err)
			}
		})
	}
	// Exactly ten seconds is allowed.
	r := f.resp
	r.NotAfter = "2026-12-20T10:00:15.000Z"
	if _, err := SignStatusResponse(&r, f.key); err != nil {
		t.Fatalf("ten second lifetime refused: %v", err)
	}
	// Revocation sequence zero is allowed.
	r = f.resp
	r.RevocationSequence = 0
	if _, err := SignStatusResponse(&r, f.key); err != nil {
		t.Fatalf("zero revocation sequence refused: %v", err)
	}
	// revoked and unknown decisions are valid documents.
	r = f.resp
	r.Decision = DecisionRevoked
	if _, err := SignStatusResponse(&r, f.key); err != nil {
		t.Fatalf("revoked decision refused: %v", err)
	}
}

func TestStatusResponseBindings(t *testing.T) {
	f := newStatusFixture(t)
	raw := f.signed(t)
	r, err := VerifyStatusResponse(raw, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if err := r.CheckBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query accepted: %v", err)
	}
	mutations := []struct {
		name string
		fn   func(r *StatusResponse)
	}{
		{"challenge", func(r *StatusResponse) { r.Challenge = strings.Repeat("12", 32) }},
		{"id", func(r *StatusResponse) { r.ID = ids.UUIDv7() }},
		{"credential digest", func(r *StatusResponse) { r.CredentialDigest = hexDigest("99") }},
		{"request digest", func(r *StatusResponse) { r.RequestDigest = hexDigest("98") }},
		{"domain", func(r *StatusResponse) { r.Domain = "other.test" }},
		{"receiver", func(r *StatusResponse) { r.ReceiverNode = "node-c" }},
		{"status node", func(r *StatusResponse) { r.StatusNode = "other" }},
		{"issuer", func(r *StatusResponse) { r.Issuer = "node-c" }},
		{"rule", func(r *StatusResponse) { r.RuleID = "rule-other" }},
		{"request id", func(r *StatusResponse) { r.RequestID = ids.UUIDv7() }},
		{"action digest", func(r *StatusResponse) { r.ActionDigest = hexDigest("97") }},
		{"roster seq", func(r *StatusResponse) { r.RosterSeq = 8 }},
		{"roster digest", func(r *StatusResponse) { r.RosterDigest = hexDigest("96") }},
		{"policy seq", func(r *StatusResponse) { r.PolicySeq = 4 }},
		{"policy digest", func(r *StatusResponse) { r.PolicyDigest = hexDigest("95") }},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			rr := *r
			m.fn(&rr)
			if err := rr.CheckBindings(&f.qs); !errors.Is(err, ErrInvalid) {
				t.Fatalf("binding %s accepted: %v", m.name, err)
			}
		})
	}
}

func expectQueryRefused(t *testing.T, name string, doc map[string]any) {
	t.Helper()
	expectQueryRefusedRaw(t, name, mustJSON(t, doc))
}

func expectQueryRefusedRaw(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseStatusQuery(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: query accepted or wrong error: %v", name, err)
	}
}

func expectRespRefused(t *testing.T, name string, raw []byte, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := VerifyStatusResponse(raw, pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: response accepted or wrong error: %v", name, err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func clone(t *testing.T, src map[string]any) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(mustJSON(t, src), &out); err != nil {
		t.Fatal(err)
	}
	return out
}
