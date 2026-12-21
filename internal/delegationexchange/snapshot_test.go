package delegationexchange

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

type snFixture struct {
	pub  ed25519.PublicKey
	key  ed25519.PrivateKey
	qs   SnapshotQuery
	resp SnapshotResponse
}

func (f snFixture) signed(t *testing.T) []byte {
	t.Helper()
	raw, err := SignSnapshotResponse(&f.resp, f.key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

func TestSnapshotQueryParseAndDigest(t *testing.T) {
	f := newSnapFixture(t)
	raw := mustJSON(t, f.qs)
	q, err := ParseSnapshotQuery(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	d, err := q.Digest()
	if err != nil || d != f.resp.RequestDigest {
		t.Fatalf("digest: %v %s", err, d)
	}
	spaced := []byte(strings.Replace(string(raw), `"v":1`, `"v": 1`, 1))
	q2, err := ParseSnapshotQuery(spaced)
	if err != nil {
		t.Fatal(err)
	}
	if d2, _ := q2.Digest(); d2 != d {
		t.Fatal("digest changed with whitespace")
	}
}

func TestSnapshotQueryStrictShape(t *testing.T) {
	f := newSnapFixture(t)
	var doc map[string]any
	if err := json.Unmarshal(mustJSON(t, f.qs), &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = true
	if _, err := ParseSnapshotQuery(mustJSON(t, bad)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown member: %v", err)
	}
	bad = clone(t, doc)
	bad["Domain"] = f.qs.Domain
	delete(bad, "domain")
	if _, err := ParseSnapshotQuery(mustJSON(t, bad)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong-case member: %v", err)
	}
	for _, name := range snapshotQMembers {
		bad = clone(t, doc)
		delete(bad, name)
		if _, err := ParseSnapshotQuery(mustJSON(t, bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("missing %s: %v", name, err)
		}
		bad = clone(t, doc)
		bad[name] = nil
		if _, err := ParseSnapshotQuery(mustJSON(t, bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("null %s: %v", name, err)
		}
	}
	bad = clone(t, doc)
	bad["roster_seq"] = "7"
	if _, err := ParseSnapshotQuery(mustJSON(t, bad)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("string seq: %v", err)
	}
}

func TestSnapshotQueryValidation(t *testing.T) {
	f := newSnapFixture(t)
	cases := []func(q *SnapshotQuery){
		func(q *SnapshotQuery) { q.V = 2 },
		func(q *SnapshotQuery) { q.Type = SnapshotType },
		func(q *SnapshotQuery) { q.Domain = "" },
		func(q *SnapshotQuery) { q.ReceiverNode = "" },
		func(q *SnapshotQuery) { q.StatusNode = "Root_1" },
		func(q *SnapshotQuery) { q.Issuer = "" },
		func(q *SnapshotQuery) { q.RuleID = "" },
		func(q *SnapshotQuery) { q.RosterSeq = 0 },
		func(q *SnapshotQuery) { q.RosterDigest = "sha256:12" },
		func(q *SnapshotQuery) { q.PolicySeq = 0 },
		func(q *SnapshotQuery) { q.PolicyDigest = "sha256:12" },
		func(q *SnapshotQuery) { q.Challenge = strings.Repeat("ef", 31) },
		func(q *SnapshotQuery) { q.Challenge = strings.ToUpper(q.Challenge) },
		func(q *SnapshotQuery) { q.CreatedAt = "2026-12-20T10:00:00Z" },
	}
	for i, fn := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			q := f.qs
			fn(&q)
			if _, err := ParseSnapshotQuery(mustJSON(t, q)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted case %d: %v", i, err)
			}
		})
	}
}

func TestSnapshotSignVerify(t *testing.T) {
	f := newSnapFixture(t)
	raw := f.signed(t)
	s, err := ParseSnapshotResponse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := VerifySnapshotResponse(raw, f.pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := s.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	otherPub, _ := newKey(t)
	if _, err := VerifySnapshotResponse(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: %v", err)
	}
	_, otherKey := newKey(t)
	if _, err := SignSnapshotResponse(&f.resp, otherKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sign with foreign key: %v", err)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	doc["rule_enabled"] = false
	if _, err := VerifySnapshotResponse(mustJSON(t, doc), f.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered snapshot accepted: %v", err)
	}
}

func TestSnapshotStrictShape(t *testing.T) {
	f := newSnapFixture(t)
	raw := f.signed(t)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = 1
	expectSnapRefused(t, "unknown member", bad, f.pub)
	bad = clone(t, doc)
	bad["Domain"] = f.resp.Domain
	delete(bad, "domain")
	expectSnapRefused(t, "wrong-case member", bad, f.pub)
	for _, name := range snapshotRMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectSnapRefused(t, "missing "+name, bad, f.pub)
		bad = clone(t, doc)
		bad[name] = nil
		expectSnapRefused(t, "null "+name, bad, f.pub)
	}
	bad = clone(t, doc)
	bad["active_credentials"] = map[string]any{}
	expectSnapRefused(t, "object active_credentials", bad, f.pub)
	bad = clone(t, doc)
	bad["revoked_ids"] = "none"
	expectSnapRefused(t, "string revoked_ids", bad, f.pub)
	bad = clone(t, doc)
	bad["disabled_agents"] = []any{nil}
	expectSnapRefused(t, "null disabled agent", bad, f.pub)
	bad = clone(t, doc)
	ac := doc["active_credentials"].([]any)
	bad["active_credentials"] = append([]any{nil}, ac...)
	expectSnapRefused(t, "null active credential", bad, f.pub)
	// Nested active credential members.
	first := clone(t, doc["active_credentials"].([]any)[0].(map[string]any))
	for _, name := range activeCredMembers {
		e := clone(t, first)
		delete(e, name)
		bd := clone(t, doc)
		bd["active_credentials"] = []any{e}
		expectSnapRefused(t, "active credential missing "+name, bd, f.pub)
		e = clone(t, first)
		e[name] = nil
		bd = clone(t, doc)
		bd["active_credentials"] = []any{e}
		expectSnapRefused(t, "active credential null "+name, bd, f.pub)
	}
	e := clone(t, first)
	e["extra"] = true
	bd := clone(t, doc)
	bd["active_credentials"] = []any{e}
	expectSnapRefused(t, "active credential extra member", bd, f.pub)
	e = clone(t, first)
	e["ID"] = e["id"]
	delete(e, "id")
	bd = clone(t, doc)
	bd["active_credentials"] = []any{e}
	expectSnapRefused(t, "active credential wrong-case member", bd, f.pub)
}

func TestSnapshotValidation(t *testing.T) {
	f := newSnapFixture(t)
	cases := []struct {
		name string
		fn   func(s *SnapshotResponse)
	}{
		{"version", func(s *SnapshotResponse) { s.V = 2 }},
		{"type", func(s *SnapshotResponse) { s.Type = SnapshotQueryType }},
		{"empty domain", func(s *SnapshotResponse) { s.Domain = "" }},
		{"bad status node", func(s *SnapshotResponse) { s.StatusNode = "" }},
		{"bad receiver", func(s *SnapshotResponse) { s.ReceiverNode = "Bad_Node" }},
		{"bad issuer", func(s *SnapshotResponse) { s.Issuer = "Hub_1" }},
		{"bad status kid", func(s *SnapshotResponse) { s.StatusKID = "sha256:abc" }},
		{"empty rule", func(s *SnapshotResponse) { s.RuleID = "" }},
		{"bad request digest", func(s *SnapshotResponse) { s.RequestDigest = "sha256:12" }},
		{"bad challenge", func(s *SnapshotResponse) { s.Challenge = strings.Repeat("ZZ", 32) }},
		{"zero roster seq", func(s *SnapshotResponse) { s.RosterSeq = 0 }},
		{"bad roster digest", func(s *SnapshotResponse) { s.RosterDigest = "sha256:12" }},
		{"zero policy seq", func(s *SnapshotResponse) { s.PolicySeq = 0 }},
		{"bad policy digest", func(s *SnapshotResponse) { s.PolicyDigest = "sha256:12" }},
		{"negative revocation sequence", func(s *SnapshotResponse) { s.RevocationSequence = -1 }},
		{"complete false", func(s *SnapshotResponse) { s.Complete = false }},
		{"bad issued_at", func(s *SnapshotResponse) { s.IssuedAt = "2026-12-20T10:00:00Z" }},
		{"not_after equals issued_at", func(s *SnapshotResponse) { s.NotAfter = s.IssuedAt }},
		{"lifetime 30.001s", func(s *SnapshotResponse) { s.NotAfter = "2026-12-20T10:00:35.001Z" }},
		{"active id not uuid", func(s *SnapshotResponse) { s.ActiveCredentials[0].ID = "nope" }},
		{"active id uppercase", func(s *SnapshotResponse) { s.ActiveCredentials[0].ID = strings.ToUpper(s.ActiveCredentials[0].ID) }},
		{"active request id bad", func(s *SnapshotResponse) { s.ActiveCredentials[0].RequestID = "" }},
		{"active credential digest bad", func(s *SnapshotResponse) { s.ActiveCredentials[0].CredentialDigest = "sha256:12" }},
		{"active action digest bad", func(s *SnapshotResponse) { s.ActiveCredentials[0].ActionDigest = "sha256:12" }},
		{"active not_after bad", func(s *SnapshotResponse) { s.ActiveCredentials[0].NotAfter = "2026-12-21" }},
		{"duplicate active id", func(s *SnapshotResponse) { s.ActiveCredentials[1].ID = s.ActiveCredentials[0].ID }},
		{"duplicate active digest", func(s *SnapshotResponse) {
			s.ActiveCredentials[1].CredentialDigest = s.ActiveCredentials[0].CredentialDigest
		}},
		{"active also revoked", func(s *SnapshotResponse) { s.RevokedIDs = append(s.RevokedIDs, s.ActiveCredentials[0].ID) }},
		{"revoked id bad", func(s *SnapshotResponse) { s.RevokedIDs = append(s.RevokedIDs, "nope") }},
		{"revoked id uppercase", func(s *SnapshotResponse) { s.RevokedIDs = append(s.RevokedIDs, strings.ToUpper(s.RevokedIDs[0])) }},
		{"revoked id duplicate", func(s *SnapshotResponse) { s.RevokedIDs = append(s.RevokedIDs, s.RevokedIDs[0]) }},
		{"revoked kid bad", func(s *SnapshotResponse) { s.RevokedKIDs = append(s.RevokedKIDs, "sha256:abc") }},
		{"revoked kid duplicate", func(s *SnapshotResponse) { s.RevokedKIDs = append(s.RevokedKIDs, s.RevokedKIDs[0]) }},
		{"disabled agent bad", func(s *SnapshotResponse) { s.DisabledAgents = append(s.DisabledAgents, "Agent A") }},
		{"disabled agent duplicate", func(s *SnapshotResponse) { s.DisabledAgents = append(s.DisabledAgents, s.DisabledAgents[0]) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := cloneSnapshot(f.resp)
			c.fn(&s)
			if _, err := SignSnapshotResponse(&s, f.key); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %s: %v", c.name, err)
			}
		})
	}
	// Exactly 30 seconds is allowed; empty arrays are allowed; rule_enabled
	// false is a valid document.
	s := cloneSnapshot(f.resp)
	s.NotAfter = "2026-12-20T10:00:35.000Z"
	if _, err := SignSnapshotResponse(&s, f.key); err != nil {
		t.Fatalf("30 second lifetime refused: %v", err)
	}
	empty := cloneSnapshot(f.resp)
	empty.ActiveCredentials = []ActiveCredential{}
	empty.RevokedIDs = []string{}
	empty.RevokedKIDs = []string{}
	empty.DisabledAgents = []string{}
	empty.RuleEnabled = false
	if _, err := SignSnapshotResponse(&empty, f.key); err != nil {
		t.Fatalf("empty arrays / disabled rule refused: %v", err)
	}
}

func TestSnapshotBindings(t *testing.T) {
	f := newSnapFixture(t)
	raw := f.signed(t)
	s, err := VerifySnapshotResponse(raw, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckBindings(&f.qs); err != nil {
		t.Fatalf("bindings: %v", err)
	}
	if err := s.CheckBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query accepted: %v", err)
	}
	muts := []func(s *SnapshotResponse){
		func(s *SnapshotResponse) { s.RequestDigest = hexDigest("98") },
		func(s *SnapshotResponse) { s.Domain = "other.test" },
		func(s *SnapshotResponse) { s.StatusNode = "node-c" },
		func(s *SnapshotResponse) { s.ReceiverNode = "node-c" },
		func(s *SnapshotResponse) { s.Issuer = "node-c" },
		func(s *SnapshotResponse) { s.RuleID = "rule-other" },
		func(s *SnapshotResponse) { s.Challenge = strings.Repeat("34", 32) },
		func(s *SnapshotResponse) { s.RosterSeq = 8 },
		func(s *SnapshotResponse) { s.RosterDigest = hexDigest("96") },
		func(s *SnapshotResponse) { s.PolicySeq = 4 },
		func(s *SnapshotResponse) { s.PolicyDigest = hexDigest("95") },
	}
	for i, fn := range muts {
		ss := *s
		fn(&ss)
		if err := ss.CheckBindings(&f.qs); !errors.Is(err, ErrInvalid) {
			t.Fatalf("binding case %d accepted", i)
		}
	}
}

func newSnapFixture(t *testing.T) snFixture {
	t.Helper()
	pub, key := newKey(t)
	q := SnapshotQuery{
		V:            Version,
		Type:         SnapshotQueryType,
		Domain:       "example.test",
		ReceiverNode: "node-b",
		StatusNode:   "hub",
		Issuer:       "node-a",
		RuleID:       "rule-text",
		RosterSeq:    7,
		RosterDigest: hexDigest("ab"),
		PolicySeq:    3,
		PolicyDigest: hexDigest("cd"),
		Challenge:    strings.Repeat("ef", 32),
		CreatedAt:    "2026-12-20T10:00:00.000Z",
	}
	d, err := q.Digest()
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	s := SnapshotResponse{
		V:                  Version,
		Type:               SnapshotType,
		Domain:             q.Domain,
		StatusNode:         q.StatusNode,
		StatusKID:          identity.Fingerprint(pub),
		ReceiverNode:       q.ReceiverNode,
		Issuer:             q.Issuer,
		RuleID:             q.RuleID,
		RequestDigest:      d,
		Challenge:          q.Challenge,
		RosterSeq:          q.RosterSeq,
		RosterDigest:       q.RosterDigest,
		PolicySeq:          q.PolicySeq,
		PolicyDigest:       q.PolicyDigest,
		RevocationSequence: 4,
		Complete:           true,
		RuleEnabled:        true,
		ActiveCredentials: []ActiveCredential{
			{
				ID:               ids.UUIDv7(),
				CredentialDigest: hexDigest("11"),
				RequestID:        ids.UUIDv7(),
				ActionDigest:     hexDigest("22"),
				NotAfter:         "2026-12-20T10:01:00.000Z",
			},
			{
				ID:               ids.UUIDv7(),
				CredentialDigest: hexDigest("12"),
				RequestID:        ids.UUIDv7(),
				ActionDigest:     hexDigest("23"),
				NotAfter:         "2026-12-20T10:01:00.000Z",
			},
		},
		RevokedIDs:     []string{ids.UUIDv7()},
		RevokedKIDs:    []string{"sha256:" + strings.Repeat("44", 16)},
		DisabledAgents: []string{"agent-z"},
		IssuedAt:       "2026-12-20T10:00:05.000Z",
		NotAfter:       "2026-12-20T10:00:25.000Z",
	}
	return snFixture{qs: q, resp: s, pub: pub, key: key}
}

func cloneSnapshot(s SnapshotResponse) SnapshotResponse {
	out := s
	out.ActiveCredentials = append([]ActiveCredential(nil), s.ActiveCredentials...)
	out.RevokedIDs = append([]string(nil), s.RevokedIDs...)
	out.RevokedKIDs = append([]string(nil), s.RevokedKIDs...)
	out.DisabledAgents = append([]string(nil), s.DisabledAgents...)
	return out
}

func expectSnapRefused(t *testing.T, name string, doc map[string]any, pub ed25519.PublicKey) {
	t.Helper()
	if _, err := VerifySnapshotResponse(mustJSON(t, doc), pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: accepted or wrong error: %v", name, err)
	}
}
