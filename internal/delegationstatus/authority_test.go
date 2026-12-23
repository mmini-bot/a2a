package delegationstatus

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	now   = time.Date(2026, 12, 13, 12, 0, 0, 123000000, time.UTC)
	cfg   = Config{"lab", "issuer", "rule", "status", key("a")}
	heads = Heads{1, hash("b"), 2, hash("c")}
)

func key(s string) string  { return "sha256:" + strings.Repeat(s, 32) }
func hash(s string) string { return "sha256:" + strings.Repeat(s, 64) }
func uuid(n int) string    { return fmt.Sprintf("0192f1a0-0001-7000-8000-%012d", n) }

func sample(n int) credential.CredentialV2 {
	return credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: uuid(n), Domain: cfg.Domain, Issuer: cfg.Issuer, RuleID: cfg.RuleID,
		IssuerKID: key("b"), CallerKID: key("c"), SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver", DestinationAgent: "inbox",
		RosterSeq: 1, RosterDigest: heads.RosterDigest, PolicySeq: 2, PolicyDigest: heads.PolicyDigest,
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text", SingleUse: true,
		RequestID: uuid(100 + n), ActionDigest: hash("d"),
		IssuedAt: ids.Format(now.Add(-time.Minute)), NotBefore: ids.Format(now), NotAfter: ids.Format(now.Add(7 * time.Second)),
		Sig: base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
}

func check(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func setup(t *testing.T) *Authority {
	t.Helper()
	a, err := New(cfg)
	check(t, err, nil)
	check(t, a.SetHeads(heads), nil)
	return a
}

func raw(t *testing.T, c credential.CredentialV2) []byte {
	t.Helper()
	b, err := json.MarshalIndent(c, "", "  ")
	check(t, err, nil)
	return b
}

func register(t *testing.T, a *Authority, c credential.CredentialV2) *Record {
	t.Helper()
	r, err := a.RegisterCredential(raw(t, c))
	check(t, err, nil)
	return r
}

func query(r *Record) dx.StatusQuery {
	return dx.StatusQuery{V: 1, Type: dx.StatusQueryType, Domain: cfg.Domain, Issuer: cfg.Issuer, RuleID: cfg.RuleID,
		StatusNode: cfg.StatusNode, ReceiverNode: r.AudienceNode,
		ID: r.ID, CredentialDigest: r.CredentialDigest, RequestID: r.RequestID, ActionDigest: r.ActionDigest,
		RosterSeq: heads.RosterSeq, RosterDigest: heads.RosterDigest, PolicySeq: heads.PolicySeq, PolicyDigest: heads.PolicyDigest,
		Challenge: strings.Repeat("f", 64), CreatedAt: ids.Format(now)}
}

func snapshot() dx.SnapshotQuery {
	return dx.SnapshotQuery{V: 1, Type: dx.SnapshotQueryType, Domain: cfg.Domain, Issuer: cfg.Issuer, RuleID: cfg.RuleID,
		StatusNode: cfg.StatusNode, ReceiverNode: "receiver",
		RosterSeq: heads.RosterSeq, RosterDigest: heads.RosterDigest, PolicySeq: heads.PolicySeq, PolicyDigest: heads.PolicyDigest,
		Challenge: strings.Repeat("e", 64), CreatedAt: ids.Format(now)}
}

func TestConfigAndHeads(t *testing.T) {
	for _, bad := range []func(*Config){
		func(c *Config) { c.Domain = "bad domain" },
		func(c *Config) { c.RuleID = strings.Repeat("a", 129) },
		func(c *Config) { c.Issuer = "!" },
		func(c *Config) { c.StatusNode = "" },
		func(c *Config) { c.StatusKID = key("A") },
	} {
		c := cfg
		bad(&c)
		_, err := New(c)
		check(t, err, ErrInvalid)
	}
	a := setup(t)
	h := heads
	check(t, a.SetHeads(h), nil)
	for _, bad := range []Heads{{0, h.RosterDigest, 2, h.PolicyDigest}, {1, h.RosterDigest, 1 << 53, h.PolicyDigest}, {1, "bad", 2, h.PolicyDigest}, {1, h.RosterDigest, 2, key("a")}} {
		check(t, a.SetHeads(bad), ErrInvalid)
	}
	for _, bad := range []Heads{{1, hash("e"), 3, h.PolicyDigest}, {2, h.RosterDigest, 2, hash("e")}, {2, h.RosterDigest, 1, h.PolicyDigest}} {
		check(t, a.SetHeads(bad), ErrConflict)
		if a.CopyHeads() != heads {
			t.Fatal("partial update")
		}
	}
	h.RosterSeq++
	h.RosterDigest = hash("f")
	check(t, a.SetHeads(h), nil)
	h.PolicySeq = 1<<53 - 1
	h.PolicyDigest = hash("e")
	check(t, a.SetHeads(h), nil)
	if a.CopyHeads() != h {
		t.Fatal(a.CopyHeads())
	}
	h.RosterSeq--
	check(t, a.SetHeads(h), ErrConflict)
}

func TestRegistration(t *testing.T) {
	a := setup(t)
	c := sample(1)
	b := raw(t, c)
	canonical, err := jcs.Transform(b)
	check(t, err, nil)
	r := register(t, a, c)
	if r.CredentialDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) {
		t.Fatal(r.CredentialDigest)
	}
	r.ID = "changed"
	r.Scope[0] = "changed"
	r.CredentialDigest = ""
	again, err := a.RegisterCredential(canonical)
	check(t, err, nil)
	if again.ID != c.ID || again.Scope[0] != c.Operation || again.CredentialDigest == "" {
		t.Fatal(again)
	}
	c.SubjectAgent = "other"
	_, err = a.RegisterCredential(raw(t, c))
	check(t, err, ErrConflict)
	for _, bad := range []func(*credential.CredentialV2){
		func(c *credential.CredentialV2) { c.Domain = "other" },
		func(c *credential.CredentialV2) { c.Issuer = "other" },
		func(c *credential.CredentialV2) { c.RuleID = "other" },
		func(c *credential.CredentialV2) { c.Sig = "" },
		func(c *credential.CredentialV2) { c.NotAfter = "2026-12-13T12:00:07Z" },
		func(c *credential.CredentialV2) { c.SubjectAgent = "!" },
	} {
		v := sample(2)
		bad(&v)
		_, err = a.RegisterCredential(raw(t, v))
		check(t, err, ErrInvalid)
	}
	check(t, a.RevokeID(uuid(2)), nil)
	register(t, a, sample(2))
	q := query(register(t, a, sample(2)))
	assertDecision(t, a, q, dx.DecisionRevoked, 7)
}

func TestRevocations(t *testing.T) {
	a := setup(t)
	check(t, a.RevokeID(strings.ToUpper(uuid(1))), ErrInvalid)
	check(t, a.RevokeID("bad"), ErrInvalid)
	check(t, a.RevokeKID(hash("a")), ErrInvalid)
	check(t, a.DisableAgent("bad name"), ErrInvalid)
	a.SetRuleEnabled(true)
	if a.RevocationSequence() != 0 {
		t.Fatal("unexpected sequence")
	}
	for i, op := range []func() error{
		func() error { return a.RevokeID(uuid(1)) },
		func() error { return a.RevokeKID(key("d")) },
		func() error { return a.DisableAgent("caller") },
		func() error { a.SetRuleEnabled(false); return nil },
		func() error { a.SetRuleEnabled(true); return nil },
	} {
		check(t, op(), nil)
		check(t, op(), nil)
		if a.RevocationSequence() != int64(i+1) {
			t.Fatal(i, a.RevocationSequence())
		}
	}
}

func assertDecision(t *testing.T, a *Authority, q dx.StatusQuery, want string, seconds int) {
	t.Helper()
	r, err := a.StatusResponse(t.Context(), &q, now.In(time.FixedZone("local", 3600)))
	check(t, err, nil)
	check(t, r.CheckBindings(&q), nil)
	if r.V != 1 || r.Type != dx.StatusType || r.StatusKID != cfg.StatusKID || r.Decision != want || r.Sig != "" ||
		r.RevocationSequence != a.RevocationSequence() || r.IssuedAt != ids.Format(now) || r.NotAfter != ids.Format(now.Add(time.Duration(seconds)*time.Second)) {
		t.Fatalf("want %s for %ds, got %+v", want, seconds, r)
	}
}

func TestStatusBindings(t *testing.T) {
	a := setup(t)
	q := query(register(t, a, sample(1)))
	assertDecision(t, a, q, dx.DecisionActive, 7)
	check(t, a.RevokeID(q.ID), nil)
	for _, change := range []func(*dx.StatusQuery){
		func(q *dx.StatusQuery) { q.ID = uuid(2) },
		func(q *dx.StatusQuery) { q.CredentialDigest = hash("a") },
		func(q *dx.StatusQuery) { q.ActionDigest = hash("a") },
		func(q *dx.StatusQuery) { q.RequestID = uuid(2) },
		func(q *dx.StatusQuery) { q.ReceiverNode = "other" },
	} {
		other := q
		change(&other)
		assertDecision(t, a, other, dx.DecisionUnknown, 10)
	}
}

func TestEligibility(t *testing.T) {
	for _, name := range []string{"id", "issuer", "caller", "subject", "represented", "destination", "expired", "future", "rule", "roster", "policy", "rosterDigest", "policyDigest"} {
		t.Run(name, func(t *testing.T) {
			a := setup(t)
			c := sample(1)
			seconds := 7
			switch name {
			case "id":
				check(t, a.RevokeID(c.ID), nil)
			case "issuer":
				check(t, a.RevokeKID(c.IssuerKID), nil)
			case "caller":
				check(t, a.RevokeKID(c.CallerKID), nil)
			case "subject":
				check(t, a.DisableAgent(c.SubjectAgent), nil)
			case "represented":
				check(t, a.DisableAgent(c.RepresentedAgent), nil)
			case "destination":
				check(t, a.DisableAgent(c.DestinationAgent), nil)
			case "expired":
				c.NotBefore = c.IssuedAt
				c.NotAfter = ids.Format(now)
				seconds = 10
			case "future":
				c.NotBefore = ids.Format(now.Add(time.Millisecond))
			case "rule":
				a.SetRuleEnabled(false)
			case "roster":
				c.RosterSeq++
			case "policy":
				c.PolicySeq++
			case "rosterDigest":
				c.RosterDigest = hash("e")
			case "policyDigest":
				c.PolicyDigest = hash("e")
			}
			assertDecision(t, a, query(register(t, a, c)), dx.DecisionRevoked, seconds)
			s := getSnapshot(t, a, snapshot())
			wantActive := 0
			if name == "rule" {
				wantActive = 1
			}
			if s.RuleEnabled != (name != "rule") || len(s.ActiveCredentials) != wantActive {
				t.Fatal(s)
			}
		})
	}
}

func getSnapshot(t *testing.T, a *Authority, q dx.SnapshotQuery) *dx.SnapshotResponse {
	t.Helper()
	s, err := a.SnapshotResponse(t.Context(), &q, now)
	check(t, err, nil)
	check(t, s.CheckBindings(&q), nil)
	if s.V != 1 || s.Type != dx.SnapshotType || s.StatusKID != cfg.StatusKID || !s.Complete || s.Sig != "" ||
		s.RevocationSequence != a.RevocationSequence() || s.IssuedAt != ids.Format(now) || s.NotAfter != ids.Format(now.Add(30*time.Second)) ||
		s.ActiveCredentials == nil || s.RevokedIDs == nil || s.RevokedKIDs == nil || s.DisabledAgents == nil {
		t.Fatal(s)
	}
	return s
}

func TestCoverage(t *testing.T) {
	a := setup(t)
	q := snapshot()
	empty := getSnapshot(t, a, q)
	if len(empty.ActiveCredentials)+len(empty.RevokedIDs)+len(empty.RevokedKIDs)+len(empty.DisabledAgents) != 0 {
		t.Fatal(empty)
	}
	r2 := register(t, a, sample(2))
	r1 := register(t, a, sample(1))
	for _, n := range []int{4, 3, 5} {
		c := sample(n)
		c.IssuerKID = key("e")
		c.CallerKID = key("d")
		c.SubjectAgent = "z"
		c.DestinationAgent = "a"
		if n == 5 {
			c.AudienceNode = "other"
			c.DestinationNode = "other"
			c.SubjectAgent = "outside"
			c.CallerKID = key("f")
		}
		register(t, a, c)
		check(t, a.RevokeID(c.ID), nil)
		check(t, a.RevokeKID(c.CallerKID), nil)
		check(t, a.RevokeKID(c.IssuerKID), nil)
		check(t, a.DisableAgent(c.SubjectAgent), nil)
		check(t, a.DisableAgent(c.DestinationAgent), nil)
	}
	check(t, a.RevokeKID(cfg.StatusKID), nil)
	check(t, a.RevokeID(uuid(99)), nil)
	s := getSnapshot(t, a, q)
	var want []dx.ActiveCredential
	for _, r := range []*Record{r1, r2} {
		want = append(want, dx.ActiveCredential{ID: r.ID, CredentialDigest: r.CredentialDigest, RequestID: r.RequestID, ActionDigest: r.ActionDigest, NotAfter: r.NotAfter})
	}
	if !slices.Equal(s.ActiveCredentials, want) ||
		!slices.Equal(s.RevokedIDs, []string{uuid(3), uuid(4)}) ||
		!slices.Equal(s.RevokedKIDs, []string{key("d"), key("e")}) ||
		!slices.Equal(s.DisabledAgents, []string{"a", "z"}) {
		t.Fatal(s)
	}
	q.ReceiverNode = "uncovered"
	s = getSnapshot(t, a, q)
	if len(s.ActiveCredentials)+len(s.RevokedIDs)+len(s.RevokedKIDs)+len(s.DisabledAgents) != 0 {
		t.Fatal(s)
	}
}

func TestQueryValidation(t *testing.T) {
	a := setup(t)
	q := query(register(t, a, sample(1)))
	s := snapshot()
	ctx := t.Context()
	for _, sign := range []time.Duration{-1, 1} {
		for _, extra := range []time.Duration{0, time.Millisecond} {
			var want error
			if extra != 0 {
				want = ErrInvalid
			}
			x, y := q, s
			x.CreatedAt = ids.Format(now.Add(sign * (5*time.Second + extra)))
			y.CreatedAt = ids.Format(now.Add(sign * (30*time.Second + extra)))
			_, err := a.StatusResponse(ctx, &x, now)
			check(t, err, want)
			_, err = a.SnapshotResponse(ctx, &y, now)
			check(t, err, want)
		}
	}
	both := func(ctx context.Context, q *dx.StatusQuery, s *dx.SnapshotQuery, at time.Time, want error) {
		t.Helper()
		_, err := a.StatusResponse(ctx, q, at)
		check(t, err, want)
		_, err = a.SnapshotResponse(ctx, s, at)
		check(t, err, want)
	}
	both(nil, &q, &s, now, ErrInvalid)
	both(ctx, nil, nil, now, ErrInvalid)
	both(ctx, &q, &s, time.Time{}, ErrInvalid)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	both(cancelled, &q, &s, now, context.Canceled)
	for _, field := range []string{"domain", "issuer", "rule", "status", "receiver", "challenge", "timestamp", "heads"} {
		x, y := q, s
		want := ErrInvalid
		switch field {
		case "domain":
			x.Domain, y.Domain = "other", "other"
		case "issuer":
			x.Issuer, y.Issuer = "other", "other"
		case "rule":
			x.RuleID, y.RuleID = "other", "other"
		case "status":
			x.StatusNode, y.StatusNode = "other", "other"
		case "receiver":
			x.ReceiverNode, y.ReceiverNode = "!", "!"
		case "challenge":
			x.Challenge, y.Challenge = "bad", "bad"
		case "timestamp":
			x.CreatedAt, y.CreatedAt = now.Format(time.RFC3339), now.Format(time.RFC3339)
		case "heads":
			x.PolicySeq++
			y.RosterDigest = hash("e")
			want = ErrConflict
		}
		both(ctx, &x, &y, now, want)
	}
	for _, field := range []*string{&q.ID, &q.CredentialDigest, &q.ActionDigest, &q.RequestID} {
		old := *field
		*field = "bad"
		_, err := a.StatusResponse(ctx, &q, now)
		check(t, err, ErrInvalid)
		*field = old
	}
}

func TestConcurrent(t *testing.T) {
	a := setup(t)
	c := sample(1)
	b := raw(t, c)
	q := query(register(t, a, c))
	s := snapshot()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 8 {
				if _, err := a.RegisterCredential(b); err != nil {
					t.Error(err)
				}
				if err := a.RevokeID(c.ID); err != nil {
					t.Error(err)
				}
			}
		})
	}
	for range 16 {
		wg.Go(func() {
			for range 8 {
				r, err := a.StatusResponse(t.Context(), &q, now)
				if err != nil || (r.RevocationSequence == 1) != (r.Decision == dx.DecisionRevoked) {
					t.Errorf("status %+v, %v", r, err)
				}
				v, err := a.SnapshotResponse(t.Context(), &s, now)
				if err != nil || int64(len(v.RevokedIDs)) != v.RevocationSequence || len(v.ActiveCredentials)+len(v.RevokedIDs) != 1 {
					t.Errorf("snapshot %+v, %v", v, err)
				}
			}
		})
	}
	wg.Wait()
	if a.RevocationSequence() != 1 {
		t.Fatal(a.RevocationSequence())
	}
}

func TestNilQueriesAndNonCanonicalTimeRejected(t *testing.T) {
	a := setup(t)
	if _, err := a.StatusResponse(context.Background(), nil, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil status query: %v", err)
	}
	if _, err := a.SnapshotResponse(context.Background(), nil, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil snapshot query: %v", err)
	}
	r := register(t, a, sample(1))
	q := query(r)
	q.CreatedAt = q.CreatedAt + "0"
	if _, err := a.StatusResponse(context.Background(), &q, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-canonical query time: %v", err)
	}
	sq := snapshot()
	sq.CreatedAt = sq.CreatedAt + "0"
	if _, err := a.SnapshotResponse(context.Background(), &sq, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-canonical snapshot time: %v", err)
	}
}

func TestSnapshotSizeBounded(t *testing.T) {
	a := setup(t)
	for i := 1; i <= 5000; i++ {
		register(t, a, sample(i))
	}
	sq := snapshot()
	got, err := a.SnapshotResponse(context.Background(), &sq, now)
	if !errors.Is(err, ErrTooLarge) || got != nil {
		t.Fatalf("oversized snapshot: %v %v", got, err)
	}
}

func TestCredentialByRequestID(t *testing.T) {
	a := setup(t)
	c := sample(1)
	_, _, err := a.CredentialByRequestID(c.RequestID)
	check(t, err, ErrUnknown)
	r := register(t, a, c)
	b, d, err := a.CredentialByRequestID(c.RequestID)
	check(t, err, nil)
	want, err := jcs.Marshal(c)
	check(t, err, nil)
	if !slices.Equal(b, want) || d != r.CredentialDigest {
		t.Fatal("incorrect reconstruction")
	}
	damaged := *r
	damaged.CredentialDigest = hash("0")
	a.records[c.ID] = damaged
	_, _, err = a.CredentialByRequestID(c.RequestID)
	check(t, err, ErrInvalid)
	c.ID = uuid(2)
	register(t, a, c)
	_, _, err = a.CredentialByRequestID(c.RequestID)
	check(t, err, ErrConflict)
}
