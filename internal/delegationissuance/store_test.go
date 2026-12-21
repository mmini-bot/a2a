package delegationissuance

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

func newChallenge(t *testing.T, requestID string) *delegationexchange.IssueChallenge {
	t.Helper()
	return &delegationexchange.IssueChallenge{
		V:             delegationexchange.Version,
		Type:          delegationexchange.IssueChallengeType,
		Domain:        "example.test",
		Issuer:        "hub",
		IssuerKID:     "sha256:" + strings.Repeat("1a", 16),
		SubjectNode:   "node-a",
		SubjectAgent:  "agent-a",
		CallerKID:     "sha256:" + strings.Repeat("1a", 16),
		RuleID:        "rule-text",
		RequestDigest: "sha256:" + strings.Repeat("ab", 32),
		RequestID:     requestID,
		ActionDigest:  "sha256:" + strings.Repeat("cd", 32),
		RosterSeq:     7,
		RosterDigest:  "sha256:" + strings.Repeat("11", 32),
		PolicySeq:     3,
		PolicyDigest:  "sha256:" + strings.Repeat("22", 32),
		ClientNonce:   strings.Repeat("ef", 32),
		Challenge:     strings.Repeat("12", 32),
		IssuedAt:      "2026-12-20T10:00:00.000Z",
		NotAfter:      "2026-12-20T10:00:30.000Z",
	}
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestChallengeLifecycle(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.UUIDv7()
	ch := newChallenge(t, rid)
	if err := s.RecordChallenge(ch); err != nil {
		t.Fatalf("record: %v", err)
	}
	if err := s.RecordChallenge(ch); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate challenge: %v", err)
	}
	now := at(t, "2026-12-20T10:00:05.000Z")
	// A different request id is a mismatch, and it does not consume.
	if err := s.ConsumeChallenge(ch.Challenge, ids.UUIDv7(), now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("mismatched id: %v", err)
	}
	if err := s.ConsumeChallenge(ch.Challenge, rid, at(t, ch.IssuedAt).Add(-time.Nanosecond)); !errors.Is(err, ErrNotYetValid) {
		t.Fatalf("early consumption: %v", err)
	}
	// Success, then single use.
	if err := s.ConsumeChallenge(ch.Challenge, rid, now); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := s.ConsumeChallenge(ch.Challenge, rid, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("second consume: %v", err)
	}
	// Unknown challenge.
	other := newChallenge(t, ids.UUIDv7())
	other.Challenge = strings.Repeat("78", 32)
	if err := s.ConsumeChallenge(other.Challenge, other.RequestID, now); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown challenge: %v", err)
	}
	// Expired: now equals not_after is already expired.
	rid2 := ids.UUIDv7()
	ch2 := newChallenge(t, rid2)
	ch2.Challenge = strings.Repeat("34", 32)
	if err := s.RecordChallenge(ch2); err != nil {
		t.Fatal(err)
	}
	if err := s.ConsumeChallenge(ch2.Challenge, rid2, at(t, "2026-12-20T10:00:30.000Z")); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired challenge: %v", err)
	}
	// Bad input formats.
	if err := s.ConsumeChallenge("not-hex", rid, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad challenge format: %v", err)
	}
	if err := s.RecordChallenge(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil challenge: %v", err)
	}
}

func TestIssuanceHistory(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.UUIDv7()
	ch := newChallenge(t, rid)
	now := at(t, "2026-12-20T10:00:06.000Z")
	if err := s.RecordChallenge(ch); err != nil {
		t.Fatal(err)
	}
	signedDigest := "sha256:" + strings.Repeat("ee", 32)
	// Issuance before consumption is refused.
	if _, _, err := s.RecordIssuance(rid, signedDigest, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("issuance before consumption: %v", err)
	}
	if err := s.ConsumeChallenge(ch.Challenge, rid, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RecordIssuance(rid, signedDigest, ch.Challenge, "sha256:"+strings.Repeat("00", 32), now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("mismatched action digest: %v", err)
	}
	if rec, ok, err := s.RecordIssuance(rid, signedDigest, ch.Challenge, ch.ActionDigest, now); err != nil || !ok || rec == nil {
		t.Fatalf("record issuance: %v %v %v", rec, ok, err)
	}
	for _, bad := range []string{"", signedDigest[1:], signedDigest + "0", strings.ToUpper(signedDigest), "sha256:" + strings.Repeat("A", 64)} {
		if _, _, err := s.RecordIssuance(rid, bad, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) {
			t.Fatalf("bad request digest %q: %v", bad, err)
		}
	}
	// Same request id and digest: idempotent, created false.
	rec, created, err := s.RecordIssuance(rid, signedDigest, ch.Challenge, ch.ActionDigest, now)
	if err != nil || created || rec == nil || rec.RequestID != rid {
		t.Fatalf("repeat issuance: %v %v %v", rec, created, err)
	}
	// Same request id, different digest: conflict.
	if _, _, err := s.RecordIssuance(rid, "sha256:"+strings.Repeat("ff", 32), ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting issuance: %v", err)
	}
	// Lookup.
	got, err := s.LookupIssuance(rid)
	if err != nil || got == nil || got.RequestDigest != signedDigest || got.Challenge != ch.Challenge {
		t.Fatalf("lookup: %v %v", got, err)
	}
	missing, err := s.LookupIssuance(ids.UUIDv7())
	if err != nil || missing != nil {
		t.Fatalf("missing lookup: %v %v", missing, err)
	}
	if _, _, err := s.RecordIssuance(ids.UUIDv7(), signedDigest, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("mismatched marker request id: %v", err)
	}
	// Bad formats.
	if _, _, err := s.RecordIssuance("not-a-uuid", signedDigest, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad request id: %v", err)
	}
	if _, err := s.LookupIssuance("../../etc/passwd"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("path-like request id: %v", err)
	}
}

func TestStoreRefusesNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rid := ids.UUIDv7()
	ch := newChallenge(t, rid)
	// A directory where the consumed marker would go.
	if err := os.Mkdir(filepath.Join(dir, "challenges", ch.Challenge+".consumed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordChallenge(ch); err != nil {
		t.Fatal(err)
	}
	if err := s.ConsumeChallenge(ch.Challenge, rid, at(t, "2026-12-20T10:00:05.000Z")); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrConsumed) {
		t.Fatalf("non-regular consumed path: %v", err)
	}
}

func TestRecordChallengeValidation(t *testing.T) {
	for name, mutate := range map[string]func(*delegationexchange.IssueChallenge){
		"empty rule":      func(c *delegationexchange.IssueChallenge) { c.RuleID = "" },
		"long rule":       func(c *delegationexchange.IssueChallenge) { c.RuleID = strings.Repeat("x", 129) },
		"invalid rule":    func(c *delegationexchange.IssueChallenge) { c.RuleID = "\xff" },
		"invalid domain":  func(c *delegationexchange.IssueChallenge) { c.Domain = "\xff" },
		"roster sequence": func(c *delegationexchange.IssueChallenge) { c.RosterSeq = 0 },
		"policy sequence": func(c *delegationexchange.IssueChallenge) { c.PolicySeq = -1 },
		"roster digest":   func(c *delegationexchange.IssueChallenge) { c.RosterDigest = "bad" },
		"policy digest":   func(c *delegationexchange.IssueChallenge) { c.PolicyDigest = "bad" },
		"offset":          func(c *delegationexchange.IssueChallenge) { c.IssuedAt = "2026-12-20T10:00:00.000+00:00" },
		"comma":           func(c *delegationexchange.IssueChallenge) { c.NotAfter = "2026-12-20T10:00:30,000Z" },
		"IssuedAt":        func(c *delegationexchange.IssueChallenge) { c.IssuedAt = "bad" },
		"NotAfter":        func(c *delegationexchange.IssueChallenge) { c.NotAfter = "bad" },
		"RequestDigest":   func(c *delegationexchange.IssueChallenge) { c.RequestDigest = "bad" },
		"ActionDigest":    func(c *delegationexchange.IssueChallenge) { c.ActionDigest = "bad" },
		"ClientNonce":     func(c *delegationexchange.IssueChallenge) { c.ClientNonce = strings.Repeat("F", 64) },
		"Domain":          func(c *delegationexchange.IssueChallenge) { c.Domain = strings.Repeat("x", 129) },
		"Issuer":          func(c *delegationexchange.IssueChallenge) { c.Issuer = "bad/node" },
		"SubjectNode":     func(c *delegationexchange.IssueChallenge) { c.SubjectNode = "bad/node" },
		"SubjectAgent":    func(c *delegationexchange.IssueChallenge) { c.SubjectAgent = "bad/agent" },
		"IssuerKID":       func(c *delegationexchange.IssueChallenge) { c.IssuerKID = "bad" },
		"CallerKID":       func(c *delegationexchange.IssueChallenge) { c.CallerKID = "bad" },
		"empty domain":    func(c *delegationexchange.IssueChallenge) { c.Domain = "" },
		"empty interval":  func(c *delegationexchange.IssueChallenge) { c.NotAfter = c.IssuedAt },
		"too long":        func(c *delegationexchange.IssueChallenge) { c.NotAfter = "2026-12-20T10:00:30.001Z" },
	} {
		t.Run(name, func(t *testing.T) {
			s, err := OpenStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ch := newChallenge(t, ids.UUIDv7())
			mutate(ch)
			if err := s.RecordChallenge(ch); !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid challenge, got %v", err)
			}
		})
	}
}

func TestConsumeNoncanonicalTimestamp(t *testing.T) {
	for _, field := range []string{"issued_at", "not_after"} {
		t.Run(field, func(t *testing.T) {
			s, ch, _ := issueFixture(t)
			path := s.challengePath(ch.Challenge)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			stamp, bad := ch.IssuedAt, "2026-12-20T10:00:00,000Z"
			if field == "not_after" {
				stamp, bad = ch.NotAfter, "2026-12-20T10:00:30.000+00:00"
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(raw), stamp, bad, 1)), 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, at(t, ch.IssuedAt)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("consume: %v", err)
			}
		})
	}
}

func TestExistingMarkerErrorDirectory(t *testing.T) {
	s, ch, _ := issueFixture(t)
	path := s.consumedPath(ch.Challenge)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	// Exercise the post-create check directly because ConsumeChallenge
	// rejects a preexisting directory before attempting exclusive creation.
	if err := existingMarkerError(path); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrConsumed) {
		t.Fatalf("directory after exclusive create: %v", err)
	}
}
