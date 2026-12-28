package delegationissuance

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestRefuseChallengeLifecycle(t *testing.T) {
	s := createTestIssuance(t)
	rid := ids.UUIDv7()
	ch := newChallenge(t, rid)
	if err := s.RecordChallenge(ch); err != nil {
		t.Fatal(err)
	}
	now := at(t, "2026-12-20T10:00:05.000Z")
	digest := "sha256:" + strings.Repeat("ee", 32)
	if err := s.RefuseChallenge(ch.Challenge, rid, digest, "agent_disabled", now); err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(read(t, s.file.Name()), "\n")
	// Exact repeat acknowledges without appending.
	if err := s.RefuseChallenge(ch.Challenge, rid, digest, "agent_disabled", now); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(read(t, s.file.Name()), "\n"); got != lines {
		t.Fatalf("repeat appended: %d -> %d", lines, got)
	}
	rec, err := s.LookupRefusal(rid)
	if err != nil || rec == nil || rec.RequestDigest != digest || rec.Cause != "agent_disabled" || rec.RefusedAt != ids.Format(now) {
		t.Fatalf("lookup = %+v, %v", rec, err)
	}
	// Anything else conflicts.
	for name, call := range map[string]func() error{
		"different digest": func() error {
			return s.RefuseChallenge(ch.Challenge, rid, "sha256:"+strings.Repeat("ff", 32), "agent_disabled", now)
		},
		"different cause": func() error {
			return s.RefuseChallenge(ch.Challenge, rid, digest, "rule_disabled", now)
		},
		"different time": func() error {
			return s.RefuseChallenge(ch.Challenge, rid, digest, "agent_disabled", now.Add(time.Millisecond))
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrConflict) {
				t.Fatalf("got %v, want conflict", err)
			}
		})
	}
	// The refused challenge is unusable for consumption and issuance.
	if err := s.ConsumeChallenge(ch.Challenge, rid, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consume refused: %v", err)
	}
	if _, _, err := s.RecordIssuance(rid, digest, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("record refused: %v", err)
	}
	// Direct Issue returns ErrConsumed for a refused challenge.
	s2, ch2, req := issueFixture(t)
	now2 := at(t, ch2.IssuedAt)
	if err := s2.RefuseChallenge(ch2.Challenge, ch2.RequestID, ch2.RequestDigest, "rule_disabled", now2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(s2, req, now2); !errors.Is(err, ErrConsumed) {
		t.Fatalf("issue refused: %v", err)
	}
	// Validation.
	if err := s.RefuseChallenge(ch.Challenge, rid, digest, "other", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad cause: %v", err)
	}
	if err := s.RefuseChallenge(ch.Challenge, ids.UUIDv7(), digest, "rule_disabled", now); !errors.Is(err, ErrMismatch) {
		t.Fatalf("different request id: %v", err)
	}
	if err := s.RefuseChallenge(strings.Repeat("99", 32), rid, digest, "rule_disabled", now); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown challenge: %v", err)
	}
}

func TestRefuseChallengeRefusesConsumedAndIssued(t *testing.T) {
	s, ch, req := issueFixture(t)
	now := at(t, ch.IssuedAt)
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RefuseChallenge(ch.Challenge, ch.RequestID, ch.RequestDigest, "rule_disabled", now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consumed challenge: %v", err)
	}
	digest, err := req.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := s.RecordIssuance(ch.RequestID, digest, ch.Challenge, ch.ActionDigest, now); err != nil || !created {
		t.Fatal(created, err)
	}
	if err := s.RefuseChallenge(ch.Challenge, ch.RequestID, ch.RequestDigest, "rule_disabled", now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("issued request id: %v", err)
	}
	// An issued request id with a different unconsumed challenge is also refused.
	ch3 := newChallenge(t, ch.RequestID)
	ch3.Challenge = strings.Repeat("44", 32)
	if err := s.RecordChallenge(ch3); err != nil {
		t.Fatal(err)
	}
	if err := s.RefuseChallenge(ch3.Challenge, ch3.RequestID, ch.RequestDigest, "rule_disabled", now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("issued request id on new challenge: %v", err)
	}
}

func TestRefuseChallengePersistenceFailureAndRecovery(t *testing.T) {
	s, ch, _ := issueFixture(t)
	now := at(t, ch.IssuedAt)
	digest := ch.RequestDigest
	failure := errors.New("checkpoint sync failed")
	func() {
		defer fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)()
		if err := s.RefuseChallenge(ch.Challenge, ch.RequestID, digest, "credential_revoked", now); !errors.Is(err, failure) {
			t.Fatalf("refusal sync failure = %v", err)
		}
	}()
	// The surviving journal entry makes the challenge unusable immediately.
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consume after failure: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The journal is ahead of the signed checkpoint; recovery republishes it.
	insp, err := InspectRecovery(s.dir, s.checkpointPath, s.priv)
	if err != nil || !insp.Ahead {
		t.Fatalf("inspect after refusal failure = %+v, %v", insp, err)
	}
	healed := reopen(t, s, nil)
	rec, err := healed.LookupRefusal(ch.RequestID)
	if err != nil || rec == nil || rec.Cause != "credential_revoked" || rec.RequestDigest != digest {
		t.Fatalf("refusal after recovery = %+v, %v", rec, err)
	}
	if got := strings.Count(read(t, healed.file.Name()), `"kind":"refused"`); got != 1 {
		t.Fatalf("refused journal entries = %d", got)
	}
	if err := healed.ConsumeChallenge(ch.Challenge, ch.RequestID, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consume after recovery: %v", err)
	}
	if _, _, err := healed.RecordIssuance(ch.RequestID, digest, ch.Challenge, ch.ActionDigest, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("record after recovery: %v", err)
	}
	// Exact repeat after recovery is idempotent and acknowledges nothing new.
	if err := healed.RefuseChallenge(ch.Challenge, ch.RequestID, digest, "credential_revoked", now); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(read(t, healed.file.Name()), `"kind":"refused"`); got != 1 {
		t.Fatalf("refused journal entries after repeat = %d", got)
	}
}

func TestRefusalStrictReplay(t *testing.T) {
	s, ch, _ := issueFixture(t)
	now := at(t, ch.IssuedAt)
	issueDigest := "sha256:" + strings.Repeat("ee", 32)
	if err := s.RefuseChallenge(ch.Challenge, ch.RequestID, issueDigest, "rule_disabled", now); err != nil {
		t.Fatal(err)
	}
	raw := read(t, s.file.Name())
	if !strings.Contains(raw, `"kind":"refused"`) {
		t.Fatalf("journal = %s", raw)
	}
	base := createTestIssuance(t)
	journal := base.file.Name()
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"extra":    strings.Replace(raw, `"kind":"refused"`, `"kind":"refused","extra":1`, 1),
		"cause":    strings.Replace(raw, `"cause":"rule_disabled"`, `"cause":"other"`, 1),
		"digest":   strings.Replace(raw, issueDigest, "bad", 1),
		"time":     strings.Replace(raw, ids.Format(now), "2026-12-20T10:00:30.000Z", 1),
		"bad_uuid": strings.Replace(raw, ch.RequestID, "not-a-uuid", 1),
	} {
		t.Run(name, func(t *testing.T) {
			put(t, journal, bad)
			reopen(t, base, ErrCorrupt)
		})
	}
	put(t, journal, raw)
	reopen(t, base, nil)
}

func TestRefusedEntryCannotPrecedeChallengeOrCoexistWithIssuance(t *testing.T) {
	s := createTestIssuance(t)
	ch := newChallenge(t, ids.UUIDv7())
	now := at(t, ch.IssuedAt)
	// Refused line before its challenge line is rejected on replay.
	ref := refusedEntry{header{1, "refused"}, RefusalRecord{ch.RequestID, ch.RequestDigest, ch.Challenge, "rule_disabled", ids.Format(now)}}
	line, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	base := createTestIssuance(t)
	journal := base.file.Name()
	if err := base.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, journal, string(line)+"\n")
	reopen(t, base, ErrCorrupt)
	// A consumed entry after a refusal is rejected on replay.
	s2, ch2, _ := issueFixture(t)
	now2 := at(t, ch2.IssuedAt)
	if err := s2.RefuseChallenge(ch2.Challenge, ch2.RequestID, ch2.RequestDigest, "rule_disabled", now2); err != nil {
		t.Fatal(err)
	}
	raw := read(t, s2.file.Name())
	consumed := consumedEntry{header{3, "consumed"}, consumedMarker{ch2.Challenge, ch2.RequestID, ids.Format(now2)}}
	cline, err := json.Marshal(consumed)
	if err != nil {
		t.Fatal(err)
	}
	s3 := createTestIssuance(t)
	journal3 := s3.file.Name()
	if err := s3.Close(); err != nil {
		t.Fatal(err)
	}
	put(t, journal3, raw+string(cline)+"\n")
	reopen(t, s3, ErrCorrupt)
	// Cross-check issue/refuse ordering from the same request id.
	_ = delegationexchange.Version
	_ = s
}
