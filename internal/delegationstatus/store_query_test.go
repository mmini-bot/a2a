package delegationstatus

import (
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func registerStore(t *testing.T, s *Store, c credential.CredentialV2) *Record {
	t.Helper()
	r, err := s.RegisterCredential(raw(t, c))
	check(t, err, nil)
	return r
}

func queryStore(t *testing.T) *Store {
	t.Helper()
	s := layout(t).create(t)
	check(t, s.SetHeads(heads), nil)
	return s
}

func TestStoreRuleEnabled(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	enabled, err := s.RuleEnabled()
	check(t, err, nil)
	if !enabled {
		t.Fatal("new store rule disabled")
	}
	seq, err := s.RevocationSequence()
	check(t, err, nil)
	if seq != 0 {
		t.Fatalf("initial sequence %d", seq)
	}
	// Each transition advances the sequence in either direction.
	check(t, s.SetRuleEnabled(false), nil)
	enabled, err = s.RuleEnabled()
	check(t, err, nil)
	if enabled {
		t.Fatal("rule still enabled")
	}
	seq, err = s.RevocationSequence()
	check(t, err, nil)
	if seq != 1 {
		t.Fatalf("sequence %d after disable, want 1", seq)
	}
	// Repeating the current value is a no-op for the sequence.
	check(t, s.SetRuleEnabled(false), nil)
	seq, err = s.RevocationSequence()
	check(t, err, nil)
	if seq != 1 {
		t.Fatalf("repeated disable advanced sequence to %d", seq)
	}
	check(t, s.SetRuleEnabled(true), nil)
	enabled, err = s.RuleEnabled()
	check(t, err, nil)
	if !enabled {
		t.Fatal("rule still disabled")
	}
	seq, err = s.RevocationSequence()
	check(t, err, nil)
	if seq != 2 {
		t.Fatalf("sequence %d after enable, want 2", seq)
	}
	// A persisted disable survives reopen.
	check(t, s.SetRuleEnabled(false), nil)
	check(t, s.Close(), nil)
	s = d.open(t, nil)
	enabled, err = s.RuleEnabled()
	check(t, err, nil)
	if enabled {
		t.Fatal("disabled rule lost on reopen")
	}
	seq, err = s.RevocationSequence()
	check(t, err, nil)
	if seq != 3 {
		t.Fatalf("sequence %d after reopen, want 3", seq)
	}
	check(t, s.SetRuleEnabled(true), nil)
	enabled, err = s.RuleEnabled()
	check(t, err, nil)
	if !enabled {
		t.Fatal("rule not re-enabled")
	}
}

func TestStoreRecordCount(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	count, err := s.RecordCount()
	check(t, err, nil)
	if count != 0 {
		t.Fatalf("empty store count %d", count)
	}
	c1, c2 := sample(1), sample(2)
	r1 := registerStore(t, s, c1)
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 1 {
		t.Fatalf("count %d after first registration", count)
	}
	// Re-registering the same credential does not add a record.
	again := registerStore(t, s, c1)
	if again.CredentialDigest != r1.CredentialDigest {
		t.Fatal("duplicate registration changed record")
	}
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 1 {
		t.Fatalf("count %d after duplicate registration", count)
	}
	registerStore(t, s, c2)
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 2 {
		t.Fatalf("count %d after second registration", count)
	}
	// Revocations and rule toggles never change the record count.
	check(t, s.RevokeID(c1.ID), nil)
	check(t, s.RevokeKID(c1.IssuerKID), nil)
	check(t, s.DisableAgent(c1.SubjectAgent), nil)
	check(t, s.SetRuleEnabled(false), nil)
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 2 {
		t.Fatalf("count %d after revocations", count)
	}
	registerStore(t, s, sample(3))
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 3 {
		t.Fatalf("count %d after third registration", count)
	}
	check(t, s.Close(), nil)
	s = d.open(t, nil)
	count, err = s.RecordCount()
	check(t, err, nil)
	if count != 3 {
		t.Fatalf("count %d after reopen", count)
	}
}

func TestStoreCredentialByRequestID(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	c := sample(1)
	// Nothing registered yet.
	got, digest, err := s.CredentialByRequestID(c.RequestID)
	check(t, err, ErrUnknown)
	if got != nil || digest != "" {
		t.Fatalf("unknown lookup returned data: %q %q", got, digest)
	}
	r := registerStore(t, s, c)
	got, digest, err = s.CredentialByRequestID(c.RequestID)
	check(t, err, nil)
	want, err := jcs.Marshal(c)
	check(t, err, nil)
	if !slices.Equal(got, want) || digest != r.CredentialDigest {
		t.Fatalf("lookup returned %q %q, want canonical bytes and %q", got, digest, r.CredentialDigest)
	}
	// A second credential is addressable independently.
	c2 := sample(2)
	r2 := registerStore(t, s, c2)
	got, digest, err = s.CredentialByRequestID(c2.RequestID)
	check(t, err, nil)
	want2, err := jcs.Marshal(c2)
	check(t, err, nil)
	if !slices.Equal(got, want2) || digest != r2.CredentialDigest {
		t.Fatalf("second lookup returned %q %q", got, digest)
	}
	// Malformed request identifiers are invalid, not unknown.
	for _, bad := range []string{"", "bad", uuid(100)[:35], uuid(100) + "0", strings.Replace(uuid(100), "-7000-", "-4000-", 1), strings.Replace(uuid(100), "-8000-", "-c000-", 1)} {
		got, digest, err = s.CredentialByRequestID(bad)
		check(t, err, ErrInvalid)
		if got != nil || digest != "" {
			t.Fatalf("invalid lookup %q returned data", bad)
		}
	}
	// Well-formed identifiers with no matching record are unknown, including
	// an uppercase spelling of a registered request identifier.
	for _, missing := range []string{uuid(100 + 9), strings.ToUpper(c.RequestID)} {
		got, digest, err = s.CredentialByRequestID(missing)
		check(t, err, ErrUnknown)
		if got != nil || digest != "" {
			t.Fatalf("missing lookup %q returned data: %q %q", missing, got, digest)
		}
	}
	// Two distinct records sharing one request identifier conflict.
	dup := sample(3)
	dup.RequestID = c.RequestID
	registerStore(t, s, dup)
	got, digest, err = s.CredentialByRequestID(c.RequestID)
	check(t, err, ErrConflict)
	if got != nil || digest != "" {
		t.Fatalf("conflicting lookup returned data: %q %q", got, digest)
	}
}

func TestStoreQueriesAfterReopen(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	c1, c2 := sample(1), sample(2)
	r1 := registerStore(t, s, c1)
	registerStore(t, s, c2)
	check(t, s.SetRuleEnabled(false), nil)
	b, digest, err := s.CredentialByRequestID(c1.RequestID)
	check(t, err, nil)
	seq, err := s.RevocationSequence()
	check(t, err, nil)
	h, err := s.CopyHeads()
	check(t, err, nil)
	check(t, s.Close(), nil)

	s = d.open(t, nil)
	// Durable answers match the pre-close values exactly.
	b2, digest2, err := s.CredentialByRequestID(c1.RequestID)
	check(t, err, nil)
	if !slices.Equal(b, b2) || digest != digest2 || digest2 != r1.CredentialDigest {
		t.Fatalf("reopened lookup changed: %q/%q vs %q/%q", b, digest, b2, digest2)
	}
	if got, err := s.RecordCount(); err != nil || got != 2 {
		t.Fatalf("reopened count %d: %v", got, err)
	}
	if got, err := s.RuleEnabled(); err != nil || got {
		t.Fatalf("reopened rule %v: %v", got, err)
	}
	if got, err := s.RevocationSequence(); err != nil || got != seq {
		t.Fatalf("reopened sequence %d: %v", got, err)
	}
	if got, err := s.CopyHeads(); err != nil || got != h {
		t.Fatalf("reopened heads %+v: %v", got, err)
	}
	// Re-enabling after reopen advances the sequence and persists again.
	check(t, s.SetRuleEnabled(true), nil)
	if got, err := s.RuleEnabled(); err != nil || !got {
		t.Fatalf("re-enabled rule %v: %v", got, err)
	}
	if got, err := s.RevocationSequence(); err != nil || got != seq+1 {
		t.Fatalf("sequence %d after re-enable: %v", got, err)
	}
	check(t, s.Close(), nil)
	s = d.open(t, nil)
	if got, err := s.RuleEnabled(); err != nil || !got {
		t.Fatalf("rule after second reopen %v: %v", got, err)
	}
	if got, err := s.RecordCount(); err != nil || got != 2 {
		t.Fatalf("count after second reopen %d: %v", got, err)
	}
}

func TestStoreQueryClosedHandle(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	c := sample(1)
	registerStore(t, s, c)
	check(t, s.Close(), nil)
	if got, err := s.RuleEnabled(); !errors.Is(err, ErrClosed) || got {
		t.Fatalf("closed rule %v: %v", got, err)
	}
	if got, err := s.RecordCount(); !errors.Is(err, ErrClosed) || got != 0 {
		t.Fatalf("closed count %d: %v", got, err)
	}
	if b, digest, err := s.CredentialByRequestID(c.RequestID); !errors.Is(err, ErrClosed) || b != nil || digest != "" {
		t.Fatalf("closed lookup %q %q: %v", b, digest, err)
	}
	// Closure is checked before credential validation.
	if err := s.CheckIssuance(&c, now); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed issuance check: %v", err)
	}
	if err := s.CheckIssuance(nil, now); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed issuance check with nil credential: %v", err)
	}
}

func TestStoreQueryStorageTamper(t *testing.T) {
	tamper := map[string]func(t *testing.T, d disk){
		"journal": func(t *testing.T, d disk) {
			b := read(t, d.journal)
			b[len(b)/2] ^= 1
			write(t, d.journal, b)
		},
		"checkpoint": func(t *testing.T, d disk) {
			b := read(t, d.path)
			b[len(b)/2] ^= 1
			write(t, d.path, b)
		},
		"lock": func(t *testing.T, d disk) {
			lock := d.path + ".lock"
			check(t, os.Remove(lock), nil)
			f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			check(t, err, nil)
			check(t, f.Close(), nil)
		},
	}
	for name, fn := range tamper {
		t.Run(name, func(t *testing.T) {
			d := layout(t)
			s := d.create(t)
			c := sample(1)
			registerStore(t, s, c)
			fn(t, d)
			// Detected tampering reports a storage failure, not missing state.
			if got, err := s.RecordCount(); !errors.Is(err, ErrStorage) || got != 0 {
				t.Fatalf("tampered count %d: %v", got, err)
			}
			// The failed verification closes the handle.
			if got, err := s.RuleEnabled(); !errors.Is(err, ErrClosed) || got {
				t.Fatalf("rule after tamper %v: %v", got, err)
			}
			if b, digest, err := s.CredentialByRequestID(c.RequestID); !errors.Is(err, ErrClosed) || b != nil || digest != "" {
				t.Fatalf("lookup after tamper %q %q: %v", b, digest, err)
			}
			if err := s.CheckIssuance(&c, now); !errors.Is(err, ErrClosed) {
				t.Fatalf("issuance check after tamper: %v", err)
			}
			check(t, s.Close(), ErrClosed)
		})
	}
}

func TestStoreCheckIssuance(t *testing.T) {
	s := queryStore(t)
	c := sample(1)
	// CheckIssuance does not require prior registration.
	check(t, s.CheckIssuance(&c, now), nil)
	registerStore(t, s, c)
	check(t, s.CheckIssuance(&c, now), nil)
	// Validity window boundaries: [NotBefore, NotAfter).
	check(t, s.CheckIssuance(&c, now.Add(6*time.Second)), nil)
	check(t, s.CheckIssuance(&c, now.Add(7*time.Second)), ErrOutsideValidity)
	check(t, s.CheckIssuance(&c, now.Add(-time.Nanosecond)), ErrOutsideValidity)
	if errors.Is(s.CheckIssuance(&c, now.Add(7*time.Second)), ErrRevoked) {
		t.Fatal("outside validity must not report ErrRevoked")
	}
	// Configuration mismatches are invalid, never revoked.
	check(t, s.CheckIssuance(nil, now), ErrInvalid)
	for name, mutate := range map[string]func(*credential.CredentialV2){
		"domain": func(v *credential.CredentialV2) { v.Domain = "other" },
		"rule":   func(v *credential.CredentialV2) { v.RuleID = "other" },
		"issuer": func(v *credential.CredentialV2) { v.Issuer = "other" },
	} {
		t.Run("invalid_"+name, func(t *testing.T) {
			v := sample(1)
			mutate(&v)
			check(t, s.CheckIssuance(&v, now), ErrInvalid)
		})
	}
	// Each eligibility refusal reports a revoked decision; stale heads and
	// outside validity are distinct errors, not revocations.
	mutate := []struct {
		want error
		fn   func(t *testing.T, s *Store, c *credential.CredentialV2)
	}{
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) { check(t, s.SetRuleEnabled(false), nil) }},
		{ErrOutsideValidity, func(t *testing.T, s *Store, c *credential.CredentialV2) {
			c.NotBefore = ids.Format(now.Add(time.Millisecond))
		}},
		{ErrOutsideValidity, func(t *testing.T, s *Store, c *credential.CredentialV2) { c.NotAfter = ids.Format(now) }},
		{ErrStaleHeads, func(t *testing.T, s *Store, c *credential.CredentialV2) { c.RosterSeq++ }},
		{ErrStaleHeads, func(t *testing.T, s *Store, c *credential.CredentialV2) { c.RosterDigest = hash("e") }},
		{ErrStaleHeads, func(t *testing.T, s *Store, c *credential.CredentialV2) { c.PolicySeq++ }},
		{ErrStaleHeads, func(t *testing.T, s *Store, c *credential.CredentialV2) { c.PolicyDigest = hash("e") }},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) { check(t, s.RevokeID(c.ID), nil) }},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) { check(t, s.RevokeKID(c.IssuerKID), nil) }},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) { check(t, s.RevokeKID(c.CallerKID), nil) }},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.DisableAgent(c.SubjectAgent), nil)
		}},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.DisableAgent(c.RepresentedAgent), nil)
		}},
		{ErrRevoked, func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.DisableAgent(c.DestinationAgent), nil)
		}},
	}
	for i, tc := range mutate {
		s := queryStore(t)
		v := sample(1)
		registerStore(t, s, v)
		check(t, s.CheckIssuance(&v, now), nil)
		tc.fn(t, s, &v)
		check(t, s.CheckIssuance(&v, now), tc.want)
		if i == 0 {
			// Restoring the rule makes the same credential eligible again.
			check(t, s.SetRuleEnabled(true), nil)
			check(t, s.CheckIssuance(&v, now), nil)
		}
	}
	// A future NotBefore only refuses before that instant.
	s = queryStore(t)
	v := sample(1)
	v.NotBefore = ids.Format(now.Add(time.Millisecond))
	check(t, s.CheckIssuance(&v, now), ErrOutsideValidity)
	check(t, s.CheckIssuance(&v, now.Add(time.Millisecond)), nil)
	// Store heads that moved past the credential refuse it as stale heads.
	s = queryStore(t)
	v = sample(1)
	check(t, s.CheckIssuance(&v, now), nil)
	h := heads
	h.RosterSeq++
	h.RosterDigest = hash("e")
	check(t, s.SetHeads(h), nil)
	check(t, s.CheckIssuance(&v, now), ErrStaleHeads)
	// Configuration mismatches outrank a disabled rule.
	s = queryStore(t)
	v = sample(1)
	check(t, s.SetRuleEnabled(false), nil)
	bad := sample(1)
	bad.Domain = "other"
	check(t, s.CheckIssuance(&bad, now), ErrInvalid)
	check(t, s.CheckIssuance(&v, now), ErrRevoked)
}

func TestStoreQueriesConcurrent(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	check(t, s.SetHeads(heads), nil)
	var wg sync.WaitGroup
	for i := 1; i <= 8; i++ {
		b := raw(t, sample(i))
		wg.Go(func() {
			if _, err := s.RegisterCredential(b); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if err := s.SetRuleEnabled(true); err != nil {
				t.Error(err)
			}
		})
	}
	c := sample(1)
	want, err := jcs.Marshal(c)
	check(t, err, nil)
	for range 8 {
		wg.Go(func() {
			for range 8 {
				if _, err := s.RuleEnabled(); err != nil {
					t.Error(err)
				}
				if n, err := s.RecordCount(); err != nil || n < 0 || n > 8 {
					t.Errorf("count %d: %v", n, err)
				}
				b, digest, err := s.CredentialByRequestID(c.RequestID)
				switch {
				case errors.Is(err, ErrUnknown):
				case err == nil && slices.Equal(b, want) && digest != "":
				default:
					t.Errorf("credential %q/%q: %v", b, digest, err)
				}
				if err := s.CheckIssuance(&c, now); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if n, err := s.RecordCount(); err != nil || n != 8 {
		t.Fatalf("final count %d: %v", n, err)
	}
}
