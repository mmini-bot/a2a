package delegationstatus

import (
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestEligibilityOrderAndCauses(t *testing.T) {
	newStore := func(t *testing.T) (*Store, credential.CredentialV2) {
		t.Helper()
		s := queryStore(t)
		c := sample(1)
		registerStore(t, s, c)
		return s, c
	}
	checkResult := func(t *testing.T, s *Store, c *credential.CredentialV2, at time.Time, status, cause string) {
		t.Helper()
		res, err := s.Eligibility(c, at)
		check(t, err, nil)
		if res.Status != status || res.Cause != cause {
			t.Fatalf("eligibility = %+v, want %s/%s", res, status, cause)
		}
		if status != EligibilityRefused && res.Cause != "" {
			t.Fatalf("non-refusal carried cause %q", res.Cause)
		}
	}

	t.Run("eligible", func(t *testing.T) {
		s, c := newStore(t)
		checkResult(t, s, &c, now, EligibilityEligible, "")
	})
	t.Run("stale heads first", func(t *testing.T) {
		s, c := newStore(t)
		check(t, s.SetRuleEnabled(false), nil)
		check(t, s.RevokeID(c.ID), nil)
		c.RosterSeq++
		c.NotBefore = ids.Format(now.Add(-time.Hour))
		c.NotAfter = ids.Format(now.Add(time.Hour))
		checkResult(t, s, &c, now.Add(-2*time.Hour), EligibilityStaleHeads, "")
	})
	t.Run("outside validity before refused", func(t *testing.T) {
		s, c := newStore(t)
		check(t, s.SetRuleEnabled(false), nil)
		check(t, s.RevokeID(c.ID), nil)
		c.NotBefore = ids.Format(now.Add(time.Millisecond))
		checkResult(t, s, &c, now, EligibilityOutsideValidity, "")
		c.NotBefore = ids.Format(now)
		c.NotAfter = ids.Format(now)
		checkResult(t, s, &c, now, EligibilityOutsideValidity, "")
	})
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, s *Store, c *credential.CredentialV2)
		cause string
	}{
		{"rule disabled wins", func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.SetRuleEnabled(false), nil)
			check(t, s.RevokeID(c.ID), nil)
			check(t, s.RevokeKID(c.IssuerKID), nil)
			check(t, s.DisableAgent(c.SubjectAgent), nil)
		}, CauseRuleDisabled},
		{"credential revoked next", func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.RevokeID(c.ID), nil)
			check(t, s.RevokeKID(c.IssuerKID), nil)
			check(t, s.DisableAgent(c.SubjectAgent), nil)
		}, CauseCredentialRevoked},
		{"kid revoked next", func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.RevokeKID(c.CallerKID), nil)
			check(t, s.DisableAgent(c.SubjectAgent), nil)
		}, CauseKIDRevoked},
		{"agent disabled last", func(t *testing.T, s *Store, c *credential.CredentialV2) {
			check(t, s.DisableAgent(c.DestinationAgent), nil)
		}, CauseAgentDisabled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newStore(t)
			tc.setup(t, s, &c)
			checkResult(t, s, &c, now, EligibilityRefused, tc.cause)
			check(t, s.CheckIssuance(&c, now), ErrRevoked)
		})
	}
	t.Run("check issuance maps only refused", func(t *testing.T) {
		s, c := newStore(t)
		check(t, s.CheckIssuance(&c, now), nil)
		check(t, s.SetRuleEnabled(false), nil)
		check(t, s.CheckIssuance(&c, now), ErrRevoked)
		check(t, s.SetRuleEnabled(true), nil)
		if err := s.CheckIssuance(&c, now.Add(7e9)); !errors.Is(err, ErrOutsideValidity) || errors.Is(err, ErrRevoked) {
			t.Fatalf("outside validity = %v", err)
		}
		c.RosterSeq++
		if err := s.CheckIssuance(&c, now); !errors.Is(err, ErrStaleHeads) || errors.Is(err, ErrRevoked) {
			t.Fatalf("stale heads = %v", err)
		}
	})
}
