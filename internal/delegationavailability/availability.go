// Package delegationavailability verifies receiver-side authority evidence.
// Callers authenticate transport, pin the status key, and recheck local
// authorization and storage state immediately before admission.
package delegationavailability

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	ErrInvalid              = errors.New("invalid authority evidence")
	ErrStaleSequence        = invalid("stale revocation sequence")
	ErrRevoked              = invalid("revoked")
	ErrUnknown              = invalid("unknown credential")
	ErrExpired              = invalid("expired")
	ErrTooOld               = invalid("snapshot too old")
	ErrFuture               = invalid("future issuance")
	ErrExchangeExpired      = invalid("exchange outside monotonic window")
	ErrAuthorityUnavailable = invalid("authority unavailable")
	ErrRuleDisabled         = invalid("rule disabled")
	ErrNotEligible          = invalid("operation ineligible for protected status")
	ErrInvalidDecision      = invalid("invalid status decision")
	ErrConflict             = invalid("authorization heads conflict")
)

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }

type Profile string

const (
	ProfileFresh   Profile = "fresh"
	ProfileBounded Profile = "bounded"
)

// Allow checks availability only. Known revocation, unknown status, stale
// heads, clock and storage failures independently veto admission. Recheck
// those conditions and all applicable deadlines at commit.
func Allow(profile Profile, online, haveValidFresh, haveValidSnapshot bool, operation string) error {
	switch profile {
	case ProfileBounded:
		if operation != "send.text" {
			return ErrNotEligible
		}
		if haveValidSnapshot {
			return nil
		}
	case ProfileFresh:
		switch operation {
		case "send.text", "send.task", "send.reply":
		default:
			return ErrNotEligible
		}
	default:
		return ErrInvalid
	}
	if online && haveValidFresh {
		return nil
	}
	return ErrAuthorityUnavailable
}

// Heads must exactly match the positive sequences and digests validated by
// the exchange codec. The two sequences advance independently.
type Heads struct {
	RosterSeq    int64
	RosterDigest string
	PolicySeq    int64
	PolicyDigest string
}

type FreshRequest struct {
	Trusted         delegationclock.TrustedTime
	Query           *delegationexchange.StatusQuery
	ResponseRaw     []byte
	StatusKey       ed25519.PublicKey
	ExchangeElapsed time.Duration
	Heads           Heads
	LocalRevoked    bool
}

type FreshResult struct {
	Decision           string
	RevocationSequence uint64
	IssuedAt, NotAfter time.Time
}

func window(t delegationclock.TrustedTime, issued, end time.Time, limit time.Duration) error {
	if end.IsZero() || !issued.Before(end) || end.Sub(issued) > limit {
		return ErrInvalid
	}
	if err := t.CheckIssuancePlausible(issued); err != nil {
		if errors.Is(err, delegationclock.ErrFuture) {
			return ErrFuture
		}
		return ErrInvalid
	}
	if !t.Now.UTC().Add(t.Uncertainty).Before(end) {
		return ErrExpired
	}
	return nil
}

// AcceptFresh authorizes one attempt only. The caller must own the outstanding
// challenge and retire it on completion, timeout or abandonment. Never reuse
// the result or the challenge for another admission.
func (s *Store) AcceptFresh(req FreshRequest) (*FreshResult, error) {
	r, err := delegationexchange.VerifyStatusResponse(req.ResponseRaw, req.StatusKey)
	if err != nil {
		// The codec rejects unknown decision strings before returning a response.
		// Classify this syntax error only, never trust an unverified decision.
		if len(req.ResponseRaw) <= delegationexchange.MaxResponseBytes {
			v, _ := jcs.Decode(req.ResponseRaw)
			if obj, ok := v.(map[string]any); ok {
				if d, ok := obj["decision"].(string); ok && d != "active" && d != "unknown" && d != "revoked" {
					return nil, ErrInvalidDecision
				}
			}
		}
		return nil, errors.Join(ErrInvalid, err)
	}
	if err := r.CheckBindings(req.Query); err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	switch r.Decision {
	case delegationexchange.DecisionRevoked:
		return nil, ErrRevoked
	case delegationexchange.DecisionUnknown:
		return nil, ErrUnknown
	case delegationexchange.DecisionActive:
	default:
		return nil, ErrInvalidDecision
	}
	if req.ExchangeElapsed < 0 || req.ExchangeElapsed > 5*time.Second {
		return nil, ErrExchangeExpired
	}
	if req.LocalRevoked {
		return nil, ErrRevoked
	}
	if req.Heads != (Heads{r.RosterSeq, r.RosterDigest, r.PolicySeq, r.PolicyDigest}) {
		return nil, ErrConflict
	}
	// Verify and CheckBindings already required canonical wire timestamps.
	issued, _ := ids.Parse(r.IssuedAt)
	end, _ := ids.Parse(r.NotAfter)
	created, _ := ids.Parse(req.Query.CreatedAt)
	if issued.Before(created) {
		return nil, ErrInvalid
	}
	if err := window(req.Trusted, issued, end, delegationexchange.MaxStatusLifetime); err != nil {
		return nil, err
	}
	seq := uint64(r.RevocationSequence)
	if err := s.Advance(r.Domain, r.Issuer, seq, req.Trusted.Now); err != nil {
		return nil, err
	}
	return &FreshResult{r.Decision, seq, issued, end}, nil
}

type SnapshotRequest struct {
	Trusted                            delegationclock.TrustedTime
	Query                              *delegationexchange.SnapshotQuery
	ResponseRaw                        []byte
	StatusKey                          ed25519.PublicKey
	Heads                              Heads
	Operation                          string
	CredentialID, CredentialDigest     string
	RequestID, ActionDigest            string
	CredentialNotAfter, PolicyNotAfter time.Time
	RevokedKIDs, DisabledAgents        []string
	LocalRevoked                       bool
}

// SnapshotAcceptance is in-memory evidence for the exact credential and rule.
// Keep it unchanged and discard it if the acquisition clock is lost.
type SnapshotAcceptance struct {
	acquiredLatest                     time.Time
	Revision                           uint64
	IssuedAt, NotAfter, ValidUntil     time.Time
	CredentialNotAfter, PolicyNotAfter time.Time
	Heads                              Heads
	CredentialID, CredentialDigest     string
	Domain, Issuer, RuleID             string
}

func intersects(list, dependencies []string) bool {
	for _, v := range dependencies {
		if slices.Contains(list, v) {
			return true
		}
	}
	return false
}

// AcceptBounded verifies complete coverage for send.text only. Supply all
// dependent signing keys and subject, represented and destination agents.
func (s *Store) AcceptBounded(req SnapshotRequest) (*SnapshotAcceptance, error) {
	r, err := delegationexchange.VerifySnapshotResponse(req.ResponseRaw, req.StatusKey)
	if err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	if err := r.CheckBindings(req.Query); err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	if req.Operation != "send.text" {
		return nil, ErrNotEligible
	}
	if !r.Complete {
		return nil, ErrInvalid
	}
	if !r.RuleEnabled {
		return nil, ErrRuleDisabled
	}
	if req.Heads != (Heads{r.RosterSeq, r.RosterDigest, r.PolicySeq, r.PolicyDigest}) {
		return nil, ErrConflict
	}
	if req.LocalRevoked || slices.Contains(r.RevokedIDs, req.CredentialID) || intersects(r.RevokedKIDs, req.RevokedKIDs) || intersects(r.DisabledAgents, req.DisabledAgents) {
		return nil, ErrRevoked
	}
	found := false
	for _, c := range r.ActiveCredentials {
		if c.ID != req.CredentialID {
			continue
		}
		expiry, _ := ids.Parse(c.NotAfter)
		if found || c.CredentialDigest != req.CredentialDigest || c.RequestID != req.RequestID || c.ActionDigest != req.ActionDigest || !expiry.Equal(req.CredentialNotAfter) {
			return nil, ErrInvalid
		}
		found = true
	}
	if !found {
		return nil, ErrUnknown
	}
	issued, _ := ids.Parse(r.IssuedAt)
	end, _ := ids.Parse(r.NotAfter)
	until := end
	for _, d := range []time.Time{req.CredentialNotAfter, req.PolicyNotAfter} {
		if !d.IsZero() && d.Before(until) {
			until = d
		}
	}
	a := &SnapshotAcceptance{
		acquiredLatest: req.Trusted.Now.UTC().Add(req.Trusted.Uncertainty),
		Revision:       uint64(r.RevocationSequence), IssuedAt: issued, NotAfter: end, ValidUntil: until,
		CredentialNotAfter: req.CredentialNotAfter, PolicyNotAfter: req.PolicyNotAfter, Heads: req.Heads,
		CredentialID: req.CredentialID, CredentialDigest: req.CredentialDigest, Domain: r.Domain, Issuer: r.Issuer, RuleID: r.RuleID,
	}
	if err := CheckCached(req.Trusted, a, 0, false); err != nil {
		return nil, err
	}
	if err := s.Advance(a.Domain, a.Issuer, a.Revision, req.Trusted.Now); err != nil {
		return nil, err
	}
	return a, nil
}

// CheckCached checks time and local revocation for an unchanged acceptance.
// Measure monotonicAge since acquisition. Also check current heads, high-water
// mark, proof and delivery deadlines before using the cached evidence.
func CheckCached(now delegationclock.TrustedTime, a *SnapshotAcceptance, monotonicAge time.Duration, localRevoked bool) error {
	if a == nil || a.ValidUntil.IsZero() || a.CredentialNotAfter.IsZero() || monotonicAge < 0 {
		return ErrInvalid
	}
	if localRevoked {
		return ErrRevoked
	}
	const limit = delegationexchange.MaxSnapshotLifetime
	if err := window(now, a.IssuedAt, a.NotAfter, limit); err != nil {
		return err
	}
	if monotonicAge > limit || monotonicAge >= a.NotAfter.Sub(a.IssuedAt) {
		return ErrExpired
	}
	latest := now.Now.UTC().Add(now.Uncertainty)
	// A stalled wall clock cannot extend the window remaining at acquisition.
	if elapsed := a.acquiredLatest.Add(monotonicAge); !a.acquiredLatest.IsZero() && elapsed.After(latest) {
		latest = elapsed
	}
	if !latest.Before(a.ValidUntil) || !latest.Before(a.CredentialNotAfter) || (!a.PolicyNotAfter.IsZero() && !latest.Before(a.PolicyNotAfter)) {
		return ErrExpired
	}
	if latest.Add(delegationclock.MaxUncertainty).Sub(a.IssuedAt) > limit {
		return ErrTooOld
	}
	return nil
}

// CheckCached additionally rejects evidence superseded by a durable advance.
func (s *Store) CheckCached(now delegationclock.TrustedTime, a *SnapshotAcceptance, age time.Duration, localRevoked bool) error {
	if err := CheckCached(now, a, age, localRevoked); err != nil {
		return err
	}
	seq, err := s.HighWater(a.Domain, a.Issuer)
	if err != nil {
		return err
	}
	if a.Revision < seq {
		return ErrStaleSequence
	}
	return nil
}
