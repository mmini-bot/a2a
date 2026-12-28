package delegationissuance

import (
	"errors"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
)

// Issue consumes the challenge bound into a verified issuance request and
// commits the issuance record for its logical request id.
// The caller must already have verified the request signature and the issuer
// authorization (rule, caller key, heads, revocation); Issue enforces only the
// single-use state machine.
//
// If a crash leaves a consumption marker without an issuance record, Issue
// returns ErrConsumed during the validity interval. Recover by calling
// RecordIssuance directly with the verified request and the existing marker.
// A concurrent identical retry can also receive ErrConsumed before the first
// attempt commits. Call LookupIssuance to check whether it committed.
func Issue(s *Store, req *delegationexchange.IssueRequest, now time.Time) (*IssuanceRecord, bool, error) {
	if s == nil || req == nil {
		return nil, false, ErrInvalid
	}
	ch, err := delegationexchange.ParseIssueChallenge(req.Challenge)
	if err != nil {
		return nil, false, err
	}
	q, err := delegationexchange.ParseIssueQuery(req.Query)
	if err != nil {
		return nil, false, err
	}
	if err := ch.CheckQueryBindings(q); err != nil {
		return nil, false, err
	}
	bound, err := s.readChallenge(ch.Challenge)
	if err != nil {
		return nil, false, err
	}
	if bound == nil {
		return nil, false, ErrUnknown
	}
	if *bound != challengeRecord(ch) {
		return nil, false, ErrMismatch
	}
	requestDigest, err := req.Digest()
	if err != nil {
		return nil, false, err
	}
	requestID := ch.RequestID
	existing, err := s.LookupIssuance(requestID)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		return classifyExisting(existing, requestDigest)
	}
	if err := s.ConsumeChallenge(ch.Challenge, requestID, now); err != nil {
		if errors.Is(err, ErrConsumed) {
			// A concurrent retry may have committed since the first lookup.
			rec, lookupErr := s.LookupIssuance(requestID)
			if lookupErr != nil {
				return nil, false, lookupErr
			}
			if rec != nil {
				return classifyExisting(rec, requestDigest)
			}
		}
		return nil, false, err
	}
	if faultAfterConsume != nil {
		if err := faultAfterConsume(); err != nil {
			return nil, false, err
		}
	}
	return s.RecordIssuance(requestID, requestDigest, ch.Challenge, ch.ActionDigest, now)
}

// Fault-injection seam for tests. Nothing in production installs it.
var faultAfterConsume func() error

// InjectFaultAfterConsume installs a seam that runs after the challenge
// consumption marker is committed and before the issuance record append. The
// returned function restores the previous seam.
func InjectFaultAfterConsume(fn func() error) (restore func()) {
	prev := faultAfterConsume
	faultAfterConsume = fn
	return func() { faultAfterConsume = prev }
}

func classifyExisting(rec *IssuanceRecord, requestDigest string) (*IssuanceRecord, bool, error) {
	if rec != nil && rec.RequestDigest != requestDigest {
		return nil, false, ErrConflict
	}
	return rec, false, nil
}
