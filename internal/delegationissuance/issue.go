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
	requestDigest, err := req.Digest()
	if err != nil {
		return nil, false, err
	}
	actionDigest, err := q.Action.Digest()
	if err != nil {
		return nil, false, err
	}
	requestID := ch.RequestID
	existing, err := s.LookupIssuance(requestID)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		if existing.RequestDigest != requestDigest {
			return nil, false, ErrConflict
		}
		return existing, false, nil
	}
	if err := s.ConsumeChallenge(ch.Challenge, requestID, now); err != nil {
		if errors.Is(err, ErrConsumed) {
			// A concurrent retry may have committed since the first lookup.
			if rec, lookupErr := s.LookupIssuance(requestID); lookupErr == nil && rec != nil && rec.RequestDigest == requestDigest {
				return rec, false, nil
			}
		}
		return nil, false, err
	}
	return s.RecordIssuance(requestID, requestDigest, ch.Challenge, actionDigest, now)
}
