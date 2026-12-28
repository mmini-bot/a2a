// Package delegationissuance is the issuer's durable issuance state for the
// Stage 4.1 protected protocol (design section 3.11): recorded challenges, their
// single-use consumption, and the issuance history keyed by logical request id.
//
// It stores the bound facts and the consumption markers only. It does not
// verify signatures, callers, or policy, and it does not cache response bytes.
package delegationissuance

import (
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// Errors of the issuance store.
var (
	ErrInvalid     = errors.New("invalid issuance state")
	ErrUnknown     = fmt.Errorf("%w: challenge is not recorded", ErrInvalid)
	ErrNotYetValid = fmt.Errorf("%w: challenge is not yet valid", ErrInvalid)
	ErrExpired     = fmt.Errorf("%w: challenge has expired", ErrInvalid)
	ErrConsumed    = fmt.Errorf("%w: challenge was already consumed", ErrInvalid)
	ErrMismatch    = fmt.Errorf("%w: request does not match the recorded challenge", ErrInvalid)
	ErrConflict    = fmt.Errorf("%w: request id was issued for another request", ErrInvalid)
	ErrDuplicate   = fmt.Errorf("%w: challenge is already recorded", ErrInvalid)
)

var (
	digestRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRe     = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	challengeRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	requestIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ChallengeRecord is what the issuer bound when it signed a challenge.
type ChallengeRecord struct {
	Domain        string `json:"domain"`
	IssuerKID     string `json:"issuer_kid"`
	RosterSeq     int64  `json:"roster_seq"`
	RosterDigest  string `json:"roster_digest"`
	PolicySeq     int64  `json:"policy_seq"`
	PolicyDigest  string `json:"policy_digest"`
	Challenge     string `json:"challenge"`
	Issuer        string `json:"issuer"`
	RuleID        string `json:"rule_id"`
	CallerKID     string `json:"caller_kid"`
	SubjectNode   string `json:"subject_node"`
	SubjectAgent  string `json:"subject_agent"`
	RequestID     string `json:"request_id"`
	RequestDigest string `json:"request_digest"` // Digest of the issue query.
	ActionDigest  string `json:"action_digest"`
	ClientNonce   string `json:"client_nonce"`
	IssuedAt      string `json:"issued_at"`
	NotAfter      string `json:"not_after"`
}

// IssuanceRecord is one committed issuance for a logical request id.
type IssuanceRecord struct {
	RequestID     string `json:"request_id"`
	RequestDigest string `json:"request_digest"` // Digest of the complete signed issue request.
	Challenge     string `json:"challenge"`
	ActionDigest  string `json:"action_digest"`
	RecordedAt    string `json:"recorded_at"`
}

// RefusalRecord is one committed eligibility refusal for a logical request id.
// The cause is kept as journal evidence; the signed wire error always carries
// the stable code revoked.
type RefusalRecord struct {
	RequestID     string `json:"request_id"`
	RequestDigest string `json:"request_digest"` // Digest of the complete signed issue request.
	Challenge     string `json:"challenge"`
	Cause         string `json:"cause"`
	RefusedAt     string `json:"refused_at"`
}

type consumedMarker struct {
	Challenge  string `json:"challenge"`
	RequestID  string `json:"request_id"`
	ConsumedAt string `json:"consumed_at"`
}

func validIdentityText(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s)
}

func parseTimestamp(s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || ids.Format(t) != s {
		return time.Time{}, ErrInvalid
	}
	return t, nil
}

func validRefusalCause(cause string) bool {
	switch cause {
	case "rule_disabled", "credential_revoked", "kid_revoked", "agent_disabled":
		return true
	}
	return false
}

func validateRefusal(rec RefusalRecord) error {
	if !requestIDRe.MatchString(rec.RequestID) || !challengeRe.MatchString(rec.Challenge) || !digestRe.MatchString(rec.RequestDigest) {
		return fmt.Errorf("%w: refusal identifiers", ErrInvalid)
	}
	if !validRefusalCause(rec.Cause) {
		return fmt.Errorf("%w: refusal cause", ErrInvalid)
	}
	if _, err := parseTimestamp(rec.RefusedAt); err != nil {
		return fmt.Errorf("%w: refusal time", ErrInvalid)
	}
	return nil
}

func challengeRecord(ch *delegationexchange.IssueChallenge) ChallengeRecord {
	return ChallengeRecord{
		Domain:        ch.Domain,
		IssuerKID:     ch.IssuerKID,
		RosterSeq:     ch.RosterSeq,
		RosterDigest:  ch.RosterDigest,
		PolicySeq:     ch.PolicySeq,
		PolicyDigest:  ch.PolicyDigest,
		Challenge:     ch.Challenge,
		Issuer:        ch.Issuer,
		RuleID:        ch.RuleID,
		CallerKID:     ch.CallerKID,
		SubjectNode:   ch.SubjectNode,
		SubjectAgent:  ch.SubjectAgent,
		RequestID:     ch.RequestID,
		RequestDigest: ch.RequestDigest,
		ActionDigest:  ch.ActionDigest,
		ClientNonce:   ch.ClientNonce,
		IssuedAt:      ch.IssuedAt,
		NotAfter:      ch.NotAfter,
	}
}

// RecordChallenge stores the fields the issuer bound into a signed challenge.
// A challenge already recorded is refused.
func (s *Store) RecordChallenge(ch *delegationexchange.IssueChallenge) error {
	if ch == nil {
		return fmt.Errorf("%w: nil challenge", ErrInvalid)
	}
	rec := challengeRecord(ch)
	if err := validateChallenge(rec); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	op := mutation{"challenge", rec.Challenge}
	if existing, ok := s.challenges[rec.Challenge]; ok {
		if existing == rec && s.needsAck(op) {
			return s.acknowledge(op)
		}
		return ErrDuplicate
	}
	return s.commit(op, challengeEntry{header{s.seq + 1, op.kind}, rec}, func() { s.challenges[rec.Challenge] = rec })
}

func validateChallenge(ch ChallengeRecord) error {
	if !challengeRe.MatchString(ch.Challenge) || !requestIDRe.MatchString(ch.RequestID) {
		return fmt.Errorf("%w: challenge or request id format", ErrInvalid)
	}
	issued, err := parseTimestamp(ch.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid issued_at", ErrInvalid)
	}
	deadline, err := parseTimestamp(ch.NotAfter)
	if err != nil || !issued.Before(deadline) || deadline.Sub(issued) > delegationexchange.MaxChallengeLifetime {
		return fmt.Errorf("%w: invalid challenge deadline", ErrInvalid)
	}
	if !digestRe.MatchString(ch.RequestDigest) || !digestRe.MatchString(ch.ActionDigest) || !challengeRe.MatchString(ch.ClientNonce) {
		return fmt.Errorf("%w: invalid digest or nonce", ErrInvalid)
	}
	if !validIdentityText(ch.Domain) || !validIdentityText(ch.RuleID) || !identity.ValidNodeID(ch.Issuer) || !identity.ValidNodeID(ch.SubjectNode) || !identity.ValidAgentName(ch.SubjectAgent) {
		return fmt.Errorf("%w: invalid domain, rule, issuer or subject", ErrInvalid)
	}
	if !keyIDRe.MatchString(ch.IssuerKID) || !keyIDRe.MatchString(ch.CallerKID) {
		return fmt.Errorf("%w: invalid key id", ErrInvalid)
	}
	if ch.RosterSeq <= 0 || ch.PolicySeq <= 0 || ch.RosterSeq >= 1<<53 || ch.PolicySeq >= 1<<53 ||
		!digestRe.MatchString(ch.RosterDigest) || !digestRe.MatchString(ch.PolicyDigest) {
		return fmt.Errorf("%w: invalid roster or policy binding", ErrInvalid)
	}
	return nil
}

// ConsumeChallenge marks a challenge as used once within its validity interval.
func (s *Store) ConsumeChallenge(challenge, requestID string, now time.Time) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	rec, err := s.lookupChallenge(challenge)
	if err != nil {
		return err
	}
	if rec == nil {
		return ErrUnknown
	}
	if requestID != rec.RequestID {
		return ErrMismatch
	}
	op := mutation{"consumed", challenge}
	if s.refusedChallenges[challenge] || s.refusals[requestID].RequestID != "" {
		return ErrConsumed
	}
	if s.consumed[challenge] && s.needsAck(op) {
		return s.acknowledge(op)
	}
	if err := validTime(*rec, now); err != nil {
		return err
	}
	if s.consumed[challenge] {
		return ErrConsumed
	}
	m := consumedMarker{challenge, requestID, ids.Format(now)}
	return s.commit(op, consumedEntry{header{s.seq + 1, op.kind}, m}, func() { s.consumed[challenge] = true })
}

func validTime(rec ChallengeRecord, now time.Time) error {
	issued, err := parseTimestamp(rec.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: stored challenge has a bad issued_at", ErrInvalid)
	}
	if now.Before(issued) {
		return ErrNotYetValid
	}
	notAfter, err := parseTimestamp(rec.NotAfter)
	if err != nil {
		return fmt.Errorf("%w: stored challenge has a bad deadline", ErrInvalid)
	}
	if !now.Before(notAfter) {
		return ErrExpired
	}
	return nil
}

// RecordIssuance commits the signed request digest after challenge consumption.
// Identical retries return the original record. A different digest conflicts.
func (s *Store) RecordIssuance(requestID, requestDigest, challenge, actionDigest string, now time.Time) (record *IssuanceRecord, created bool, err error) {
	if !requestIDRe.MatchString(requestID) || !challengeRe.MatchString(challenge) {
		return nil, false, fmt.Errorf("%w: request id or challenge format", ErrInvalid)
	}
	if !digestRe.MatchString(requestDigest) {
		return nil, false, fmt.Errorf("%w: request digest format", ErrInvalid)
	}
	// The logical request id is the identity: an identical retry returns the
	// committed record, a different digest is a conflict.
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	op := mutation{"issuance", requestID}
	if existing, ok := s.issuances[requestID]; ok {
		if existing.RequestDigest != requestDigest {
			return nil, false, ErrConflict
		}
		if s.needsAck(op) {
			if err := s.acknowledge(op); err != nil {
				return nil, false, err
			}
		}
		return &existing, false, nil
	}
	if s.refusedChallenges[challenge] || s.refusals[requestID].RequestID != "" {
		return nil, false, ErrConsumed
	}
	if !s.consumed[challenge] {
		return nil, false, fmt.Errorf("%w: challenge has not been consumed", ErrInvalid)
	}
	bound := s.challenges[challenge]
	if bound.RequestID != requestID || bound.ActionDigest != actionDigest {
		return nil, false, ErrMismatch
	}
	rec := IssuanceRecord{requestID, requestDigest, challenge, actionDigest, ids.Format(now)}
	if _, err := parseTimestamp(rec.RecordedAt); err != nil {
		return nil, false, err
	}
	if err := s.commit(op, issuanceEntry{header{s.seq + 1, op.kind}, rec}, func() { s.issuances[requestID] = rec }); err != nil {
		return nil, false, err
	}
	return &rec, true, nil
}

// RefuseChallenge commits an eligibility refusal for the recorded challenge
// through the journal commit and acknowledgment path. The refusal makes the
// challenge unusable: ConsumeChallenge, RecordIssuance and Issue return
// ErrConsumed. An exact repeat acknowledges the existing entry; any other
// duplicate or conflicting state is refused.
func (s *Store) RefuseChallenge(challenge, requestID, requestDigest, cause string, now time.Time) error {
	if !challengeRe.MatchString(challenge) || !requestIDRe.MatchString(requestID) || !digestRe.MatchString(requestDigest) || !validRefusalCause(cause) {
		return fmt.Errorf("%w: refusal fields", ErrInvalid)
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	rec, err := s.lookupChallenge(challenge)
	if err != nil {
		return err
	}
	if rec == nil {
		return ErrUnknown
	}
	if requestID != rec.RequestID {
		return ErrMismatch
	}
	candidate := RefusalRecord{RequestID: requestID, RequestDigest: requestDigest, Challenge: challenge, Cause: cause, RefusedAt: ids.Format(now)}
	op := mutation{"refused", requestID}
	if existing, ok := s.refusals[requestID]; ok {
		if existing == candidate {
			if s.needsAck(op) {
				return s.acknowledge(op)
			}
			return nil
		}
		return ErrConflict
	}
	if s.refusedChallenges[challenge] {
		return ErrConflict
	}
	if _, issued := s.issuances[requestID]; issued {
		return ErrConsumed
	}
	if s.consumed[challenge] {
		return ErrConsumed
	}
	if err := validateRefusal(candidate); err != nil {
		return err
	}
	if err := validTime(*rec, now); err != nil {
		return err
	}
	return s.commit(op, refusedEntry{header{s.seq + 1, op.kind}, candidate}, func() {
		s.refusals[requestID] = candidate
		s.refusedChallenges[challenge] = true
	})
}

// LookupRefusal returns the committed refusal for requestID, or nil. A
// previously failed acknowledgment is repaired before the refusal is served.
func (s *Store) LookupRefusal(requestID string) (*RefusalRecord, error) {
	if !requestIDRe.MatchString(requestID) {
		return nil, fmt.Errorf("%w: request id format", ErrInvalid)
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, ok := s.refusals[requestID]
	if !ok {
		return nil, nil
	}
	op := mutation{"refused", requestID}
	if s.needsAck(op) {
		if err := s.acknowledge(op); err != nil {
			return nil, err
		}
	}
	cp := rec
	return &cp, nil
}

// LookupIssuance returns the committed issuance for requestID, or nil.
func (s *Store) LookupIssuance(requestID string) (*IssuanceRecord, error) {
	if !requestIDRe.MatchString(requestID) {
		return nil, fmt.Errorf("%w: request id format", ErrInvalid)
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, ok := s.issuances[requestID]
	if !ok {
		return nil, nil
	}
	if s.pending == (mutation{"issuance", requestID}) {
		if err := s.repair(); err != nil {
			return nil, err
		}
	}
	return &rec, nil
}

func (s *Store) readChallenge(challenge string) (*ChallengeRecord, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.lookupChallenge(challenge)
}

func (s *Store) lookupChallenge(challenge string) (*ChallengeRecord, error) {
	if !challengeRe.MatchString(challenge) {
		return nil, fmt.Errorf("%w: challenge format", ErrInvalid)
	}
	rec, ok := s.challenges[challenge]
	if !ok {
		return nil, nil
	}
	return &rec, nil
}
