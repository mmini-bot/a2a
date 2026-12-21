// Package delegationissuance is the issuer's durable issuance state for the
// Stage 4.1 protected protocol (design section 3.11): recorded challenges, their
// single-use consumption, and the issuance history keyed by logical request id.
//
// It stores the bound facts and the consumption markers only. It does not
// verify signatures, callers, or policy, and it does not cache response bytes.
package delegationissuance

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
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

type consumedMarker struct {
	Challenge string `json:"challenge"`
	RequestID string `json:"request_id"`

	ConsumedAt string `json:"consumed_at"`
}

// Store is the issuer's issuance state directory: challenges/ holds one
// record and one .consumed marker per challenge, issuances/ holds one record
// per logical request id.
type Store struct {
	dir string
}

// OpenStore creates the store directories.
func OpenStore(dir string) (*Store, error) {
	for _, sub := range []string{"", "challenges", "issuances"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

// RecordChallenge stores the fields the issuer bound into a signed challenge.
// A challenge already recorded is refused.
func (s *Store) RecordChallenge(ch *delegationexchange.IssueChallenge) error {
	if ch == nil {
		return fmt.Errorf("%w: nil challenge", ErrInvalid)
	}
	if !challengeRe.MatchString(ch.Challenge) || !requestIDRe.MatchString(ch.RequestID) {
		return fmt.Errorf("%w: challenge or request id format", ErrInvalid)
	}
	issued, err := ids.Parse(ch.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid issued_at", ErrInvalid)
	}
	deadline, err := ids.Parse(ch.NotAfter)
	if err != nil || !issued.Before(deadline) || deadline.Sub(issued) > delegationexchange.MaxChallengeLifetime {
		return fmt.Errorf("%w: invalid challenge deadline", ErrInvalid)
	}
	if !digestRe.MatchString(ch.RequestDigest) || !digestRe.MatchString(ch.ActionDigest) || !challengeRe.MatchString(ch.ClientNonce) {
		return fmt.Errorf("%w: invalid digest or nonce", ErrInvalid)
	}
	if len(ch.Domain) == 0 || len(ch.Domain) > 128 || !identity.ValidNodeID(ch.Issuer) || !identity.ValidNodeID(ch.SubjectNode) || !identity.ValidAgentName(ch.SubjectAgent) {
		return fmt.Errorf("%w: invalid domain, issuer or subject", ErrInvalid)
	}
	if !keyIDRe.MatchString(ch.IssuerKID) || !keyIDRe.MatchString(ch.CallerKID) {
		return fmt.Errorf("%w: invalid key id", ErrInvalid)
	}
	rec := ChallengeRecord{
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
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := fsutil.CreateFileExclusive(s.challengePath(ch.Challenge), body, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrDuplicate
		}
		return err
	}
	return nil
}

// ConsumeChallenge marks a challenge as used once within its validity interval.
func (s *Store) ConsumeChallenge(challenge, requestID string, now time.Time) error {
	rec, err := s.readChallenge(challenge)
	if err != nil {
		return err
	}
	if rec == nil {
		return ErrUnknown
	}
	if requestID != rec.RequestID {
		return ErrMismatch
	}
	issued, err := ids.Parse(rec.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: stored challenge has a bad issued_at", ErrInvalid)
	}
	if now.Before(issued) {
		return ErrNotYetValid
	}
	notAfter, err := ids.Parse(rec.NotAfter)
	if err != nil {
		return fmt.Errorf("%w: stored challenge has a bad deadline", ErrInvalid)
	}
	if !now.Before(notAfter) {
		return ErrExpired
	}
	var m consumedMarker
	m.Challenge = challenge
	m.RequestID = requestID

	m.ConsumedAt = ids.Format(now)
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := fsutil.CreateFileExclusive(s.consumedPath(challenge), body, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrConsumed
		}
		return err
	}
	return nil
}

// RecordIssuance commits the signed request digest after challenge consumption.
// Identical retries return the original record. A different digest conflicts.
func (s *Store) RecordIssuance(requestID, requestDigest, challenge, actionDigest string, now time.Time) (record *IssuanceRecord, created bool, err error) {
	if !requestIDRe.MatchString(requestID) || !challengeRe.MatchString(challenge) {
		return nil, false, fmt.Errorf("%w: request id or challenge format", ErrInvalid)
	}
	// The logical request id is the identity: an identical retry returns the
	// committed record, a different digest is a conflict.
	if existing, err := s.LookupIssuance(requestID); err != nil {
		return nil, false, err
	} else if existing != nil {
		if existing.RequestDigest != requestDigest {
			return nil, false, ErrConflict
		}
		return existing, false, nil
	}
	m, err := s.readConsumed(challenge)
	if err != nil {
		return nil, false, err
	}
	if m == nil {
		return nil, false, fmt.Errorf("%w: challenge has not been consumed", ErrInvalid)
	}
	if m.RequestID != requestID {
		return nil, false, ErrMismatch
	}
	bound, err := s.readChallenge(challenge)
	if err != nil {
		return nil, false, err
	}
	if bound == nil || bound.ActionDigest != actionDigest {
		return nil, false, ErrMismatch
	}
	rec := &IssuanceRecord{
		RequestID:     requestID,
		RequestDigest: requestDigest,
		Challenge:     challenge,
		ActionDigest:  actionDigest,
		RecordedAt:    ids.Format(now),
	}
	body, err := json.Marshal(rec)
	if err != nil {
		return nil, false, err
	}
	if _, err := fsutil.CreateFileExclusive(s.issuancePath(requestID), body, 0o600); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
		existing, rerr := s.LookupIssuance(requestID)
		if rerr != nil {
			return nil, false, rerr
		}
		if existing == nil {
			return nil, false, fmt.Errorf("%w: issuance record disappeared", ErrInvalid)
		}
		if existing.RequestDigest != requestDigest {
			return nil, false, ErrConflict
		}
		return existing, false, nil
	}
	return rec, true, nil
}

// LookupIssuance returns the committed issuance for requestID, or nil.
func (s *Store) LookupIssuance(requestID string) (*IssuanceRecord, error) {
	if !requestIDRe.MatchString(requestID) {
		return nil, fmt.Errorf("%w: request id format", ErrInvalid)
	}
	raw, err := readRegular(s.issuancePath(requestID))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	var rec IssuanceRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("%w: issuance record: %v", ErrInvalid, err)
	}
	if rec.RequestID != requestID {
		return nil, fmt.Errorf("%w: issuance record does not match its file name", ErrInvalid)
	}
	return &rec, nil
}

func (s *Store) readChallenge(challenge string) (*ChallengeRecord, error) {
	if !challengeRe.MatchString(challenge) {
		return nil, fmt.Errorf("%w: challenge format", ErrInvalid)
	}
	raw, err := readRegular(s.challengePath(challenge))
	if err != nil || raw == nil {
		return nil, err
	}
	var rec ChallengeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("%w: challenge record: %v", ErrInvalid, err)
	}
	if rec.Challenge != challenge {
		return nil, fmt.Errorf("%w: challenge record does not match its file name", ErrInvalid)
	}
	return &rec, nil
}

func (s *Store) readConsumed(challenge string) (*consumedMarker, error) {
	if !challengeRe.MatchString(challenge) {
		return nil, fmt.Errorf("%w: challenge format", ErrInvalid)
	}
	raw, err := readRegular(s.consumedPath(challenge))
	if err != nil || raw == nil {
		return nil, err
	}
	var m consumedMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: consumed marker: %v", ErrInvalid, err)
	}
	if m.Challenge != challenge {
		return nil, fmt.Errorf("%w: consumed marker does not match its file name", ErrInvalid)
	}
	return &m, nil
}

// readRegular reads a regular file and returns nil bytes for a missing one.
func readRegular(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *Store) challengePath(challenge string) string {
	return filepath.Join(s.dir, "challenges", challenge+".json")
}

func (s *Store) consumedPath(challenge string) string {
	return filepath.Join(s.dir, "challenges", challenge+".consumed")
}

func (s *Store) issuancePath(requestID string) string {
	return filepath.Join(s.dir, "issuances", requestID+".json")
}
