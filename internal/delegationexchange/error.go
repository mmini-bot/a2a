package delegationexchange

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// DelegationErrorType is the authenticated failure document of protocol
// design section 7.6. The document has no signature member of its own: the
// existing A2A-Auth peer response signature covers the complete body.
const (
	DelegationErrorType = "delegation.error"
	ErrorType           = DelegationErrorType

	// ErrorCodeRevoked is the stable category for an eligibility refusal.
	ErrorCodeRevoked = "revoked"
)

var errorMembers = []string{"v", "type", "domain", "from", "to", "request_digest", "code", "retryable", "at"}
var errorCodeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// DelegationError is the section 7.6 error body. It also implements error so
// a verified peer refusal can travel through transport error chains.
type DelegationError struct {
	V             int    `json:"v"`
	Type          string `json:"type"`
	Domain        string `json:"domain"`
	From          string `json:"from"`
	To            string `json:"to"`
	RequestDigest string `json:"request_digest"`
	Code          string `json:"code"`
	Retryable     bool   `json:"retryable"`
	At            string `json:"at"`
}

// Error aliases DelegationError for callers that treat the document as the
// exchange error value.
type Error = DelegationError

func (e *DelegationError) validate() error {
	if e == nil {
		return invalidf("nil delegation error")
	}
	if e.V != Version || e.Type != DelegationErrorType {
		return invalidf("expected delegation.error version 1")
	}
	if !validIdentityText(e.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !identity.ValidNodeID(e.From) || !identity.ValidNodeID(e.To) {
		return invalidf("invalid from or to node ID")
	}
	if !digestRe.MatchString(e.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	if !errorCodeRe.MatchString(e.Code) {
		return invalidf("invalid error code")
	}
	if _, err := docTime("at", e.At); err != nil {
		return err
	}
	return nil
}

// NewDelegationError builds and validates a section 7.6 error body at instant at.
func NewDelegationError(domain, from, to, requestDigest, code string, retryable bool, at time.Time) (*DelegationError, error) {
	e := &DelegationError{V: Version, Type: DelegationErrorType, Domain: domain, From: from, To: to,
		RequestDigest: requestDigest, Code: code, Retryable: retryable, At: ids.Format(at)}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return e, nil
}

// Canonical returns the canonical JCS bytes of the complete error body.
func (e *DelegationError) Canonical() ([]byte, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	return jcs.Marshal(e)
}

// Marshal is an alias of Canonical.
func (e *DelegationError) Marshal() ([]byte, error) { return e.Canonical() }

// ParseDelegationError strictly decodes a delegation.error body.
func ParseDelegationError(raw []byte) (*DelegationError, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, err
	}
	doc, err := strictObject(raw, errorMembers)
	if err != nil {
		return nil, err
	}
	if len(doc) != len(errorMembers) {
		return nil, invalidf("delegation.error has an unexpected member")
	}
	var e DelegationError
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

// ParseError is an alias of ParseDelegationError.
func ParseError(raw []byte) (*DelegationError, error) { return ParseDelegationError(raw) }

// CheckBindings verifies the error answers the identified request context.
func (e *DelegationError) CheckBindings(domain, from, to, requestDigest string) error {
	if e == nil {
		return invalidf("nil delegation error")
	}
	if err := e.validate(); err != nil {
		return err
	}
	if e.Domain != domain || e.From != from || e.To != to || e.RequestDigest != requestDigest {
		return invalidf("delegation.error does not match the request")
	}
	return nil
}

func (e *DelegationError) Error() string {
	if e == nil {
		return "delegation.error"
	}
	return "delegation.error: " + e.Code
}
