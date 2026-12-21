// Package delegationexchange holds the Strict JSON codecs of the Stage 4.1
// delegation exchanges (design sections 3.10, 3.11, 4.5, 4.6): a status query
// and its signed status response here; capability, issuance and snapshot
// documents follow in later slices.
//
// Nothing here decides admission, tracks a challenge, or advances a revocation
// high-water mark. Those are receiver state and belong to the admission slice.
package delegationexchange

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Document types and version accepted by this package.
const (
	Version         = 1
	StatusQueryType = "delegation.status.query"
	StatusType      = "delegation.status"
)

// Decisions a status response may carry. Only "active" can ever support an
// admission, and the admission slice is the one that decides that.
const (
	DecisionActive  = "active"
	DecisionRevoked = "revoked"
	DecisionUnknown = "unknown"
)

// MaxStatusLifetime is the longest status response validity interval.
const MaxStatusLifetime = 10 * time.Second

// ErrInvalid marks every refusal in this package.
var ErrInvalid = errors.New("invalid delegation exchange document")

var (
	keyIDRe        = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	digestRe       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	challRe        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	statusQMembers = []string{"v", "type", "domain", "receiver_node", "status_node",
		"issuer", "rule_id", "id", "credential_digest", "request_id", "action_digest",
		"roster_seq", "roster_digest", "policy_seq", "policy_digest", "challenge", "created_at"}
	statusRMembers = []string{"v", "type", "domain", "status_node", "status_kid",
		"receiver_node", "issuer", "rule_id", "id", "request_digest", "challenge",
		"credential_digest", "request_id", "action_digest", "roster_seq",
		"roster_digest", "policy_seq", "policy_digest", "revocation_sequence",
		"decision", "issued_at", "not_after", "sig"}
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// StatusQuery is the receiver's question to the status authority. It carries
// no signature of its own: the authenticated transport request covers it.
type StatusQuery struct {
	V                int    `json:"v"`
	Type             string `json:"type"`
	Domain           string `json:"domain"`
	ReceiverNode     string `json:"receiver_node"`
	StatusNode       string `json:"status_node"`
	Issuer           string `json:"issuer"`
	RuleID           string `json:"rule_id"`
	ID               string `json:"id"`
	CredentialDigest string `json:"credential_digest"`
	RequestID        string `json:"request_id"`
	ActionDigest     string `json:"action_digest"`
	RosterSeq        int64  `json:"roster_seq"`
	RosterDigest     string `json:"roster_digest"`
	PolicySeq        int64  `json:"policy_seq"`
	PolicyDigest     string `json:"policy_digest"`
	Challenge        string `json:"challenge"`
	CreatedAt        string `json:"created_at"`
}

// StatusResponse is the authority's signed answer to one status query.
type StatusResponse struct {
	V                  int    `json:"v"`
	Type               string `json:"type"`
	Domain             string `json:"domain"`
	StatusNode         string `json:"status_node"`
	StatusKID          string `json:"status_kid"`
	ReceiverNode       string `json:"receiver_node"`
	Issuer             string `json:"issuer"`
	RuleID             string `json:"rule_id"`
	ID                 string `json:"id"`
	RequestDigest      string `json:"request_digest"`
	Challenge          string `json:"challenge"`
	CredentialDigest   string `json:"credential_digest"`
	RequestID          string `json:"request_id"`
	ActionDigest       string `json:"action_digest"`
	RosterSeq          int64  `json:"roster_seq"`
	RosterDigest       string `json:"roster_digest"`
	PolicySeq          int64  `json:"policy_seq"`
	PolicyDigest       string `json:"policy_digest"`
	RevocationSequence int64  `json:"revocation_sequence"`
	Decision           string `json:"decision"`
	IssuedAt           string `json:"issued_at"`
	NotAfter           string `json:"not_after"`
	Sig                string `json:"sig,omitempty"`
}

// ParseStatusQuery checks the query document strictly without transport
// authentication (that is the peer listener's job).
func ParseStatusQuery(raw []byte) (*StatusQuery, error) {
	if err := checkSize(raw, MaxQueryBytes); err != nil {
		return nil, err
	}
	var q StatusQuery
	if err := q.decode(raw); err != nil {
		return nil, err
	}
	return &q, nil
}

// Digest is the request_digest a status response must carry: H(JCS(query)).
func (q *StatusQuery) Digest() (string, error) {
	if q == nil {
		return "", invalidf("nil status query")
	}
	if err := q.validate(); err != nil {
		return "", err
	}
	body, err := jcs.Marshal(q)
	if err != nil {
		return "", invalidf("%v", err)
	}
	return digestHex(body), nil
}

func (q *StatusQuery) decode(raw []byte) error {
	if _, err := strictObject(raw, statusQMembers); err != nil {
		return err
	}
	if err := jcs.Unmarshal(raw, q); err != nil {
		return invalidf("%v", err)
	}
	return q.validate()
}

// SignStatusResponse validates a complete response, replaces Sig, and returns
// the serialized document. The status signing key must match r.StatusKID.
func SignStatusResponse(r *StatusResponse, priv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected a status response and an Ed25519 private key")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.StatusKID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("status_kid must match the status signing key")
	}
	unsigned := *r
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(r)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	return out, nil
}

// ParseStatusResponse checks the document strictly and requires a well-formed
// signature field, without authenticating the signature.
func ParseStatusResponse(raw []byte) (*StatusResponse, error) {
	var r StatusResponse
	if _, _, err := r.decode(raw); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyStatusResponse parses the response and authenticates its signature
// with the pinned status signing key from the applicable policy rule.
func VerifyStatusResponse(raw []byte, statusKey ed25519.PublicKey) (*StatusResponse, error) {
	var r StatusResponse
	doc, sig, err := r.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(statusKey) != ed25519.PublicKeySize || r.StatusKID != identity.Fingerprint(statusKey) {
		return nil, invalidf("status_kid must match the pinned status signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(statusKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &r, nil
}

// CheckBindings verifies that the response answers exactly this query: every
// query-derived member is equal, and request_digest is the digest of the query.
// Whether the heads are the receiver's current state is a separate check for
// the admission slice.
func (r *StatusResponse) CheckBindings(q *StatusQuery) error {
	if r == nil || q == nil {
		return invalidf("both a status response and a status query are required")
	}
	if err := q.validate(); err != nil {
		return err
	}
	digest, err := q.Digest()
	if err != nil {
		return err
	}
	if r.RequestDigest != digest {
		return invalidf("request_digest does not match the status query")
	}
	for _, c := range []struct{ name, got, want string }{
		{"domain", r.Domain, q.Domain},
		{"receiver_node", r.ReceiverNode, q.ReceiverNode},
		{"status_node", r.StatusNode, q.StatusNode},
		{"issuer", r.Issuer, q.Issuer},
		{"rule_id", r.RuleID, q.RuleID},
		{"id", r.ID, q.ID},
		{"challenge", r.Challenge, q.Challenge},
		{"credential_digest", r.CredentialDigest, q.CredentialDigest},
		{"request_id", r.RequestID, q.RequestID},
		{"action_digest", r.ActionDigest, q.ActionDigest},
		{"roster_digest", r.RosterDigest, q.RosterDigest},
		{"policy_digest", r.PolicyDigest, q.PolicyDigest},
	} {
		if c.got != c.want {
			return invalidf("%s does not match the status query", c.name)
		}
	}
	if r.RosterSeq != q.RosterSeq || r.PolicySeq != q.PolicySeq {
		return invalidf("authorization heads do not match the status query")
	}
	return nil
}

func (r *StatusResponse) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxResponseBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, statusRMembers)
	if err != nil {
		return nil, nil, err
	}
	if err := jcs.Unmarshal(raw, r); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	if err := r.validate(); err != nil {
		return nil, nil, err
	}
	if len(r.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, nil, invalidf("missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(r.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, invalidf("invalid signature encoding")
	}
	return doc, sig, nil
}

func (q *StatusQuery) validate() error {
	if q.V != Version || q.Type != StatusQueryType {
		return invalidf("expected delegation.status.query version 1")
	}
	if err := checkCommon(q.Domain, q.RuleID, q.ID, q.RequestID, q.Challenge,
		q.CredentialDigest, q.ActionDigest, q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest); err != nil {
		return err
	}
	for _, node := range []string{q.ReceiverNode, q.StatusNode, q.Issuer} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if _, err := docTime("created_at", q.CreatedAt); err != nil {
		return err
	}
	return nil
}

func (r *StatusResponse) validate() error {
	if r.V != Version || r.Type != StatusType {
		return invalidf("expected delegation.status version 1")
	}
	if err := checkCommon(r.Domain, r.RuleID, r.ID, r.RequestID, r.Challenge,
		r.CredentialDigest, r.ActionDigest, r.RosterSeq, r.RosterDigest, r.PolicySeq, r.PolicyDigest); err != nil {
		return err
	}
	for _, node := range []string{r.StatusNode, r.ReceiverNode, r.Issuer} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if !keyIDRe.MatchString(r.StatusKID) {
		return invalidf("invalid status_kid")
	}
	if !digestRe.MatchString(r.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	if r.RevocationSequence < 0 {
		return invalidf("revocation_sequence must not be negative")
	}
	switch r.Decision {
	case DecisionActive, DecisionRevoked, DecisionUnknown:
	default:
		return invalidf("decision must be active, revoked or unknown")
	}
	issued, err := docTime("issued_at", r.IssuedAt)
	if err != nil {
		return err
	}
	notAfter, err := docTime("not_after", r.NotAfter)
	if err != nil {
		return err
	}
	if !issued.Before(notAfter) {
		return invalidf("not_after must be after issued_at")
	}
	if notAfter.Sub(issued) > MaxStatusLifetime {
		return invalidf("validity interval must not exceed 10 seconds")
	}
	return nil
}

// checkCommon validates the members both status documents share.
func checkCommon(domain, ruleID, id, requestID, challenge, credentialDigest,
	actionDigest string, rosterSeq int64, rosterDigest string, policySeq int64, policyDigest string) error {
	if !validIdentityText(domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !validIdentityText(ruleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	for _, u := range []string{id, requestID} {
		if ids.ValidateUUIDv7(u) != nil || u != strings.ToLower(u) {
			return invalidf("id and request_id must be lowercase UUIDv7")
		}
	}
	if !challRe.MatchString(challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	for _, d := range []string{credentialDigest, actionDigest, rosterDigest, policyDigest} {
		if !digestRe.MatchString(d) {
			return invalidf("digests must be sha256 digests")
		}
	}
	if rosterSeq <= 0 || policySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	return nil
}

// strictObject decodes one JSON object and requires every listed member to be
// present and non-null. Unknown, duplicate and wrong-case names are refused by
// jcs itself.
func strictObject(raw []byte, members []string) (map[string]any, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, invalidf("expected a JSON object")
	}
	if err := checkDepth(x); err != nil {
		return nil, err
	}
	for _, name := range members {
		v, present := doc[name]
		if !present || v == nil {
			return nil, invalidf("missing or null member %q", name)
		}
	}
	return doc, nil
}

func docTime(field, s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || ids.Format(t) != s {
		return time.Time{}, invalidf("%s must be a UTC timestamp with milliseconds and terminal Z", field)
	}
	return t, nil
}

func digestHex(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}
