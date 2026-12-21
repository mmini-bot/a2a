package delegationexchange

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Issuance document types and the challenge lifetime (section 3.11).
const (
	IssueQueryType     = "delegation.issue.query"
	IssueChallengeType = "delegation.issue.challenge"
)

// MaxChallengeLifetime is the longest signed issuer challenge validity interval
// (section 3.11 step 2: at most 30 seconds).
const MaxChallengeLifetime = 30 * time.Second

var (
	issueQMembers = []string{"v", "type", "domain", "issuer", "rule_id",
		"caller_kid", "action", "roster_seq", "roster_digest", "policy_seq",
		"policy_digest", "client_nonce", "created_at"}
	issueCMembers = []string{"v", "type", "domain", "issuer", "issuer_kid",
		"subject_node", "subject_agent", "caller_kid", "rule_id", "request_digest",
		"request_id", "action_digest", "roster_seq", "roster_digest", "policy_seq",
		"policy_digest", "client_nonce", "challenge", "issued_at", "not_after", "sig"}
)

// IssueQuery is step 1 of the issuance exchange: the originating node asks the
// issuer for a challenge to sign. The action is the complete section 3.6
// descriptor. The document has no signature member; the authenticated
// transport request covers it.
type IssueQuery struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	Domain       string `json:"domain"`
	Issuer       string `json:"issuer"`
	RuleID       string `json:"rule_id"`
	CallerKID    string `json:"caller_kid"`
	Action       Action `json:"action"`
	RosterSeq    int64  `json:"roster_seq"`
	RosterDigest string `json:"roster_digest"`
	PolicySeq    int64  `json:"policy_seq"`
	PolicyDigest string `json:"policy_digest"`
	ClientNonce  string `json:"client_nonce"`
	CreatedAt    string `json:"created_at"`
}

// IssueChallenge is step 2: the issuer's signed answer binding the query
// digest, the action identity, the requested heads and a fresh challenge.
type IssueChallenge struct {
	V             int    `json:"v"`
	Type          string `json:"type"`
	Domain        string `json:"domain"`
	Issuer        string `json:"issuer"`
	IssuerKID     string `json:"issuer_kid"`
	SubjectNode   string `json:"subject_node"`
	SubjectAgent  string `json:"subject_agent"`
	CallerKID     string `json:"caller_kid"`
	RuleID        string `json:"rule_id"`
	RequestDigest string `json:"request_digest"`
	RequestID     string `json:"request_id"`
	ActionDigest  string `json:"action_digest"`
	RosterSeq     int64  `json:"roster_seq"`
	RosterDigest  string `json:"roster_digest"`
	PolicySeq     int64  `json:"policy_seq"`
	PolicyDigest  string `json:"policy_digest"`
	ClientNonce   string `json:"client_nonce"`
	Challenge     string `json:"challenge"`
	IssuedAt      string `json:"issued_at"`
	NotAfter      string `json:"not_after"`
	Sig           string `json:"sig,omitempty"`
}

// ParseIssueQuery checks the query strictly: its 13 members, the embedded
// action through ParseAction (including the per-schema parameter members), and
// the field rules.
func ParseIssueQuery(raw []byte) (*IssueQuery, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, err
	}
	doc, err := strictObject(raw, issueQMembers)
	if err != nil {
		return nil, err
	}
	actionObj, ok := doc["action"].(map[string]any)
	if !ok {
		return nil, invalidf("action must be an object")
	}
	actionRaw, err := jcs.Encode(actionObj)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	action, err := ParseAction(actionRaw)
	if err != nil {
		return nil, err
	}
	var q IssueQuery
	if err := jcs.Unmarshal(raw, &q); err != nil {
		return nil, invalidf("%v", err)
	}
	q.Action = *action
	if err := q.validate(); err != nil {
		return nil, err
	}
	return &q, nil
}

// Digest is the request_digest a challenge must carry: H(JCS(query)).
func (q *IssueQuery) Digest() (string, error) {
	if q == nil {
		return "", invalidf("nil issue query")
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

func (q *IssueQuery) validate() error {
	if q.V != Version || q.Type != IssueQueryType {
		return invalidf("expected delegation.issue.query version 1")
	}
	if !validIdentityText(q.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !identity.ValidNodeID(q.Issuer) {
		return invalidf("invalid issuer node ID")
	}
	if !validIdentityText(q.RuleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !keyIDRe.MatchString(q.CallerKID) {
		return invalidf("invalid caller_kid")
	}
	if err := q.Action.validate(); err != nil {
		return err
	}
	if q.Action.Domain != q.Domain {
		return invalidf("action domain must equal the query domain")
	}
	if q.RosterSeq <= 0 || q.PolicySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	if !digestRe.MatchString(q.RosterDigest) || !digestRe.MatchString(q.PolicyDigest) {
		return invalidf("roster_digest and policy_digest must be sha256 digests")
	}
	if !challRe.MatchString(q.ClientNonce) {
		return invalidf("client_nonce must be 32 bytes in lowercase hex")
	}
	if _, err := docTime("created_at", q.CreatedAt); err != nil {
		return err
	}
	return nil
}

// SignIssueChallenge validates a complete challenge, replaces Sig, and
// returns the serialized document. The issuer signing key must match
// c.IssuerKID.
func SignIssueChallenge(c *IssueChallenge, priv ed25519.PrivateKey) ([]byte, error) {
	if c == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected an issue challenge and an Ed25519 private key")
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.IssuerKID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("issuer_kid must match the issuer signing key")
	}
	unsigned := *c
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(c)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	return out, nil
}

// ParseIssueChallenge checks the challenge strictly and requires a well-formed
// signature field, without authenticating the signature.
func ParseIssueChallenge(raw []byte) (*IssueChallenge, error) {
	var c IssueChallenge
	if _, _, err := c.decode(raw); err != nil {
		return nil, err
	}
	return &c, nil
}

// VerifyIssueChallenge parses the challenge and authenticates its signature
// with the policy-approved issuer signing key.
func VerifyIssueChallenge(raw []byte, issuerKey ed25519.PublicKey) (*IssueChallenge, error) {
	var c IssueChallenge
	doc, sig, err := c.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(issuerKey) != ed25519.PublicKeySize || c.IssuerKID != identity.Fingerprint(issuerKey) {
		return nil, invalidf("issuer_kid must match the issuer signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(issuerKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &c, nil
}

// CheckQueryBindings checks that the challenge answers this query: the request
// digest, domain, issuer, rule, caller key, action identity, heads and the
// client nonce all match.
func (c *IssueChallenge) CheckQueryBindings(q *IssueQuery) error {
	if c == nil || q == nil {
		return invalidf("both an issue challenge and an issue query are required")
	}
	digest, err := q.Digest()
	if err != nil {
		return err
	}
	actionDigest, err := q.Action.Digest()
	if err != nil {
		return err
	}
	if c.RequestDigest != digest {
		return invalidf("request_digest does not match the issue query")
	}
	for _, b := range []struct{ name, got, want string }{
		{"domain", c.Domain, q.Domain},
		{"issuer", c.Issuer, q.Issuer},
		{"rule_id", c.RuleID, q.RuleID},
		{"caller_kid", c.CallerKID, q.CallerKID},
		{"subject_node", c.SubjectNode, q.Action.SubjectNode},
		{"subject_agent", c.SubjectAgent, q.Action.SubjectAgent},
		{"request_id", c.RequestID, q.Action.RequestID},
		{"action_digest", c.ActionDigest, actionDigest},
		{"roster_digest", c.RosterDigest, q.RosterDigest},
		{"policy_digest", c.PolicyDigest, q.PolicyDigest},
		{"client_nonce", c.ClientNonce, q.ClientNonce},
	} {
		if b.got != b.want {
			return invalidf("%s does not match the issue query", b.name)
		}
	}
	if c.RosterSeq != q.RosterSeq || c.PolicySeq != q.PolicySeq {
		return invalidf("authorization heads do not match the issue query")
	}
	return nil
}

func (c *IssueChallenge) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, issueCMembers)
	if err != nil {
		return nil, nil, err
	}
	if err := jcs.Unmarshal(raw, c); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	if err := c.validate(); err != nil {
		return nil, nil, err
	}
	if len(c.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, nil, invalidf("missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, invalidf("invalid signature encoding")
	}
	return doc, sig, nil
}

func (c *IssueChallenge) validate() error {
	if c.V != Version || c.Type != IssueChallengeType {
		return invalidf("expected delegation.issue.challenge version 1")
	}
	if !validIdentityText(c.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	for _, node := range []string{c.Issuer, c.SubjectNode} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if !identity.ValidAgentName(c.SubjectAgent) {
		return invalidf("invalid subject_agent")
	}
	if !keyIDRe.MatchString(c.IssuerKID) || !keyIDRe.MatchString(c.CallerKID) {
		return invalidf("invalid issuer_kid or caller_kid")
	}
	if !validIdentityText(c.RuleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !digestRe.MatchString(c.RequestDigest) || !digestRe.MatchString(c.ActionDigest) {
		return invalidf("request_digest and action_digest must be sha256 digests")
	}
	if ids.ValidateUUIDv7(c.RequestID) != nil || c.RequestID != strings.ToLower(c.RequestID) {
		return invalidf("request_id must be a lowercase UUIDv7")
	}
	if c.RosterSeq <= 0 || c.PolicySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	if !digestRe.MatchString(c.RosterDigest) || !digestRe.MatchString(c.PolicyDigest) {
		return invalidf("roster_digest and policy_digest must be sha256 digests")
	}
	if !challRe.MatchString(c.ClientNonce) {
		return invalidf("client_nonce must be 32 bytes in lowercase hex")
	}
	if !challRe.MatchString(c.Challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	issued, err := docTime("issued_at", c.IssuedAt)
	if err != nil {
		return err
	}
	notAfter, err := docTime("not_after", c.NotAfter)
	if err != nil {
		return err
	}
	if !issued.Before(notAfter) {
		return invalidf("not_after must be after issued_at")
	}
	if notAfter.Sub(issued) > MaxChallengeLifetime {
		return invalidf("validity interval must not exceed 30 seconds")
	}
	return nil
}
