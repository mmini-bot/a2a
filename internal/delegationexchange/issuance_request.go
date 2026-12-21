package delegationexchange

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// IssueRequestType is step 3 of the issuance exchange (section 3.11).
const IssueRequestType = "delegation.issue.request"

var issueReqMembers = []string{"v", "type", "domain", "issuer", "rule_id",
	"caller_kid", "query", "challenge", "created_at", "sig"}

// IssueRequest is the caller-signed issuance request: the exact challenge
// query, the complete signed issuer challenge, and the caller signature. The
// query and challenge are kept as their received canonical bytes so the
// embedded documents are parsed and verified from what was signed.
type IssueRequest struct {
	V         int             `json:"v"`
	Type      string          `json:"type"`
	Domain    string          `json:"domain"`
	Issuer    string          `json:"issuer"`
	RuleID    string          `json:"rule_id"`
	CallerKID string          `json:"caller_kid"`
	Query     json.RawMessage `json:"query"`
	Challenge json.RawMessage `json:"challenge"`
	CreatedAt string          `json:"created_at"`
	Sig       string          `json:"sig,omitempty"`
}

func (r *IssueRequest) validate() error {
	if r.V != Version || r.Type != IssueRequestType {
		return invalidf("expected delegation.issue.request version 1")
	}
	if !validIdentityText(r.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !identity.ValidNodeID(r.Issuer) {
		return invalidf("invalid issuer node ID")
	}
	if !validIdentityText(r.RuleID) {
		return invalidf("rule_id must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !keyIDRe.MatchString(r.CallerKID) {
		return invalidf("invalid caller_kid")
	}
	if _, err := docTime("created_at", r.CreatedAt); err != nil {
		return err
	}
	q, err := ParseIssueQuery(r.Query)
	if err != nil {
		return err
	}
	ch, err := ParseIssueChallenge(r.Challenge)
	if err != nil {
		return err
	}
	if r.Domain != q.Domain || r.Issuer != q.Issuer || r.RuleID != q.RuleID || r.CallerKID != q.CallerKID {
		return invalidf("issue request does not match its query")
	}
	return ch.CheckQueryBindings(q)
}

// SignIssueRequest validates a complete request, replaces Sig, and returns the
// serialized document. The caller signing key must match r.CallerKID.
func SignIssueRequest(r *IssueRequest, priv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected an issue request and an Ed25519 private key")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.CallerKID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("caller_kid must match the caller signing key")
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

// ParseIssueRequest checks the request, its embedded query and challenge, and
// the bindings between them, and requires a well-formed signature field. It
// does not authenticate either signature.
func ParseIssueRequest(raw []byte) (*IssueRequest, error) {
	var r IssueRequest
	if _, _, err := r.decode(raw); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyIssueRequest parses the request, authenticates the caller signature
// with the registered caller key and the embedded issuer challenge with the
// policy-approved issuer key.
func VerifyIssueRequest(raw []byte, callerKey, issuerKey ed25519.PublicKey) (*IssueRequest, error) {
	var r IssueRequest
	doc, sig, err := r.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(callerKey) != ed25519.PublicKeySize || r.CallerKID != identity.Fingerprint(callerKey) {
		return nil, invalidf("caller_kid must match the caller signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(callerKey, body, sig) {
		return nil, invalidf("bad caller signature")
	}
	if _, err := VerifyIssueChallenge(r.Challenge, issuerKey); err != nil {
		return nil, err
	}
	return &r, nil
}

// Digest is the request_digest an issuance response must carry: the digest of
// the complete signed request (section 3.2, request_digest).
func (r *IssueRequest) Digest() (string, error) {
	if r == nil {
		return "", invalidf("nil issue request")
	}
	if _, err := r.signature(); err != nil {
		return "", invalidf("issue request is not signed")
	}
	if err := r.validate(); err != nil {
		return "", err
	}
	body, err := jcs.Marshal(r)
	if err != nil {
		return "", invalidf("%v", err)
	}
	return digestHex(body), nil
}

func (r *IssueRequest) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, issueReqMembers)
	if err != nil {
		return nil, nil, err
	}
	if err := jcs.Unmarshal(raw, r); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	if err := r.validate(); err != nil {
		return nil, nil, err
	}
	sig, err := r.signature()
	if err != nil {
		return nil, nil, err
	}
	return doc, sig, nil
}

func (r *IssueRequest) signature() ([]byte, error) {
	if len(r.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, invalidf("missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(r.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, invalidf("invalid signature encoding")
	}
	return sig, nil
}
