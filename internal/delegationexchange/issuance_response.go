package delegationexchange

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// IssueResponseType is step 4 of the issuance exchange (section 3.11).
const IssueResponseType = "delegation.issue.response"

var issueRespMembers = []string{"v", "type", "domain", "issuer", "issuer_kid",
	"request_digest", "challenge", "credential", "issued_at", "sig"}

// IssueResponse is the issuer-signed answer carrying the complete signed
// version 2 credential. The credential is kept as its received canonical bytes
// and validated through the credential package.
type IssueResponse struct {
	V             int             `json:"v"`
	Type          string          `json:"type"`
	Domain        string          `json:"domain"`
	Issuer        string          `json:"issuer"`
	IssuerKID     string          `json:"issuer_kid"`
	RequestDigest string          `json:"request_digest"`
	Challenge     string          `json:"challenge"`
	Credential    json.RawMessage `json:"credential"`
	IssuedAt      string          `json:"issued_at"`
	Sig           string          `json:"sig,omitempty"`
}

func (r *IssueResponse) validate() error {
	if r.V != Version || r.Type != IssueResponseType {
		return invalidf("expected delegation.issue.response version 1")
	}
	if !validIdentityText(r.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes", MaxIdentityBytes)
	}
	if !identity.ValidNodeID(r.Issuer) {
		return invalidf("invalid issuer node ID")
	}
	if !keyIDRe.MatchString(r.IssuerKID) {
		return invalidf("invalid issuer_kid")
	}
	if !digestRe.MatchString(r.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	if !challRe.MatchString(r.Challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	if _, err := docTime("issued_at", r.IssuedAt); err != nil {
		return err
	}
	cred, err := credential.ParseV2(r.Credential)
	if err != nil {
		return invalidf("credential: %v", err)
	}
	if cred.Issuer != r.Issuer || cred.IssuerKID != r.IssuerKID {
		return invalidf("credential issuer does not match the response")
	}
	return nil
}

// SignIssueResponse validates a complete response, replaces Sig, and returns
// the serialized document. The issuer signing key must match r.IssuerKID.
func SignIssueResponse(r *IssueResponse, priv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected an issue response and an Ed25519 private key")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.IssuerKID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("issuer_kid must match the issuer signing key")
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

// ParseIssueResponse checks the response and the embedded credential strictly
// and requires a well-formed signature field, without authenticating either
// signature.
func ParseIssueResponse(raw []byte) (*IssueResponse, error) {
	var r IssueResponse
	if _, _, err := r.decode(raw); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyIssueResponse parses the response, authenticates the issuer signature
// and the embedded credential signature with the issuer signing key.
func VerifyIssueResponse(raw []byte, issuerKey ed25519.PublicKey) (*IssueResponse, error) {
	var r IssueResponse
	doc, sig, err := r.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(issuerKey) != ed25519.PublicKeySize || r.IssuerKID != identity.Fingerprint(issuerKey) {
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
	if _, err := credential.VerifyV2(r.Credential, issuerKey); err != nil {
		return nil, invalidf("credential: %v", err)
	}
	return &r, nil
}

// CheckBindings checks that the response answers this signed request:
// request_digest is the digest of the complete signed request and the
// challenge equals the issuer challenge the request carries.
func (r *IssueResponse) CheckBindings(req *IssueRequest) error {
	if r == nil || req == nil {
		return invalidf("both an issue response and an issue request are required")
	}
	digest, err := req.Digest()
	if err != nil {
		return err
	}
	if r.RequestDigest != digest {
		return invalidf("request_digest does not match the issue request")
	}
	ch, err := ParseIssueChallenge(req.Challenge)
	if err != nil {
		return err
	}
	if r.Challenge != ch.Challenge {
		return invalidf("challenge does not match the issuer challenge")
	}
	return nil
}

func (r *IssueResponse) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, issueRespMembers)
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
