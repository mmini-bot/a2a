package delegationexchange

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Admission exchange document types and response lifetime (section 4.9).
const (
	AdmissionQueryType   = "delegation.admission.query"
	AdmissionType        = "delegation.admission"
	MaxAdmissionLifetime = 30 * time.Second
)

// Admission decisions also include DecisionUnknown.
const (
	DecisionAdmitted = "admitted"
	DecisionRejected = "rejected"
	DecisionUnseen   = "unseen"
	DecisionConflict = "conflict"
)

var (
	admissionQMembers = []string{"v", "type", "domain", "from", "to", "request_id", "msg_id",
		"action_digest", "envelope_digest", "challenge", "created_at"}
	// strictObject requires non-null values. Check receipt separately because it may be null.
	admissionRMembers = []string{"v", "type", "domain", "receiver_node", "requester_node",
		"request_digest", "challenge", "request_id", "msg_id", "action_digest", "envelope_digest",
		"decision", "issued_at", "not_after", "key_id", "sig"}
)

// AdmissionQuery asks the receiver about an original transport message.
type AdmissionQuery struct {
	V              int    `json:"v"`
	Type           string `json:"type"`
	Domain         string `json:"domain"`
	From           string `json:"from"`
	To             string `json:"to"`
	RequestID      string `json:"request_id"`
	MsgID          string `json:"msg_id"`
	ActionDigest   string `json:"action_digest"`
	EnvelopeDigest string `json:"envelope_digest"`
	Challenge      string `json:"challenge"`
	CreatedAt      string `json:"created_at"`
}

// AdmissionResponse is the receiver's signed answer to one admission query.
type AdmissionResponse struct {
	V              int             `json:"v"`
	Type           string          `json:"type"`
	Domain         string          `json:"domain"`
	ReceiverNode   string          `json:"receiver_node"`
	RequesterNode  string          `json:"requester_node"`
	RequestDigest  string          `json:"request_digest"`
	Challenge      string          `json:"challenge"`
	RequestID      string          `json:"request_id"`
	MsgID          string          `json:"msg_id"`
	ActionDigest   string          `json:"action_digest"`
	EnvelopeDigest string          `json:"envelope_digest"`
	Decision       string          `json:"decision"`
	Receipt        json.RawMessage `json:"receipt"`
	IssuedAt       string          `json:"issued_at"`
	NotAfter       string          `json:"not_after"`
	KeyID          string          `json:"key_id"`
	Sig            string          `json:"sig,omitempty"`
}

// ParseAdmissionQuery checks the query document strictly without transport
// authentication (that is the peer listener's job).
func ParseAdmissionQuery(raw []byte) (*AdmissionQuery, error) {
	if err := checkSize(raw, MaxQueryBytes); err != nil {
		return nil, err
	}
	var q AdmissionQuery
	if err := q.decode(raw); err != nil {
		return nil, err
	}
	return &q, nil
}

// Digest is the request_digest an admission response must carry: H(JCS(query)).
func (q *AdmissionQuery) Digest() (string, error) {
	if q == nil {
		return "", invalidf("nil admission query")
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

func (q *AdmissionQuery) decode(raw []byte) error {
	if _, err := strictObject(raw, admissionQMembers); err != nil {
		return err
	}
	if err := jcs.Unmarshal(raw, q); err != nil {
		return invalidf("%v", err)
	}
	return q.validate()
}

// SignAdmissionResponse validates a complete response, replaces Sig, and returns
// the serialized document. The receiver signing key must match r.KeyID.
func SignAdmissionResponse(r *AdmissionResponse, priv ed25519.PrivateKey) ([]byte, error) {
	if r == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected an admission response and an Ed25519 private key")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("key_id must match the receiver signing key")
	}
	candidate := *r
	candidate.Sig = ""
	body, err := jcs.Marshal(candidate)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	candidate.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(candidate)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if _, err := ParseAdmissionResponse(out); err != nil {
		return nil, err
	}
	r.Sig = candidate.Sig
	return out, nil
}

// ParseAdmissionResponse checks the document strictly and requires a well-formed
// signature field, without authenticating the signature.
func ParseAdmissionResponse(raw []byte) (*AdmissionResponse, error) {
	var r AdmissionResponse
	if _, _, err := r.decode(raw); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyAdmissionResponse parses the response and authenticates its signature
// with the pinned receiver signing key.
func VerifyAdmissionResponse(raw []byte, receiverKey ed25519.PublicKey) (*AdmissionResponse, error) {
	var r AdmissionResponse
	doc, sig, err := r.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(receiverKey) != ed25519.PublicKeySize || r.KeyID != identity.Fingerprint(receiverKey) {
		return nil, invalidf("key_id must match the pinned receiver signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(receiverKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &r, nil
}

// CheckBindings verifies that the response answers exactly this query: every
// query-derived member is equal, and request_digest is the digest of the query.
func (r *AdmissionResponse) CheckBindings(q *AdmissionQuery) error {
	if r == nil || q == nil {
		return invalidf("both an admission response and an admission query are required")
	}
	digest, err := q.Digest()
	if err != nil {
		return err
	}
	if r.RequestDigest != digest {
		return invalidf("request_digest does not match the admission query")
	}
	for _, c := range []struct{ name, got, want string }{
		{"domain", r.Domain, q.Domain},
		{"receiver_node", r.ReceiverNode, q.To},
		{"requester_node", r.RequesterNode, q.From},
		{"challenge", r.Challenge, q.Challenge},
		{"request_id", r.RequestID, q.RequestID},
		{"msg_id", r.MsgID, q.MsgID},
		{"action_digest", r.ActionDigest, q.ActionDigest},
		{"envelope_digest", r.EnvelopeDigest, q.EnvelopeDigest},
	} {
		if c.got != c.want {
			return invalidf("%s does not match the admission query", c.name)
		}
	}
	return nil
}

func (r *AdmissionResponse) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxResponseBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, admissionRMembers)
	if err != nil {
		return nil, nil, err
	}
	if _, ok := doc["receipt"]; !ok {
		return nil, nil, invalidf("missing receipt")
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

func (q *AdmissionQuery) validate() error {
	if q.V != Version || q.Type != AdmissionQueryType {
		return invalidf("expected delegation.admission.query version 1")
	}
	if err := checkAdmissionFields(q.Domain, q.From, q.To, q.RequestID, q.MsgID, q.ActionDigest, q.EnvelopeDigest, q.Challenge); err != nil {
		return err
	}
	_, err := docTime("created_at", q.CreatedAt)
	return err
}

func (r *AdmissionResponse) validate() error {
	if r.V != Version || r.Type != AdmissionType {
		return invalidf("expected delegation.admission version 1")
	}
	if err := checkAdmissionFields(r.Domain, r.RequesterNode, r.ReceiverNode, r.RequestID, r.MsgID, r.ActionDigest, r.EnvelopeDigest, r.Challenge); err != nil {
		return err
	}
	if !keyIDRe.MatchString(r.KeyID) {
		return invalidf("invalid key_id")
	}
	if !digestRe.MatchString(r.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	switch r.Decision {
	case DecisionAdmitted, DecisionRejected, DecisionUnseen, DecisionConflict, DecisionUnknown:
	default:
		return invalidf("invalid admission decision")
	}
	if err := checkSize(r.Receipt, MaxResponseBytes); err != nil {
		return err
	}
	receipt := bytes.TrimSpace(r.Receipt)
	if bytes.Equal(receipt, []byte("null")) {
		if r.Decision == DecisionAdmitted {
			return invalidf("admitted requires a receipt object")
		}
	} else if len(receipt) == 0 || receipt[0] != '{' {
		return invalidf("receipt must be an object or null")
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
	if notAfter.Sub(issued) > MaxAdmissionLifetime {
		return invalidf("validity interval must not exceed 30 seconds")
	}
	return nil
}

func checkAdmissionFields(domain, from, to, requestID, msgID, actionDigest, envelopeDigest, challenge string) error {
	if !validIdentityText(domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if !identity.ValidNodeID(from) || !identity.ValidNodeID(to) {
		return invalidf("invalid node ID")
	}
	for _, u := range []string{requestID, msgID} {
		if ids.ValidateUUIDv7(u) != nil || u != strings.ToLower(u) {
			return invalidf("request_id and msg_id must be lowercase UUIDv7")
		}
	}
	if !digestRe.MatchString(actionDigest) || !digestRe.MatchString(envelopeDigest) {
		return invalidf("digests must be sha256 digests")
	}
	if !challRe.MatchString(challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	return nil
}
