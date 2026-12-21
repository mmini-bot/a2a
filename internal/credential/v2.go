package credential

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// CredentialV2 binds a single protected operation to a caller and receiver.
// ParentID must be nil and is always serialized as JSON null.
type CredentialV2 struct {
	V                int      `json:"v"`
	Type             string   `json:"type"`
	ID               string   `json:"id"`
	Issuer           string   `json:"issuer"`
	IssuerKID        string   `json:"issuer_kid"`
	Domain           string   `json:"domain"`
	RuleID           string   `json:"rule_id"`
	RosterSeq        uint64   `json:"roster_seq"`
	RosterDigest     string   `json:"roster_digest"`
	PolicySeq        uint64   `json:"policy_seq"`
	PolicyDigest     string   `json:"policy_digest"`
	SubjectNode      string   `json:"subject_node"`
	SubjectAgent     string   `json:"subject_agent"`
	CallerKID        string   `json:"caller_kid"`
	RepresentedAgent string   `json:"represented_agent"`
	AudienceNode     string   `json:"audience_node"`
	DestinationNode  string   `json:"destination_node"`
	DestinationAgent string   `json:"destination_agent"`
	Scope            []string `json:"scope"`
	Operation        string   `json:"operation"`
	MessageKind      string   `json:"message_kind"`
	RequestID        string   `json:"request_id"`
	ActionDigest     string   `json:"action_digest"`
	IssuedAt         string   `json:"issued_at"`
	NotBefore        string   `json:"not_before"`
	NotAfter         string   `json:"not_after"`
	Depth            int      `json:"depth"`
	ParentID         *string  `json:"parent_id"`
	SingleUse        bool     `json:"single_use"`
	Sig              string   `json:"sig,omitempty"`
}

// SignV2 validates and signs a complete credential, replacing only Sig.
func SignV2(c *CredentialV2, priv ed25519.PrivateKey) ([]byte, error) {
	if c == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: expected a credential and an Ed25519 private key", ErrInvalid)
	}
	if err := c.validateBody(); err != nil {
		return nil, err
	}
	if err := c.checkIssuerKey(priv.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	unsigned := *c
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	return jcs.Marshal(c)
}

// ParseV2 checks the document and required signature encoding.
// Use VerifyV2 to authenticate the signature and issuer_kid.
func ParseV2(raw []byte) (*CredentialV2, error) {
	var c CredentialV2
	if _, _, err := c.decode(raw); err != nil {
		return nil, err
	}
	return &c, nil
}

// VerifyV2 checks the document and its signature with the supplied key.
// Key trust, current validity, and revocation are the caller's responsibility.
func VerifyV2(raw []byte, pub ed25519.PublicKey) (*CredentialV2, error) {
	var c CredentialV2
	doc, sig, err := c.decode(raw)
	if err != nil {
		return nil, err
	}
	if err := c.checkIssuerKey(pub); err != nil {
		return nil, err
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, body, sig) {
		return nil, fmt.Errorf("%w: bad signature", ErrInvalid)
	}
	return &c, nil
}

// decode retains the received object for verification. Typed decoding alone
// cannot distinguish missing or null members from Go zero values.
func (c *CredentialV2) decode(raw []byte) (map[string]any, []byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("%w: expected a JSON object", ErrInvalid)
	}
	if err := jcs.Unmarshal(raw, c); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// Only depth and parent_id have valid zero values in the unsigned body.
	if _, present := doc["parent_id"]; !present || doc["depth"] == nil {
		return nil, nil, fmt.Errorf("%w: parent_id and depth are required", ErrInvalid)
	}
	if err := c.validateBody(); err != nil {
		return nil, nil, err
	}
	// Even Strict ignores CR and LF, so also require the exact padded length.
	if doc["sig"] == nil || len(c.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, nil, fmt.Errorf("%w: missing or invalid signature length", ErrInvalid)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: invalid signature encoding", ErrInvalid)
	}
	return doc, sig, nil
}

var (
	v2KeyID  = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	v2Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func (c *CredentialV2) checkIssuerKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize || c.IssuerKID != identity.Fingerprint(pub) {
		return fmt.Errorf("%w: issuer_kid must match the Ed25519 public key", ErrInvalid)
	}
	return nil
}

func validIdentityText(s string) bool {
	return s != "" && len(s) <= 128 && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func (c *CredentialV2) validateBody() error {
	if c.V != 2 || c.Type != "delegation.credential" {
		return fmt.Errorf("%w: expected delegation.credential version 2", ErrInvalid)
	}
	for _, id := range []string{c.ID, c.RequestID} {
		if ids.ValidateUUIDv7(id) != nil || id != strings.ToLower(id) {
			return fmt.Errorf("%w: id and request_id must be lowercase UUIDv7", ErrInvalid)
		}
	}
	for _, node := range []string{c.Issuer, c.SubjectNode, c.AudienceNode, c.DestinationNode} {
		if !identity.ValidNodeID(node) {
			return fmt.Errorf("%w: invalid node ID", ErrInvalid)
		}
	}
	for _, agent := range []string{c.SubjectAgent, c.RepresentedAgent, c.DestinationAgent} {
		if !identity.ValidAgentName(agent) {
			return fmt.Errorf("%w: invalid agent name", ErrInvalid)
		}
	}
	// Check before marshaling too, since encoding/json replaces invalid UTF-8.
	for _, s := range []string{c.Domain, c.RuleID} {
		if !validIdentityText(s) {
			return fmt.Errorf("%w: domain and rule_id must be nonempty UTF-8 within 128 bytes without whitespace or control characters", ErrInvalid)
		}
	}
	if c.Issuer == c.SubjectNode || c.AudienceNode != c.DestinationNode {
		return fmt.Errorf("%w: issuer must differ from subject and audience must equal destination", ErrInvalid)
	}
	if !v2KeyID.MatchString(c.IssuerKID) || !v2KeyID.MatchString(c.CallerKID) {
		return fmt.Errorf("%w: invalid issuer_kid or caller_kid", ErrInvalid)
	}
	if !v2Digest.MatchString(c.RosterDigest) || !v2Digest.MatchString(c.PolicyDigest) || !v2Digest.MatchString(c.ActionDigest) {
		return fmt.Errorf("%w: invalid roster, policy, or action digest", ErrInvalid)
	}
	if c.RosterSeq == 0 || c.PolicySeq == 0 {
		return fmt.Errorf("%w: roster_seq and policy_seq must be positive", ErrInvalid)
	}
	if c.Depth != 0 || c.ParentID != nil || !c.SingleUse {
		return fmt.Errorf("%w: expected depth zero, null parent_id and single_use true", ErrInvalid)
	}
	kinds := map[string]string{
		"send.text":  "msg.text",
		"send.task":  "msg.task",
		"send.reply": "msg.reply",
	}
	kind, ok := kinds[c.Operation]
	if !ok || c.MessageKind != kind || len(c.Scope) != 1 || c.Scope[0] != c.Operation {
		return fmt.Errorf("%w: invalid operation, scope, or message_kind", ErrInvalid)
	}
	issued, err := v2Time("issued_at", c.IssuedAt)
	if err != nil {
		return err
	}
	start, err := v2Time("not_before", c.NotBefore)
	if err != nil {
		return err
	}
	end, err := v2Time("not_after", c.NotAfter)
	if err != nil {
		return err
	}
	if start.Before(issued) || !start.Before(end) || end.Sub(issued) > 120*time.Second {
		return fmt.Errorf("%w: invalid validity window or lifetime over 120 seconds", ErrInvalid)
	}
	return nil
}

func v2Time(field, s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || ids.Format(t) != s {
		return time.Time{}, fmt.Errorf("%w: %s must be a UTC timestamp with milliseconds and terminal Z", ErrInvalid, field)
	}
	return t, nil
}
