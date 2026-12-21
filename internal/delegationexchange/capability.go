package delegationexchange

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Capability document types.
const (
	CapabilityQueryType = "delegation.capability.query"
	CapabilityType      = "delegation.capability"
)

// MaxCapabilityLifetime is the longest capability statement validity interval
// (section 3.10: at most 300 seconds). Caching is shorter still and is not
// this package's concern.
const MaxCapabilityLifetime = 300 * time.Second

// Protection states a capability statement may report.
const (
	ProtectionDisabled        = "disabled"
	ProtectionObserve         = "observe"
	ProtectionRequiredFresh   = "required-fresh"
	ProtectionRequiredBounded = "required-bounded"
)

var (
	capQMembers = []string{"v", "type", "domain", "from", "to", "challenge",
		"subject_agent", "represented_agent", "operation", "message_kind",
		"destination_agent", "created_at"}
	capRMembers = []string{"v", "type", "domain", "receiver_node", "requester_node",
		"challenge", "request_digest", "subject_agent", "represented_agent",
		"operation", "message_kind", "destination_agent", "protocol_versions",
		"credential_versions", "freshness", "protection", "roster_seq",
		"roster_digest", "policy_seq", "policy_digest", "issued_at", "not_after",
		"key_id", "sig"}

	// operationKinds is the closed v1 operation vocabulary of section 3.5.
	operationKinds = map[string]string{
		"send.text":  "msg.text",
		"send.task":  "msg.task",
		"send.reply": "msg.reply",
	}
	freshnessClasses = map[string]bool{"fresh": true, "bounded": true, "disabled": true}
	protections      = map[string]bool{
		ProtectionDisabled: true, ProtectionObserve: true,
		ProtectionRequiredFresh: true, ProtectionRequiredBounded: true,
	}
)

// CapabilityQuery asks the intended receiver what it supports for one proposed
// action. Like the status query it carries no signature of its own: the
// authenticated transport request covers it.
type CapabilityQuery struct {
	V                int    `json:"v"`
	Type             string `json:"type"`
	Domain           string `json:"domain"`
	From             string `json:"from"`
	To               string `json:"to"`
	Challenge        string `json:"challenge"`
	SubjectAgent     string `json:"subject_agent"`
	RepresentedAgent string `json:"represented_agent"`
	Operation        string `json:"operation"`
	MessageKind      string `json:"message_kind"`
	DestinationAgent string `json:"destination_agent"`
	CreatedAt        string `json:"created_at"`
}

// Capability is the receiver node's signed statement of what it supports for
// the requested action.
type Capability struct {
	V                  int      `json:"v"`
	Type               string   `json:"type"`
	Domain             string   `json:"domain"`
	ReceiverNode       string   `json:"receiver_node"`
	RequesterNode      string   `json:"requester_node"`
	Challenge          string   `json:"challenge"`
	RequestDigest      string   `json:"request_digest"`
	SubjectAgent       string   `json:"subject_agent"`
	RepresentedAgent   string   `json:"represented_agent"`
	Operation          string   `json:"operation"`
	MessageKind        string   `json:"message_kind"`
	DestinationAgent   string   `json:"destination_agent"`
	ProtocolVersions   []int64  `json:"protocol_versions"`
	CredentialVersions []int64  `json:"credential_versions"`
	Freshness          []string `json:"freshness"`
	Protection         string   `json:"protection"`
	RosterSeq          int64    `json:"roster_seq"`
	RosterDigest       string   `json:"roster_digest"`
	PolicySeq          int64    `json:"policy_seq"`
	PolicyDigest       string   `json:"policy_digest"`
	IssuedAt           string   `json:"issued_at"`
	NotAfter           string   `json:"not_after"`
	KeyID              string   `json:"key_id"`
	Sig                string   `json:"sig,omitempty"`
}

// ParseCapabilityQuery checks the query document strictly without transport
// authentication.
func ParseCapabilityQuery(raw []byte) (*CapabilityQuery, error) {
	if err := checkSize(raw, MaxQueryBytes); err != nil {
		return nil, err
	}
	var q CapabilityQuery
	if _, err := strictObject(raw, capQMembers); err != nil {
		return nil, err
	}
	if err := jcs.Unmarshal(raw, &q); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := q.validate(); err != nil {
		return nil, err
	}
	return &q, nil
}

// Digest is the request_digest a capability statement must carry: H(JCS(query)).
func (q *CapabilityQuery) Digest() (string, error) {
	if q == nil {
		return "", invalidf("nil capability query")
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

func (q *CapabilityQuery) validate() error {
	if q.V != Version || q.Type != CapabilityQueryType {
		return invalidf("expected delegation.capability.query version 1")
	}
	if err := checkAction(q.Domain, q.SubjectAgent, q.RepresentedAgent, q.Operation,
		q.MessageKind, q.DestinationAgent, q.Challenge); err != nil {
		return err
	}
	for _, node := range []string{q.From, q.To} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if _, err := docTime("created_at", q.CreatedAt); err != nil {
		return err
	}
	return nil
}

// SignCapability validates a complete statement, replaces Sig, and returns the
// serialized document. The node signing key must match c.KeyID.
func SignCapability(c *Capability, priv ed25519.PrivateKey) ([]byte, error) {
	if c == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected a capability statement and an Ed25519 private key")
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if c.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("key_id must match the node signing key")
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

// ParseCapability checks the statement strictly and requires a well-formed
// signature field, without authenticating the signature.
func ParseCapability(raw []byte) (*Capability, error) {
	var c Capability
	if _, _, err := c.decode(raw); err != nil {
		return nil, err
	}
	return &c, nil
}

// VerifyCapability parses the statement and authenticates its signature with
// the intended receiver node's roster signing key (section 3.10: the response
// is signed by the receiver node).
func VerifyCapability(raw []byte, nodeKey ed25519.PublicKey) (*Capability, error) {
	var c Capability
	doc, sig, err := c.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(nodeKey) != ed25519.PublicKeySize || c.KeyID != identity.Fingerprint(nodeKey) {
		return nil, invalidf("key_id must match the receiver node signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(nodeKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &c, nil
}

// CheckBindings verifies that the statement answers exactly this query: the
// request digest and every query-derived member are equal. Whether versions,
// freshness and protection satisfy the caller is the caller's decision.
func (c *Capability) CheckBindings(q *CapabilityQuery) error {
	if c == nil || q == nil {
		return invalidf("both a capability statement and a capability query are required")
	}
	if err := q.validate(); err != nil {
		return err
	}
	digest, err := q.Digest()
	if err != nil {
		return err
	}
	if c.RequestDigest != digest {
		return invalidf("request_digest does not match the capability query")
	}
	for _, b := range []struct{ name, got, want string }{
		{"domain", c.Domain, q.Domain},
		{"receiver_node", c.ReceiverNode, q.To},
		{"requester_node", c.RequesterNode, q.From},
		{"challenge", c.Challenge, q.Challenge},
		{"subject_agent", c.SubjectAgent, q.SubjectAgent},
		{"represented_agent", c.RepresentedAgent, q.RepresentedAgent},
		{"operation", c.Operation, q.Operation},
		{"message_kind", c.MessageKind, q.MessageKind},
		{"destination_agent", c.DestinationAgent, q.DestinationAgent},
	} {
		if b.got != b.want {
			return invalidf("%s does not match the capability query", b.name)
		}
	}
	return nil
}

func (c *Capability) decode(raw []byte) (map[string]any, []byte, error) {
	if err := checkSize(raw, MaxResponseBytes); err != nil {
		return nil, nil, err
	}
	doc, err := strictObject(raw, capRMembers)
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

func (c *Capability) validate() error {
	if c.V != Version || c.Type != CapabilityType {
		return invalidf("expected delegation.capability version 1")
	}
	if err := checkAction(c.Domain, c.SubjectAgent, c.RepresentedAgent, c.Operation,
		c.MessageKind, c.DestinationAgent, c.Challenge); err != nil {
		return err
	}
	for _, node := range []string{c.ReceiverNode, c.RequesterNode} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if !digestRe.MatchString(c.RequestDigest) {
		return invalidf("request_digest must be a sha256 digest")
	}
	if err := checkVersions(c.ProtocolVersions, "protocol_versions"); err != nil {
		return err
	}
	if err := checkVersions(c.CredentialVersions, "credential_versions"); err != nil {
		return err
	}
	if len(c.Freshness) == 0 {
		return invalidf("freshness must list at least one class")
	}
	seenFresh := map[string]bool{}
	for _, f := range c.Freshness {
		if !freshnessClasses[f] {
			return invalidf("freshness must contain fresh, bounded or disabled")
		}
		if seenFresh[f] {
			return invalidf("freshness must not repeat a class")
		}
		seenFresh[f] = true
	}
	if !protections[c.Protection] {
		return invalidf("protection must be disabled, observe, required-fresh or required-bounded")
	}
	if c.RosterSeq <= 0 || c.PolicySeq <= 0 {
		return invalidf("roster_seq and policy_seq must be positive")
	}
	if !digestRe.MatchString(c.RosterDigest) || !digestRe.MatchString(c.PolicyDigest) {
		return invalidf("roster_digest and policy_digest must be sha256 digests")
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
	if notAfter.Sub(issued) > MaxCapabilityLifetime {
		return invalidf("validity interval must not exceed 300 seconds")
	}
	if !keyIDRe.MatchString(c.KeyID) {
		return invalidf("invalid key_id")
	}
	return nil
}

// checkAction validates the members describing the proposed action that both
// capability documents share.
func checkAction(domain, subjectAgent, representedAgent, operation, messageKind,
	destinationAgent, challenge string) error {
	if !validIdentityText(domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	for _, agent := range []string{subjectAgent, representedAgent, destinationAgent} {
		if !identity.ValidAgentName(agent) {
			return invalidf("invalid agent name")
		}
	}
	kind, ok := operationKinds[operation]
	if !ok || messageKind != kind {
		return invalidf("invalid operation or message_kind")
	}
	if !challRe.MatchString(challenge) {
		return invalidf("challenge must be 32 bytes in lowercase hex")
	}
	return nil
}

func checkVersions(vs []int64, field string) error {
	if len(vs) == 0 {
		return invalidf("%s must list at least one version", field)
	}
	seen := map[int64]bool{}
	for _, v := range vs {
		if v <= 0 {
			return invalidf("%s must contain positive integers", field)
		}
		if seen[v] {
			return invalidf("%s must not repeat a version", field)
		}
		seen[v] = true
	}
	return nil
}
