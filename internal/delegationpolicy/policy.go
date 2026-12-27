// Package delegationpolicy is the signed delegation policy document of the
// Stage 4.1 protected protocol (design section 2.3): offline parsing, signature
// verification, rule validation, key-purpose separation and chain continuity.
//
// It decides nothing about admission. Whether a policy is installed, current,
// or superseded, and whether a rule authorizes a particular request, are the
// receiver's questions and are answered by later slices.
package delegationpolicy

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
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// DocType and Version identify the only document this package accepts.
const (
	DocType = "delegation.policy"
	Version = 1
)

// ErrInvalid marks every refusal in this package. A refused document is never
// partially trusted: the caller receives no policy.
var ErrInvalid = errors.New("invalid delegation policy")

// Policy is the delegation policy document. Each rule registers one issuer
// signing key, one caller signing key and one status signing key together with
// the single authorization tuple they may serve.
type Policy struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	Domain       string `json:"domain"`
	Seq          int64  `json:"seq"`
	Prev         string `json:"prev"`
	RosterSeq    int64  `json:"roster_seq"`
	RosterDigest string `json:"roster_digest"`
	IssuedAt     string `json:"issued_at"`
	NotAfter     string `json:"not_after"`
	KeyID        string `json:"key_id"`
	Rules        []Rule `json:"rules"`
	Sig          string `json:"sig,omitempty"`
}

// Rule authorizes one exact combination of identities, operation, kind and
// destination. Keys are canonical "ed25519:<hex>" encodings.
type Rule struct {
	RuleID             string `json:"rule_id"`
	Enabled            bool   `json:"enabled"`
	Issuer             string `json:"issuer"`
	IssuerKey          string `json:"issuer_key"`
	SubjectNode        string `json:"subject_node"`
	SubjectAgent       string `json:"subject_agent"`
	CallerKey          string `json:"caller_key"`
	RepresentedAgent   string `json:"represented_agent"`
	AudienceNode       string `json:"audience_node"`
	DestinationAgent   string `json:"destination_agent"`
	Operation          string `json:"operation"`
	MessageKind        string `json:"message_kind"`
	MaxLifetimeSeconds int64  `json:"max_lifetime_seconds"`
	Freshness          string `json:"freshness"`
	StatusNode         string `json:"status_node"`
	StatusKey          string `json:"status_key"`
	MaxDepth           int64  `json:"max_depth"`
}

var (
	policyMembers = []string{"v", "type", "domain", "seq", "prev", "roster_seq",
		"roster_digest", "issued_at", "not_after", "key_id", "rules", "sig"}
	ruleMembers = []string{"rule_id", "enabled", "issuer", "issuer_key",
		"subject_node", "subject_agent", "caller_key", "represented_agent",
		"audience_node", "destination_agent", "operation", "message_kind",
		"max_lifetime_seconds", "freshness", "status_node", "status_key", "max_depth"}

	keyIDRe  = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// operationKinds is the closed v1 vocabulary of section 3.5. Only send.text
// may use bounded freshness.
var operationKinds = map[string]struct {
	kind         string
	allowBounded bool
}{
	"send.text":  {"msg.text", true},
	"send.task":  {"msg.task", false},
	"send.reply": {"msg.reply", false},
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Sign validates a complete policy, replaces Sig, and returns the serialized
// document. The policy signing key must match p.KeyID.
func Sign(p *Policy, priv ed25519.PrivateKey) ([]byte, error) {
	if p == nil || len(priv) != ed25519.PrivateKeySize {
		return nil, invalidf("expected a policy and an Ed25519 private key")
	}
	if err := p.validateBody(); err != nil {
		return nil, err
	}
	if p.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) {
		return nil, invalidf("key_id must match the policy signing key")
	}
	unsigned := *p
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	p.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	return jcs.Marshal(p)
}

// Parse checks the document, its structure and its rules, and requires a
// well-formed signature field. It does not authenticate the signature or the
// signing key; use Verify for that.
func Parse(raw []byte) (*Policy, error) {
	var p Policy
	if _, _, err := p.decode(raw); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseCandidate parses and validates an unsigned policy candidate. The sig
// member must be absent or the empty string. It returns the policy and the
// canonical unsigned JCS bytes that policy sign will sign.
func ParseCandidate(raw []byte) (*Policy, []byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, nil, invalidf("%v", err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, nil, invalidf("expected a JSON object")
	}
	for name := range doc {
		known := false
		for _, member := range policyMembers {
			if member == name {
				known = true
				break
			}
		}
		if !known {
			return nil, nil, invalidf("policy: unknown member %q", name)
		}
	}
	if err := requireMembers(doc, "policy", policyMembers[:len(policyMembers)-1]); err != nil {
		return nil, nil, err
	}
	if v, ok := doc["sig"]; ok {
		s, isString := v.(string)
		if !isString || s != "" {
			return nil, nil, invalidf("candidate policy sig must be absent or empty")
		}
	}
	rules, ok := doc["rules"].([]any)
	if !ok {
		return nil, nil, invalidf("policy: rules must be an array")
	}
	for i, r := range rules {
		obj, ok := r.(map[string]any)
		if !ok {
			return nil, nil, invalidf("policy: rule %d must be an object", i)
		}
		if err := requireMembers(obj, fmt.Sprintf("policy: rule %d", i), ruleMembers); err != nil {
			return nil, nil, err
		}
	}
	var p Policy
	if err := jcs.Unmarshal(raw, &p); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	p.Sig = ""
	if err := p.validateBody(); err != nil {
		return nil, nil, err
	}
	body, err := jcs.Marshal(p)
	if err != nil {
		return nil, nil, invalidf("%v", err)
	}
	return &p, body, nil
}

// Verify parses the document and authenticates its signature with the pinned
// policy signing key. Whether that key is the trusted policy anchor is the
// caller's decision.
func Verify(raw []byte, policyKey ed25519.PublicKey) (*Policy, error) {
	var p Policy
	doc, sig, err := p.decode(raw)
	if err != nil {
		return nil, err
	}
	if len(policyKey) != ed25519.PublicKeySize || p.KeyID != identity.Fingerprint(policyKey) {
		return nil, invalidf("key_id must match the pinned policy signing key")
	}
	delete(doc, "sig")
	body, err := jcs.Encode(doc)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !ed25519.Verify(policyKey, body, sig) {
		return nil, invalidf("bad signature")
	}
	return &p, nil
}

// Digest is D(policy): SHA-256 over the JCS encoding of the document without
// its top-level sig member. It is the value a successor names in prev and that
// credentials name in policy_digest.
func (p *Policy) Digest() (string, error) {
	if p == nil {
		return "", invalidf("nil policy")
	}
	unsigned := *p
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	if err != nil {
		return "", invalidf("%v", err)
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// CheckSuccessor refuses next unless it directly follows prev: same trust
// domain, next sequence, prev naming prev's digest, and a roster sequence that
// did not move backwards. Both policies are checked structurally.
func CheckSuccessor(prev, next *Policy) error {
	if prev == nil || next == nil {
		return invalidf("two policies are required")
	}
	if err := prev.validateBody(); err != nil {
		return err
	}
	if err := next.validateBody(); err != nil {
		return err
	}
	digest, err := prev.Digest()
	if err != nil {
		return err
	}
	if next.Domain != prev.Domain {
		return invalidf("successor domain differs from predecessor")
	}
	if next.Seq != prev.Seq+1 {
		return invalidf("successor seq must be %d", prev.Seq+1)
	}
	if next.Prev != digest {
		return invalidf("successor prev must be the predecessor digest")
	}
	if next.RosterSeq < prev.RosterSeq {
		return invalidf("successor roster_seq must not move backwards")
	}
	if next.RosterSeq == prev.RosterSeq && next.RosterDigest != prev.RosterDigest {
		return invalidf("successor must not change the digest of the same roster sequence")
	}
	return nil
}

// decode reads the received document strictly. It returns the received object
// so Verify can canonicalize exactly what was signed.
func (p *Policy) decode(raw []byte) (map[string]any, []byte, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, nil, invalidf("%v", err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, nil, invalidf("expected a JSON object")
	}
	if err := requireMembers(doc, "policy", policyMembers); err != nil {
		return nil, nil, err
	}
	rules, ok := doc["rules"].([]any)
	if !ok {
		return nil, nil, invalidf("policy: rules must be an array")
	}
	for i, r := range rules {
		obj, ok := r.(map[string]any)
		if !ok {
			return nil, nil, invalidf("policy: rule %d must be an object", i)
		}
		if err := requireMembers(obj, fmt.Sprintf("policy: rule %d", i), ruleMembers); err != nil {
			return nil, nil, err
		}
	}
	if err := jcs.Unmarshal(raw, p); err != nil {
		return nil, nil, invalidf("%v", err)
	}
	if err := p.validateBody(); err != nil {
		return nil, nil, err
	}
	// Even Strict ignores CR and LF, so also require the exact padded length.
	if len(p.Sig) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, nil, invalidf("missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(p.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, invalidf("invalid signature encoding")
	}
	return doc, sig, nil
}

func requireMembers(obj map[string]any, where string, names []string) error {
	for _, name := range names {
		v, ok := obj[name]
		if !ok || v == nil {
			return invalidf("%s: missing or null member %q", where, name)
		}
	}
	return nil
}

func (p *Policy) validateBody() error {
	if p.V != Version || p.Type != DocType {
		return invalidf("expected delegation.policy version 1")
	}
	if !validIdentityText(p.Domain) {
		return invalidf("domain must be nonempty UTF-8 within 128 bytes without whitespace or control characters")
	}
	if p.Seq <= 0 {
		return invalidf("seq must be positive")
	}
	if p.Seq == 1 {
		if p.Prev != "" {
			return invalidf("the first policy must have an empty prev")
		}
	} else if !digestRe.MatchString(p.Prev) {
		return invalidf("prev must be a sha256 digest")
	}
	if p.RosterSeq <= 0 {
		return invalidf("roster_seq must be positive")
	}
	if !digestRe.MatchString(p.RosterDigest) {
		return invalidf("roster_digest must be a sha256 digest")
	}
	issued, err := policyTime("issued_at", p.IssuedAt)
	if err != nil {
		return err
	}
	notAfter, err := policyTime("not_after", p.NotAfter)
	if err != nil {
		return err
	}
	if !issued.Before(notAfter) {
		return invalidf("not_after must be after issued_at")
	}
	if !keyIDRe.MatchString(p.KeyID) {
		return invalidf("invalid key_id")
	}
	return p.validateRules()
}

func validIdentityText(s string) bool {
	return s != "" && len(s) <= 128 && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func (p *Policy) validateRules() error {
	if len(p.Rules) == 0 {
		return invalidf("a policy must contain at least one rule")
	}
	seenRule := map[string]bool{}
	seenTuple := map[string]string{}
	owners := map[string]string{} // "ed25519:<hex>" -> purpose that registered it
	for i := range p.Rules {
		r := &p.Rules[i]
		if !validIdentityText(r.RuleID) {
			return invalidf("rule %d: rule_id must be nonempty UTF-8 within 128 bytes without whitespace or control characters", i)
		}
		if seenRule[r.RuleID] {
			return invalidf("duplicate rule_id %q", r.RuleID)
		}
		seenRule[r.RuleID] = true
		for _, node := range []string{r.Issuer, r.SubjectNode, r.AudienceNode, r.StatusNode} {
			if !identity.ValidNodeID(node) {
				return invalidf("rule %q: invalid node ID", r.RuleID)
			}
		}
		for _, agent := range []string{r.SubjectAgent, r.RepresentedAgent, r.DestinationAgent} {
			if !identity.ValidAgentName(agent) {
				return invalidf("rule %q: invalid agent name", r.RuleID)
			}
		}
		if r.Issuer == r.SubjectNode {
			return invalidf("rule %q: issuer must differ from subject_node", r.RuleID)
		}
		for _, k := range []struct{ purpose, value string }{
			{"issuer", r.IssuerKey}, {"caller", r.CallerKey}, {"status", r.StatusKey},
		} {
			pub, err := identity.ParseSignKey(k.value)
			if err != nil || identity.SignKeyString(pub) != k.value {
				return invalidf("rule %q: %s_key must be a canonical ed25519:<hex> key", r.RuleID, k.purpose)
			}
			if k.purpose == "issuer" && identity.Fingerprint(pub) == p.KeyID {
				return invalidf("rule %q: issuer key must differ from the policy signing key", r.RuleID)
			}
			if prev, ok := owners[k.value]; ok && prev != k.purpose {
				return invalidf("rule %q: a key is registered as both %s and %s", r.RuleID, prev, k.purpose)
			}
			owners[k.value] = k.purpose
		}
		op, ok := operationKinds[r.Operation]
		if !ok || r.MessageKind != op.kind {
			return invalidf("rule %q: invalid operation or message_kind", r.RuleID)
		}
		switch r.Freshness {
		case "fresh":
		case "bounded":
			if !op.allowBounded {
				return invalidf("rule %q: %s does not allow bounded freshness", r.RuleID, r.Operation)
			}
		default:
			return invalidf("rule %q: freshness must be fresh or bounded", r.RuleID)
		}
		if r.MaxLifetimeSeconds < 1 || r.MaxLifetimeSeconds > 120 {
			return invalidf("rule %q: max_lifetime_seconds must be 1 through 120", r.RuleID)
		}
		if r.MaxDepth != 0 {
			return invalidf("rule %q: max_depth must be 0", r.RuleID)
		}
		if r.Enabled {
			tuple := strings.Join([]string{r.SubjectNode, r.SubjectAgent,
				r.RepresentedAgent, r.AudienceNode, r.DestinationAgent, r.Operation}, "\x00")
			if other, ok := seenTuple[tuple]; ok {
				return invalidf("enabled rules %q and %q authorize the same tuple", other, r.RuleID)
			}
			seenTuple[tuple] = r.RuleID
		}
	}
	return nil
}

func policyTime(field, s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || ids.Format(t) != s {
		return time.Time{}, invalidf("%s must be a UTC timestamp with milliseconds and terminal Z", field)
	}
	return t, nil
}
