package delegationfirstprofile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Approval is the policy workstation's signed authorization of one caller
// scope for one candidate policy (design section 6.3).
type Approval struct {
	ChallengeID     string `json:"challenge_id"`
	RequestDigest   string `json:"request_digest"`
	Agent           string `json:"agent"`
	CallerKey       string `json:"caller_key"`
	RuleID          string `json:"rule_id"`
	ScopeDigest     string `json:"scope_digest"`
	CandidateDigest string `json:"candidate_digest"`
	RosterSeq       int64  `json:"roster_seq"`
	RosterDigest    string `json:"roster_digest"`
	Sig             string `json:"sig,omitempty"`
}

type approvalBody struct {
	ChallengeID     string `json:"challenge_id"`
	RequestDigest   string `json:"request_digest"`
	Agent           string `json:"agent"`
	CallerKey       string `json:"caller_key"`
	RuleID          string `json:"rule_id"`
	ScopeDigest     string `json:"scope_digest"`
	CandidateDigest string `json:"candidate_digest"`
	RosterSeq       int64  `json:"roster_seq"`
	RosterDigest    string `json:"roster_digest"`
}

var (
	approvalMembers = []string{"challenge_id", "request_digest", "agent",
		"caller_key", "rule_id", "scope_digest", "candidate_digest",
		"roster_seq", "roster_digest", "sig"}
	approvalDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// SignApproval validates a and returns the canonical JCS approval with a
// signature over the approval object without sig.
func SignApproval(a *Approval, policyPrivate ed25519.PrivateKey) ([]byte, error) {
	if a == nil || len(policyPrivate) != ed25519.PrivateKeySize {
		return nil, invalidf("expected an approval and an Ed25519 private key")
	}
	if err := validateApprovalFields(a, false); err != nil {
		return nil, err
	}
	body, err := approvalBodyBytes(a)
	if err != nil {
		return nil, err
	}
	a.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(policyPrivate, body))
	raw, err := jcs.Marshal(a)
	if err != nil {
		return nil, invalidf("approval: %v", err)
	}
	return raw, nil
}

// Digest is SHA-256 over the canonical JCS approval object without its sig
// member, prefixed "sha256:". It is the approval digest displayed by caller
// approve and recorded in activation bodies.
func (a *Approval) Digest() (string, error) {
	if a == nil {
		return "", invalidf("nil approval")
	}
	if err := validateApprovalFields(a, false); err != nil {
		return "", err
	}
	body, err := approvalBodyBytes(a)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ApprovalDigest returns a.Digest().
func ApprovalDigest(a *Approval) (string, error) { return a.Digest() }

// VerifyApproval decodes an approval strictly and verifies its signature under
// policyKey.
func VerifyApproval(raw []byte, policyKey ed25519.PublicKey) (*Approval, error) {
	if len(policyKey) != ed25519.PublicKeySize {
		return nil, invalidf("expected an Ed25519 policy public key")
	}
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, invalidf("approval: expected a JSON object")
	}
	for name := range doc {
		known := false
		for _, member := range approvalMembers {
			if member == name {
				known = true
				break
			}
		}
		if !known {
			return nil, invalidf("approval: unknown member %q", name)
		}
	}
	for _, name := range approvalMembers {
		v, ok := doc[name]
		if !ok || v == nil {
			return nil, invalidf("approval: missing or null member %q", name)
		}
	}
	var a Approval
	if err := jcs.Unmarshal(raw, &a); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := validateApprovalFields(&a, true); err != nil {
		return nil, err
	}
	if err := verifyApprovalObject(&a, policyKey); err != nil {
		return nil, err
	}
	canonical, err := jcs.Marshal(&a)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	if !bytes.Equal(raw, canonical) {
		return nil, invalidf("approval bytes are not the canonical JCS encoding")
	}
	return &a, nil
}

func validateApprovalFields(a *Approval, requireSig bool) error {
	if a == nil {
		return invalidf("nil approval")
	}
	if !validApprovalText(a.ChallengeID) {
		return invalidf("approval: challenge_id must be nonempty UTF-8 within 128 bytes without whitespace or control characters")
	}
	if !approvalDigestRe.MatchString(a.RequestDigest) {
		return invalidf("approval: request_digest must be a sha256 digest")
	}
	if !identity.ValidAgentName(a.Agent) {
		return invalidf("approval: invalid agent name")
	}
	pub, err := identity.ParseSignKey(a.CallerKey)
	if err != nil || identity.SignKeyString(pub) != a.CallerKey {
		return invalidf("approval: caller_key must be a canonical ed25519:<hex> key")
	}
	if !validApprovalText(a.RuleID) {
		return invalidf("approval: rule_id must be nonempty UTF-8 within 128 bytes without whitespace or control characters")
	}
	if !approvalDigestRe.MatchString(a.ScopeDigest) {
		return invalidf("approval: scope_digest must be a sha256 digest")
	}
	if !approvalDigestRe.MatchString(a.CandidateDigest) {
		return invalidf("approval: candidate_digest must be a sha256 digest")
	}
	if a.RosterSeq <= 0 {
		return invalidf("approval: roster_seq must be positive")
	}
	if !approvalDigestRe.MatchString(a.RosterDigest) {
		return invalidf("approval: roster_digest must be a sha256 digest")
	}
	if requireSig {
		if _, err := decodeApprovalSignature(a.Sig); err != nil {
			return err
		}
	}
	return nil
}

func validApprovalText(s string) bool {
	return s != "" && len(s) <= 128 && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) < 0
}

func decodeApprovalSignature(s string) ([]byte, error) {
	if len(s) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, invalidf("approval: missing or invalid signature length")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, invalidf("approval: invalid signature encoding")
	}
	return sig, nil
}

func approvalBodyBytes(a *Approval) ([]byte, error) {
	body := approvalBody{
		ChallengeID:     a.ChallengeID,
		RequestDigest:   a.RequestDigest,
		Agent:           a.Agent,
		CallerKey:       a.CallerKey,
		RuleID:          a.RuleID,
		ScopeDigest:     a.ScopeDigest,
		CandidateDigest: a.CandidateDigest,
		RosterSeq:       a.RosterSeq,
		RosterDigest:    a.RosterDigest,
	}
	raw, err := jcs.Marshal(body)
	if err != nil {
		return nil, invalidf("approval: %v", err)
	}
	return raw, nil
}

func verifyApprovalObject(a *Approval, policyKey ed25519.PublicKey) error {
	if err := validateApprovalFields(a, true); err != nil {
		return err
	}
	sig, err := decodeApprovalSignature(a.Sig)
	if err != nil {
		return err
	}
	body, err := approvalBodyBytes(a)
	if err != nil {
		return err
	}
	if !ed25519.Verify(policyKey, body, sig) {
		return invalidf("approval: bad signature")
	}
	return nil
}
