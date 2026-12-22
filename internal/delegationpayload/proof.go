// Package delegationpayload checks caller proofs and decrypted delegation documents.
// Callers supply trusted keys and separately enforce policy and replay checks.
package delegationpayload

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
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

const (
	ProofType     = "delegation.proof"
	MaxProofBytes = 16 << 10
)

var (
	ErrInvalid    = errors.New("invalid delegation payload")
	ErrBinding    = errors.New("delegation binding mismatch")
	ErrTime       = errors.New("invalid delegation time")
	ErrSignature  = errors.New("delegation signature verification failed")
	kidPattern    = regexp.MustCompile("^sha256:[0-9a-f]{32}$")
	digestPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
)

type Proof struct {
	V                int    `json:"v"`
	Type             string `json:"type"`
	Domain           string `json:"domain"`
	CallerKID        string `json:"caller_kid"`
	SubjectNode      string `json:"subject_node"`
	SubjectAgent     string `json:"subject_agent"`
	RepresentedAgent string `json:"represented_agent"`
	AudienceNode     string `json:"audience_node"`
	CredentialDigest string `json:"credential_digest"`
	ActionDigest     string `json:"action_digest"`
	RequestID        string `json:"request_id"`
	MsgID            string `json:"msg_id"`
	IdempotencyKey   string `json:"idempotency_key"`
	ProofID          string `json:"proof_id"`
	CreatedAt        string `json:"created_at"`
	Deadline         string `json:"deadline"`
	Sig              string `json:"sig,omitempty"`
}

func digest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

func uuid(s string) bool { return ids.ValidateUUIDv7(s) == nil && strings.ToLower(s) == s }

func timestamp(s string) (time.Time, bool) {
	t, err := ids.Parse(s)
	return t, err == nil && !t.IsZero() && ids.Format(t) == s
}

func decode64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return b, err == nil && base64.StdEncoding.EncodeToString(b) == s
}

func (p *Proof) validate() error {
	if p == nil || p.V != 1 || p.Type != ProofType {
		return ErrInvalid
	}
	if p.Domain == "" || len(p.Domain) > 128 || !utf8.ValidString(p.Domain) ||
		strings.IndexFunc(p.Domain, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return fmt.Errorf("%w: domain", ErrInvalid)
	}
	if !identity.ValidNodeID(p.SubjectNode) || !identity.ValidNodeID(p.AudienceNode) ||
		!identity.ValidAgentName(p.SubjectAgent) || !identity.ValidAgentName(p.RepresentedAgent) || !kidPattern.MatchString(p.CallerKID) {
		return fmt.Errorf("%w: proof identity", ErrInvalid)
	}
	if !digestPattern.MatchString(p.CredentialDigest) || !digestPattern.MatchString(p.ActionDigest) {
		return fmt.Errorf("%w: digest", ErrInvalid)
	}
	if !uuid(p.RequestID) || !uuid(p.MsgID) || !uuid(p.ProofID) || p.RequestID == p.MsgID || p.IdempotencyKey != p.RequestID {
		return fmt.Errorf("%w: proof identifiers", ErrInvalid)
	}
	created, ok := timestamp(p.CreatedAt)
	end, valid := timestamp(p.Deadline)
	if !ok || !valid || !created.Before(end) {
		return fmt.Errorf("%w: proof interval", ErrInvalid)
	}
	return nil
}

func (p *Proof) unsigned() ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	body := *p
	body.Sig = ""
	raw, err := jcs.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return raw, nil
}

// Digest covers the unsigned JCS body.
func (p *Proof) Digest() (string, error) {
	b, err := p.unsigned()
	if err != nil {
		return "", err
	}
	return digest(b), nil
}

// SignProof replaces Sig with the caller's signature.
func SignProof(p *Proof, priv ed25519.PrivateKey) ([]byte, error) {
	body, err := p.unsigned()
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	if identity.Fingerprint(priv.Public().(ed25519.PublicKey)) != p.CallerKID {
		return nil, ErrBinding
	}
	p.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	raw, err := jcs.Marshal(p)
	if err != nil || len(raw) > MaxProofBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}

// ParseProof checks signature encoding only. Every member rejects its zero
// value, so missing and null members fail even after typed decoding.
func ParseProof(raw []byte) (*Proof, error) {
	p, _, err := parseProof(raw)
	return p, err
}

func parseProof(raw []byte) (*Proof, []byte, error) {
	var p Proof
	if len(raw) > MaxProofBytes || jcs.Unmarshal(raw, &p) != nil {
		return nil, nil, ErrInvalid
	}
	if err := p.validate(); err != nil {
		return nil, nil, err
	}
	sig, ok := decode64(p.Sig)
	if !ok || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: proof signature encoding", ErrInvalid)
	}
	return &p, sig, nil
}

func VerifyProof(raw []byte, pub ed25519.PublicKey) (*Proof, error) {
	p, sig, err := parseProof(raw)
	if err != nil {
		return nil, err
	}
	if len(pub) != ed25519.PublicKeySize || identity.Fingerprint(pub) != p.CallerKID {
		return nil, ErrSignature
	}
	body, err := p.unsigned()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, body, sig) {
		return nil, ErrSignature
	}
	return p, nil
}
