// Package delegationprotection makes pure receiver policy decisions. Dispatch
// must still reject delegation.protected when unsupported or disabled. Load
// and lookup errors must prevent execution, never select an implicit default.
package delegationprotection

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	MaxChangeBytes = 16 << 10
	ChangeType     = "delegation.protection"
	GenesisDigest  = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	ErrInvalid       = errors.New("invalid delegation protection")
	ErrNoTransition  = fmt.Errorf("%w: no protection state transition", ErrInvalid)
	ErrSuccessor     = fmt.Errorf("%w: invalid successor", ErrInvalid)
	ErrConflict      = fmt.Errorf("%w: conflicting revision", ErrInvalid)
	ErrStaleRevision = fmt.Errorf("%w: stale revision", ErrInvalid)
	keyRE            = regexp.MustCompile("^sha256:[0-9a-f]{32}$")
)

type Change struct {
	V            int    `json:"v"`
	Type         string `json:"type"`
	Domain       string `json:"domain"`
	ReceiverNode string `json:"receiver_node"`
	Revision     uint64 `json:"revision"`
	PrevDigest   string `json:"prev_digest"`
	DefaultState State  `json:"default_state"`
	Rules        []Rule `json:"rules"`
	IssuedAt     string `json:"issued_at"`
	KeyID        string `json:"key_id"`
	Sig          string `json:"sig,omitempty"`
}

type Rule struct {
	Operation        string `json:"operation"`
	MessageKind      string `json:"message_kind"`
	RepresentedAgent string `json:"represented_agent"`
	DestinationAgent string `json:"destination_agent"`
	State            State  `json:"state"`
}

func validPrivate(priv ed25519.PrivateKey) bool {
	return len(priv) == ed25519.PrivateKeySize && bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed()))
}

func (c *Change) validate() error {
	if c == nil || c.V != 1 || c.Type != ChangeType || !identity.ValidNodeID(c.ReceiverNode) || !keyRE.MatchString(c.KeyID) ||
		c.Revision == 0 || c.Revision >= 1<<53 || !digestRe.MatchString(c.PrevDigest) || (c.Revision == 1) != (c.PrevDigest == GenesisDigest) {
		return ErrInvalid
	}
	if c.Domain == "" || len(c.Domain) > 128 || !utf8.ValidString(c.Domain) ||
		strings.IndexFunc(c.Domain, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return ErrInvalid
	}
	at, err := ids.Parse(c.IssuedAt)
	if err != nil || at.IsZero() || ids.Format(at) != c.IssuedAt {
		return ErrInvalid
	}
	if _, err := newSelector(c); err != nil {
		return err
	}
	return nil
}

func (c Change) unsigned() ([]byte, error) {
	c.Sig = ""
	return jcs.Marshal(c)
}

// Sign replaces Sig only after validating the complete signed document.
func Sign(c *Change, priv ed25519.PrivateKey) ([]byte, error) {
	if !validPrivate(priv) || c.validate() != nil || identity.Fingerprint(priv.Public().(ed25519.PublicKey)) != c.KeyID {
		return nil, ErrInvalid
	}
	body, err := c.unsigned()
	if err != nil {
		return nil, ErrInvalid
	}
	signed := *c
	signed.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	raw, err := jcs.Marshal(signed)
	if err != nil || len(raw) > MaxChangeBytes {
		return nil, ErrInvalid
	}
	c.Sig = signed.Sig
	return raw, nil
}

func exactFields(value any, fields ...string) bool {
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != len(fields) {
		return false
	}
	for _, field := range fields {
		if obj[field] == nil {
			return false
		}
	}
	return true
}

// Check all signed members before encoding/json can match names ignoring case
// or turn null into a zero value. Decode rejects duplicates at every depth.
func changeMembers(value any) bool {
	if !exactFields(value, "v", "type", "domain", "receiver_node", "revision", "prev_digest",
		"default_state", "rules", "issued_at", "key_id", "sig") {
		return false
	}
	rules, ok := value.(map[string]any)["rules"].([]any)
	if !ok {
		return false
	}
	for _, rule := range rules {
		if !exactFields(rule, "operation", "message_kind", "represented_agent", "destination_agent", "state") {
			return false
		}
	}
	return true
}

func canonicalObject(raw []byte, dst any) bool {
	value, err := jcs.Decode(raw)
	if err != nil {
		return false
	}
	if _, change := dst.(*Change); change && !changeMembers(value) {
		return false
	}
	if json.Unmarshal(raw, dst) != nil {
		return false
	}
	encoded, err := jcs.Marshal(dst)
	return err == nil && bytes.Equal(raw, encoded)
}

func signature(s string) []byte {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(b) != s {
		return nil
	}
	return b
}

// Parse checks canonical form and structure without authenticating the signer.
func Parse(raw []byte) (*Change, error) {
	var c Change
	if len(raw) > MaxChangeBytes || !canonicalObject(raw, &c) || c.validate() != nil || signature(c.Sig) == nil {
		return nil, ErrInvalid
	}
	return &c, nil
}

func Verify(raw []byte, pub ed25519.PublicKey) (*Change, error) {
	c, err := Parse(raw)
	if err != nil || len(pub) != ed25519.PublicKeySize || identity.Fingerprint(pub) != c.KeyID {
		return nil, ErrInvalid
	}
	body, err := c.unsigned()
	if err != nil || !ed25519.Verify(pub, body, signature(c.Sig)) {
		return nil, ErrInvalid
	}
	return c, nil
}

// Digest identifies the unsigned JCS body.
func (c *Change) Digest() (string, error) {
	if c.validate() != nil {
		return "", ErrInvalid
	}
	body, err := c.unsigned()
	if err != nil || len(body)+len(`,"sig":""`)+base64.StdEncoding.EncodedLen(ed25519.SignatureSize) > MaxChangeBytes {
		return "", ErrInvalid
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(body)), nil
}

// CheckExpectedPredecessor classifies a verified candidate against the current
// protected head without mutating storage. A lower revision or a successor
// whose prev_digest does not name the current head is a stale predecessor
// (ErrStaleRevision); the same revision with different content is a conflicting
// fork (ErrConflict). An exact retry of the current head is accepted.
func CheckExpectedPredecessor(current, candidate *Change) error {
	curDigest, err := current.Digest()
	if err != nil {
		return ErrInvalid
	}
	candDigest, err := candidate.Digest()
	if err != nil {
		return ErrInvalid
	}
	switch {
	case candidate.Revision < current.Revision:
		return ErrStaleRevision
	case candidate.Revision == current.Revision:
		if candDigest != curDigest {
			return ErrConflict
		}
		return nil
	default:
		if candidate.PrevDigest != curDigest {
			return ErrStaleRevision
		}
		return nil
	}
}

// IsDowngradeOnly reports whether next weakens prev on every effective
// transition and changes at least one tuple or the default. Any upgrade,
// fail-closed change or no-op is refused.
func IsDowngradeOnly(prev, next *Change) bool {
	if prev == nil || next == nil {
		return false
	}
	transitions := Transitions(prev, next)
	if len(transitions) == 0 {
		return false
	}
	for _, tr := range transitions {
		if !tr.Downgrade {
			return false
		}
	}
	return true
}

// CheckSuccessor requires independently verified changes.
func CheckSuccessor(prev, next *Change) error {
	digest, err := prev.Digest()
	if err != nil || next.validate() != nil || prev.Domain != next.Domain ||
		prev.ReceiverNode != next.ReceiverNode || prev.KeyID != next.KeyID ||
		next.Revision != prev.Revision+1 || next.PrevDigest != digest {
		return ErrSuccessor
	}
	return nil
}
