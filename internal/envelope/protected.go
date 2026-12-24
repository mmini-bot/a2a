package envelope

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/ids"
)

// ErrProtectedNotEnabled is the refusal for protected traffic on ordinary paths.
var ErrProtectedNotEnabled = errors.New("protected_not_enabled")

// ValidateProtectedOuter checks only the structure of a received protected
// envelope. It does not authenticate the sender, open the payload or admit it.
func ValidateProtectedOuter(raw []byte) error {
	e, err := Parse(raw)
	if err != nil {
		return err
	}
	if e.V != Version || e.Kind != KindProtected {
		return errors.New("expected a version 1 delegation.protected envelope")
	}
	// Parse already requires non-empty from and to.
	if e.FromAgent == "" || e.ToAgent == "" {
		return errors.New("protected envelope requires from_agent and to_agent")
	}

	// Parse has enforced exact, unique member names. Read presence from the
	// original document since re-marshalling would drop empty and null values.
	var members struct {
		Delegation  json.RawMessage `json:"delegation"`
		PayloadRefs json.RawMessage `json:"payload_refs"`
		InReplyTo   json.RawMessage `json:"in_reply_to"`
	}
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	if members.Delegation != nil || members.PayloadRefs != nil {
		return errors.New("protected envelope must omit delegation and payload_refs")
	}
	p := e.Payload
	if p == nil || p.Enc != EncScheme || p.RcptKey == "" {
		return errors.New("protected envelope requires an encrypted payload with rcpt_key")
	}
	if p.Size <= 0 || p.Size > MaxInlinePayload {
		return errors.New("protected payload size outside inline limit")
	}
	if p.ContentType != "application/vnd.a2a.delegation.v1+json" {
		return errors.New("invalid protected payload content_type")
	}
	if err := ids.ValidateUUIDv7(e.MsgID); err != nil {
		return err
	}
	if ids.ValidateUUIDv7(e.IdempotencyKey) != nil {
		return errors.New("idempotency_key must be a UUIDv7")
	}
	if members.InReplyTo != nil && ids.ValidateUUIDv7(e.InReplyTo) != nil {
		return errors.New("in_reply_to must be a UUIDv7")
	}
	if _, err := ids.Parse(e.CreatedAt); err != nil {
		return fmt.Errorf("created_at: %w", err)
	}
	if _, err := ids.Parse(e.Deadline); err != nil {
		return fmt.Errorf("deadline: %w", err)
	}
	if e.KeyID == "" || e.Sig == "" {
		return errors.New("protected envelope requires key_id and sig")
	}
	return nil
}

// VerifySignature verifies an envelope signature over its canonical bytes
// without applying ordinary-kind restrictions. The caller must authenticate
// the public key and check the protected outer structure first.
func VerifySignature(raw []byte, pub ed25519.PublicKey) error {
	e, err := Parse(raw)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid verification key")
	}
	sig, err := base64.StdEncoding.DecodeString(e.Sig)
	if err != nil {
		return errors.New("bad signature encoding")
	}
	canonical, err := CanonicalRaw(raw)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return errors.New("signature does not verify")
	}
	return nil
}
