package access

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// ExportTicket is the signed reference a holder hands out after a successful
// access.redeem (slice-2 data delivery, option A). It is a capability to pick up
// bytes from the vault, not the bytes themselves, and it deliberately carries no
// content hash: a raw sha256 of a low-entropy secret would be an offline guessing
// oracle in an A2A-stored message. The vault supplies the digest over the
// authenticated pickup channel instead.
type ExportTicket struct {
	ExportID      string    `json:"export_id"`
	RequestID     string    `json:"request_id"`
	GrantID       string    `json:"grant_id"`
	Holder        string    `json:"holder"`
	Requester     Principal `json:"requester"`
	Dataset       string    `json:"dataset"`
	ScopeHash     string    `json:"scope_hash"`
	Size          int64     `json:"size"`
	ContentType   string    `json:"content_type"`
	GrantNotAfter string    `json:"grant_not_after"`
	IssuedAt      string    `json:"issued_at"`
	ExpiresAt     string    `json:"expires_at"`
	Aud           string    `json:"aud"`
	KID           string    `json:"kid"`
	Nonce         string    `json:"nonce"`
	HolderSig     string    `json:"holder_sig"`
}

// Validate checks the shape of an export ticket. Signature verification is a
// separate step (Verify) because it needs the holder's roster key.
func (t ExportTicket) Validate() error {
	if !ValidRequestID(t.ExportID) || !ValidRequestID(t.RequestID) || !ValidRequestID(t.GrantID) {
		return fmt.Errorf("%w: export_id, request_id and grant_id must be UUIDv7", ErrBadExport)
	}
	if t.Holder == "" || t.Requester.Node == "" || t.Dataset == "" || t.ScopeHash == "" {
		return fmt.Errorf("%w: holder, requester, dataset and scope_hash are required", ErrBadExport)
	}
	if t.Size < 0 {
		return fmt.Errorf("%w: negative size", ErrBadExport)
	}
	if t.ContentType == "" {
		return fmt.Errorf("%w: content_type is required", ErrBadExport)
	}
	if t.Aud == "" || t.KID == "" || t.Nonce == "" {
		return fmt.Errorf("%w: aud, kid and nonce are required", ErrBadExport)
	}
	if t.HolderSig == "" {
		return fmt.Errorf("%w: holder_sig is required", ErrBadExport)
	}
	issued, err := time.Parse(time.RFC3339Nano, t.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: issued_at: %v", ErrBadExport, err)
	}
	expires, err := time.Parse(time.RFC3339Nano, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: expires_at: %v", ErrBadExport, err)
	}
	grantEnd, err := time.Parse(time.RFC3339Nano, t.GrantNotAfter)
	if err != nil {
		return fmt.Errorf("%w: grant_not_after: %v", ErrBadExport, err)
	}
	if !expires.After(issued) {
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrBadExport)
	}
	if expires.After(grantEnd) {
		return fmt.Errorf("%w: expires_at must not be after grant_not_after", ErrBadExport)
	}
	return nil
}

// SigningBytes returns the canonical bytes the holder signature covers: the
// ticket with holder_sig empty, encoded as RFC 8785.
func (t ExportTicket) SigningBytes() ([]byte, error) {
	t.HolderSig = ""
	raw, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	return jcs.Encode(x)
}

// Sign sets holder_sig over the canonical ticket using the holder's node key.
func (t *ExportTicket) Sign(sk ed25519.PrivateKey) error {
	c, err := t.SigningBytes()
	if err != nil {
		return err
	}
	t.HolderSig = base64.StdEncoding.EncodeToString(ed25519.Sign(sk, c))
	return nil
}

// Verify checks holder_sig against the holder's public key.
func (t ExportTicket) Verify(pk ed25519.PublicKey) bool {
	c, err := t.SigningBytes()
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(t.HolderSig)
	if err != nil {
		return false
	}
	return ed25519.Verify(pk, c, sig)
}

// ErrBadExport is the base error for malformed export tickets.
var ErrBadExport = errors.New("access: export ticket is incomplete or inconsistent")
