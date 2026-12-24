package delegationpayload

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	ProtectedType        = "delegation.protected"
	MaxProtectedBytes    = 32 << 10
	MaxDataBytes         = 8192
	MaxCredentialBytes   = 8 << 10
	MaxAuthMetadataBytes = 16 << 10
)

// Protected retains the received subdocuments. Treat parsed results as immutable.
type Protected struct {
	Action                             *delegationexchange.Action
	Credential                         *credential.CredentialV2
	Proof                              *Proof
	Data                               []byte
	ActionRaw, CredentialRaw, ProofRaw json.RawMessage
}

// ParseProtected checks structure and bindings without authenticating either signer.
func ParseProtected(raw []byte) (*Protected, error) {
	if len(raw) > MaxProtectedBytes {
		return nil, ErrInvalid
	}
	// Check duplicates and Unicode before extracting original subdocument bytes.
	// Canonicalizing first would hide oversized nested documents.
	if _, err := jcs.Decode(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 6 {
		return nil, ErrInvalid
	}
	var kind, data string
	if string(fields["v"]) != "1" || len(fields["data"]) == 0 || string(fields["data"]) == "null" || json.Unmarshal(fields["type"], &kind) != nil || kind != ProtectedType || json.Unmarshal(fields["data"], &data) != nil {
		return nil, ErrInvalid
	}
	b, ok := decode64(data)
	if !ok || len(b) == 0 || len(b) > MaxDataBytes || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, fmt.Errorf("%w: data", ErrInvalid)
	}
	if len(fields["action"])+len(fields["credential"])+len(fields["proof"]) > MaxAuthMetadataBytes {
		return nil, fmt.Errorf("%w: authorization metadata size", ErrInvalid)
	}
	if len(fields["credential"]) > MaxCredentialBytes || len(fields["proof"]) > MaxProofBytes {
		return nil, fmt.Errorf("%w: authorization document size", ErrInvalid)
	}
	p := &Protected{Data: b, ActionRaw: fields["action"], CredentialRaw: fields["credential"], ProofRaw: fields["proof"]}
	var err error
	if p.Action, err = delegationexchange.ParseAction(p.ActionRaw); err != nil {
		return nil, fmt.Errorf("%w: action: %w", ErrInvalid, err)
	}
	if p.Credential, err = credential.ParseV2(p.CredentialRaw); err != nil {
		return nil, fmt.Errorf("%w: credential: %w", ErrInvalid, err)
	}
	if p.Proof, err = ParseProof(p.ProofRaw); err != nil {
		return nil, err
	}
	if err = p.checkBindings(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Protected) checkBindings() error {
	a, c, q := p.Action, p.Credential, p.Proof
	if a.PayloadDigest != digest(p.Data) {
		return fmt.Errorf("%w: payload digest", ErrBinding)
	}
	ad, err := a.Digest()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	// The credential digest includes the issuer signature.
	signed, err := jcs.Transform(p.CredentialRaw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if q.CredentialDigest != digest(signed) || q.ActionDigest != ad || c.ActionDigest != ad {
		return fmt.Errorf("%w: document digest", ErrBinding)
	}
	if q.CallerKID != c.CallerKID ||
		q.Domain != c.Domain || a.Domain != c.Domain ||
		q.SubjectNode != c.SubjectNode || a.SubjectNode != c.SubjectNode ||
		q.SubjectAgent != c.SubjectAgent || a.SubjectAgent != c.SubjectAgent ||
		q.RepresentedAgent != c.RepresentedAgent || a.RepresentedAgent != c.RepresentedAgent ||
		q.AudienceNode != c.AudienceNode || a.AudienceNode != c.AudienceNode ||
		a.DestinationNode != c.DestinationNode || a.DestinationAgent != c.DestinationAgent ||
		a.RequestID != c.RequestID || q.RequestID != c.RequestID || a.IdempotencyKey != q.IdempotencyKey ||
		a.Operation != c.Operation || a.MessageKind != c.MessageKind {
		return ErrBinding
	}
	return nil
}

// VerifyProtected authenticates both signatures with previously resolved keys.
func VerifyProtected(raw []byte, callerPub, issuerPub ed25519.PublicKey) (*Protected, error) {
	p, err := ParseProtected(raw)
	if err != nil {
		return nil, err
	}
	if _, err = credential.VerifyV2(p.CredentialRaw, issuerPub); err != nil {
		return nil, fmt.Errorf("%w: issuer: %w", ErrSignature, err)
	}
	if _, err = VerifyProof(p.ProofRaw, callerPub); err != nil {
		return nil, err
	}
	return p, nil
}
