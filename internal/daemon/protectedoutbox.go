package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationsender"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/store"
)

// errProtectedOutbox marks a refusal to queue a protected envelope. Callers
// must treat it as terminal for the supplied prepared document: no row is
// written, an existing row is left unchanged, and no ordinary fallback is
// attempted.
var errProtectedOutbox = errors.New("protected outbox")

func protectedEnvelopeDigest(raw []byte) (string, error) {
	doc, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(doc)), nil
}

// enqueueProtectedOutbox durably records one prepared protected envelope in the
// sender outbox. It preserves the prepared envelope bytes exactly, never
// converts the operation to an ordinary kind, and never produces a second row
// for the same logical operation.
//
// Only direct synchronization may offer this row after qualifying the peer.
func (n *Node) enqueueProtectedOutbox(p *delegationsender.Prepared) (*store.OutRecord, bool, error) {
	if n == nil || n.st == nil || n.cfg == nil {
		return nil, false, fmt.Errorf("%w: node is unavailable", errProtectedOutbox)
	}
	if p == nil || p.Action == nil || p.Credential == nil || p.Proof == nil || len(p.Envelope) == 0 {
		return nil, false, fmt.Errorf("%w: incomplete prepared protected envelope", errProtectedOutbox)
	}
	if err := envelope.ValidateProtectedOuter(p.Envelope); err != nil {
		return nil, false, fmt.Errorf("%w: outer envelope: %v", errProtectedOutbox, err)
	}
	e, err := envelope.Parse(p.Envelope)
	if err != nil {
		return nil, false, fmt.Errorf("%w: outer envelope: %v", errProtectedOutbox, err)
	}
	if e.Kind != envelope.KindProtected || !envelope.IsProtectedKind(e.Kind) {
		return nil, false, fmt.Errorf("%w: envelope is not protected", errProtectedOutbox)
	}
	digest, err := protectedEnvelopeDigest(p.Envelope)
	if err != nil {
		return nil, false, fmt.Errorf("%w: envelope digest: %v", errProtectedOutbox, err)
	}
	if digest != p.EnvelopeDigest {
		return nil, false, fmt.Errorf("%w: envelope digest mismatch", errProtectedOutbox)
	}

	a, c := p.Action, p.Credential
	if e.From != n.cfg.NodeID || e.From != c.SubjectNode ||
		e.FromAgent != c.RepresentedAgent || e.To != c.AudienceNode || e.To != c.DestinationNode ||
		e.ToAgent != c.DestinationAgent || e.MsgID != p.MsgID || e.IdempotencyKey != c.RequestID ||
		e.IdempotencyKey != a.RequestID || a.SubjectNode != e.From || a.SubjectAgent != c.SubjectAgent ||
		a.RepresentedAgent != e.FromAgent || a.AudienceNode != e.To || a.DestinationNode != e.To ||
		a.DestinationAgent != e.ToAgent || a.RequestID != e.IdempotencyKey || a.IdempotencyKey != e.IdempotencyKey {
		return nil, false, fmt.Errorf("%w: prepared binding does not match the outer envelope", errProtectedOutbox)
	}
	actionDigest, err := a.Digest()
	if err != nil || actionDigest != p.ActionDigest {
		return nil, false, fmt.Errorf("%w: action digest mismatch", errProtectedOutbox)
	}
	if p.Proof.RequestID != e.IdempotencyKey || p.Proof.IdempotencyKey != e.IdempotencyKey ||
		p.Proof.MsgID != e.MsgID || p.Proof.ProofID != p.ProofID ||
		p.Proof.ActionDigest != p.ActionDigest || p.Proof.CredentialDigest != p.CredentialDigest ||
		p.Proof.SubjectNode != e.From || p.Proof.SubjectAgent != c.SubjectAgent ||
		p.Proof.RepresentedAgent != e.FromAgent || p.Proof.AudienceNode != e.To ||
		p.Proof.CreatedAt != e.CreatedAt || p.Proof.Deadline != e.Deadline {
		return nil, false, fmt.Errorf("%w: proof binding does not match the outer envelope", errProtectedOutbox)
	}
	if e.Payload == nil || e.PayloadHash != envelope.PayloadHash(p.Plaintext) {
		return nil, false, fmt.Errorf("%w: protected payload binding mismatch", errProtectedOutbox)
	}
	created, err := ids.Parse(e.CreatedAt)
	if err != nil || ids.Format(created) != e.CreatedAt {
		return nil, false, fmt.Errorf("%w: noncanonical created_at", errProtectedOutbox)
	}
	deadline, err := ids.Parse(e.Deadline)
	if err != nil || ids.Format(deadline) != e.Deadline {
		return nil, false, fmt.Errorf("%w: noncanonical deadline", errProtectedOutbox)
	}
	if e.To == n.cfg.NodeID {
		return nil, false, fmt.Errorf("%w: protected envelope is addressed to this node", errProtectedOutbox)
	}
	if _, ok := n.rosterNode(e.To); !ok {
		return nil, false, fmt.Errorf("%w: protected destination is not in the roster", errProtectedOutbox)
	}

	// Derive the durable capability tuple from the hash-bound plaintext.
	// The sender cannot open the receiver's ciphertext after restart.
	payload, err := delegationpayload.ParseProtected(p.Plaintext)
	if err != nil || delegationpayload.CheckEnvelope(payload, protectedEnvelopeBinding(e)) != nil ||
		payload.Proof.ActionDigest != p.ActionDigest || payload.Proof.CredentialDigest != p.CredentialDigest ||
		payload.Proof.ProofID != p.ProofID {
		return nil, false, fmt.Errorf("%w: protected authorization binding mismatch", errProtectedOutbox)
	}
	c = payload.Credential
	expiry, err := ids.Parse(c.NotAfter)
	if err != nil || deadline.After(expiry) {
		return nil, false, fmt.Errorf("%w: credential expiry", errProtectedOutbox)
	}
	o := &store.OutRecord{
		Protected: &store.ProtectedBinding{
			Domain: c.Domain, RuleID: c.RuleID, Issuer: c.Issuer, SubjectAgent: c.SubjectAgent,
			Operation: c.Operation, MessageKind: c.MessageKind, RosterDigest: c.RosterDigest,
			PolicySeq: c.PolicySeq, PolicyDigest: c.PolicyDigest, EnvelopeDigest: digest,
			ActionDigest: p.ActionDigest, CredentialDigest: p.CredentialDigest,
			CredentialID: c.ID, ProofID: p.ProofID, CredentialExpiry: expiry,
			CredentialRaw: bytes.Clone(p.CredentialRaw),
		},
		MsgID: e.MsgID, Peer: e.To, Kind: envelope.KindProtected,
		FromAgent: e.FromAgent, ToAgent: e.ToAgent, CorrelationID: e.CorrelationID,
		IdempotencyKey: e.IdempotencyKey, PayloadHash: e.PayloadHash,
		ContentType: e.Payload.ContentType, ContentTypeKnown: true,
		CreatedAt: e.CreatedAt, Deadline: wallClock(deadline),
		RequirePath: true, Envelope: bytes.Clone(p.Envelope),
	}
	o.SetState(envelope.Queued, "protected send queued for direct synchronization")

	if existing, ok := n.st.FindOutByIdem(e.IdempotencyKey); ok {
		if err := sameProtectedRow(existing, o); err != nil {
			return nil, false, err
		}
		return existing, true, nil
	}
	if existing, ok := n.st.GetOut(e.MsgID); ok {
		if err := sameProtectedRow(existing, o); err != nil {
			return nil, false, err
		}
		return existing, true, nil
	}

	if err := n.st.PutOutDurable(o); err != nil {
		if errors.Is(err, store.ErrNotDurable) {
			for i := 0; i < 3; i++ {
				if serr := n.st.SyncOut(e.MsgID); serr == nil {
					err = nil
					break
				}
				time.Sleep(time.Millisecond)
			}
		}
		if err != nil {
			if stored, ok := n.st.GetOut(e.MsgID); ok {
				if sameErr := sameProtectedRow(stored, o); sameErr == nil {
					return stored, true, nil
				}
			}
			if existing, ok := n.st.FindOutByIdem(e.IdempotencyKey); ok {
				if sameErr := sameProtectedRow(existing, o); sameErr == nil {
					return existing, true, nil
				}
			}
			return nil, false, fmt.Errorf("%w: outbox commit failed: %v", errProtectedOutbox, err)
		}
	}
	stored, ok := n.st.GetOut(e.MsgID)
	if !ok {
		return nil, false, fmt.Errorf("%w: outbox row missing after commit", errProtectedOutbox)
	}
	n.wakePeer(e.To)
	return stored, false, nil
}

// sameProtectedRow accepts only an exact protected retry of want. Any ordinary
// row, different binding, or different signed envelope is a conflict: the
// original row is not overwritten and no second row is created.
func sameProtectedRow(have, want *store.OutRecord) error {
	if have == nil || want == nil || have.Kind != envelope.KindProtected || have.IsReceipt ||
		have.MsgID != want.MsgID || have.Peer != want.Peer ||
		have.FromAgent != want.FromAgent || have.ToAgent != want.ToAgent ||
		have.CorrelationID != want.CorrelationID || have.IdempotencyKey != want.IdempotencyKey ||
		have.PayloadHash != want.PayloadHash || have.CreatedAt != want.CreatedAt ||
		!have.Deadline.Equal(want.Deadline) {
		return fmt.Errorf("%w: idempotency key or message identifier conflict", errProtectedOutbox)
	}
	haveDigest, err := protectedEnvelopeDigest(have.Envelope)
	if err != nil {
		return fmt.Errorf("%w: stored envelope: %v", errProtectedOutbox, err)
	}
	wantDigest, err := protectedEnvelopeDigest(want.Envelope)
	if err != nil {
		return fmt.Errorf("%w: prepared envelope: %v", errProtectedOutbox, err)
	}
	if haveDigest != wantDigest {
		return fmt.Errorf("%w: signed envelope conflict", errProtectedOutbox)
	}
	return nil
}
