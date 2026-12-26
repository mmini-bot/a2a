package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

// prepareDelegationInbound authenticates one protected inbound document using
// the node's pinned policy and protection snapshot. It performs no durable
// admission and does not consult the network.
func (n inboundOperation) prepareDelegationInbound(in delegationreceiver.Inbound) (*delegationreceiver.Prepared, error) {
	if n.Node == nil || n.cfg == nil || !n.cfg.DelegationReceiverEnabled || n.delegationPolicy == nil || n.selector == nil {
		return nil, ErrDelegationReceiverUnavailable
	}
	key, err := n.cfg.PolicyPublicKey()
	if err != nil {
		return nil, err
	}
	raw, err := jcs.Marshal(n.delegationPolicy)
	if err != nil {
		return nil, err
	}
	in.NodeID = n.cfg.NodeID
	in.Selector = n.selector
	in.PolicyRaw = raw
	in.PolicyKey = key
	return delegationreceiver.PrepareInbound(in)
}

// verifyProtectedEnvelopeSignature authenticates the outer protected envelope
// against the local roster and keys using the same principal rules as ordinary
// inbound envelopes.
func (n *Node) verifyProtectedEnvelopeSignature(e *envelope.Envelope, raw []byte) error {
	host, err := n.signKey(e.From)
	if err != nil {
		return errors.New("unknown_sender")
	}
	var key ed25519.PublicKey
	if e.KeyID == identity.Fingerprint(host) {
		if h, human := n.rosterHuman(e.FromAgent); human {
			if h.SignKey != "" {
				return errors.New("host_key_not_sufficient_for_human")
			}
			if rn, found := n.rosterNode(e.From); found && rn.HasAgent(h.ID) {
				if _, pinned := rn.AgentKey(h.ID); pinned {
					return errors.New("ambiguous_principal")
				}
			}
		} else if !isHostIdentity(e.FromAgent) {
			rn, found := n.rosterNode(e.From)
			if !found {
				return errors.New("unknown_sender")
			}
			if !rn.HasAgent(e.FromAgent) {
				return errors.New("unknown_agent")
			}
			if _, pinned := rn.AgentKey(e.FromAgent); pinned {
				return errors.New("host_key_not_sufficient_for_agent")
			}
		}
		key = host
	} else if h, human := n.rosterHuman(e.FromAgent); human {
		if h.SignKey == "" {
			return errors.New("human_key_not_enrolled")
		}
		pub, err := roster.ParseHumanSignKey(h.SignKey)
		if err != nil {
			return errors.New("human_key_unreadable")
		}
		if e.KeyID != identity.Fingerprint(pub) {
			return errors.New("unknown_key_id")
		}
		key = pub
	} else {
		if isHostIdentity(e.FromAgent) {
			return errors.New("unknown_key_id")
		}
		rn, found := n.rosterNode(e.From)
		if !found {
			return errors.New("unknown_sender")
		}
		if !rn.HasAgent(e.FromAgent) {
			return errors.New("unknown_agent")
		}
		pinned, has := rn.AgentKey(e.FromAgent)
		if !has || pinned == "" {
			return errors.New("agent_key_not_in_roster")
		}
		pub, err := identity.ParseSignKey(pinned)
		if err != nil {
			return errors.New("agent_key_unreadable")
		}
		if e.KeyID != identity.Fingerprint(pub) {
			return errors.New("unknown_key_id")
		}
		key = pub
	}
	if err := envelope.VerifySignature(raw, key); err != nil {
		return errors.New("bad_signature")
	}
	return nil
}

// delegationEnvelopeDigest validates that raw is the complete protected outer
// envelope for this prepared request and returns its Section 3.2 digest.
func delegationEnvelopeDigest(raw []byte, in delegationreceiver.Inbound) (string, error) {
	if err := envelope.ValidateProtectedOuter(raw); err != nil {
		return "", err
	}
	e, err := envelope.Parse(raw)
	if err != nil {
		return "", err
	}
	env := in.Envelope
	if e.MsgID != env.MsgID || e.From != env.From || e.FromAgent != env.FromAgent ||
		e.To != env.To || e.ToAgent != env.ToAgent || e.IdempotencyKey != env.IdempotencyKey ||
		e.CreatedAt != env.CreatedAt || e.Deadline != env.Deadline || e.RosterSeq != env.RosterSeq ||
		!sameOptional(env.InReplyTo, e.InReplyTo) || !sameOptional(env.CorrelationID, e.CorrelationID) {
		return "", errors.New("outer envelope does not match protected binding")
	}
	if e.PayloadHash != envelope.PayloadHash(in.Plaintext) {
		return "", errors.New("outer payload hash does not match protected plaintext")
	}
	doc, err := jcs.Decode(raw)
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Encode(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func sameOptional(want *string, got string) bool {
	if want == nil {
		return got == ""
	}
	return *want == got
}

// protectedEnvelopeBinding copies the authenticated outer transport fields into
// the binding shape checked by protected payload verification.
func protectedEnvelopeBinding(e *envelope.Envelope) delegationpayload.EnvelopeBinding {
	if e == nil {
		return delegationpayload.EnvelopeBinding{}
	}
	b := delegationpayload.EnvelopeBinding{
		MsgID: e.MsgID, From: e.From, FromAgent: e.FromAgent, To: e.To, ToAgent: e.ToAgent,
		IdempotencyKey: e.IdempotencyKey, CreatedAt: e.CreatedAt, Deadline: e.Deadline,
		RosterSeq: e.RosterSeq,
	}
	if e.InReplyTo != "" {
		v := e.InReplyTo
		b.InReplyTo = &v
	}
	if e.CorrelationID != "" {
		v := e.CorrelationID
		b.CorrelationID = &v
	}
	return b
}

// protectedInboundForEnvelope builds the receiver input for one protected
// envelope whose plaintext has already been opened. Admission still
// authenticates the outer signature and payload bindings.
func protectedInboundForEnvelope(e *envelope.Envelope, p delegationpath.Path, plaintext []byte) delegationreceiver.Inbound {
	in := delegationreceiver.Inbound{Path: p, Plaintext: plaintext, Envelope: protectedEnvelopeBinding(e)}
	if e != nil {
		in.OuterKind = string(e.Kind)
	}
	return in
}

// admitProtectedEnvelope is the Node entry for one protected envelope whose
// payload plaintext was opened by a transport-specific caller. It builds the
// receiver binding from the parsed outer envelope and delegates to the
// normal protected admission sequence; callers must not treat the returned
// receipt as delivery.
func (n inboundOperation) admitProtectedEnvelope(ctx context.Context, rawEnvelope []byte, p delegationpath.Path, plaintext []byte,
	trusted delegationclock.TrustedTime, online, localRevoked bool, revokedKIDs, disabledAgents []string) (*ProtectedAdmission, *delegationreceiver.Prepared, error) {
	if ctx == nil || n.Node == nil || n.cfg == nil || !n.cfg.DelegationReceiverEnabled || n.delegationChallenges == nil ||
		n.delegationAdmission == nil || n.delegationAvailability == nil {
		return nil, nil, ErrDelegationReceiverUnavailable
	}
	if trusted.Now.IsZero() {
		return nil, nil, errors.New("missing trusted time")
	}
	e, err := envelope.Parse(rawEnvelope)
	if err != nil {
		return nil, nil, err
	}
	if e.Kind != envelope.KindProtected {
		return nil, nil, errors.New("not a protected envelope")
	}
	return n.admitDelegationInbound(ctx, protectedInboundForEnvelope(e, p, plaintext), rawEnvelope, trusted, online, localRevoked, revokedKIDs, disabledAgents)
}

// admitProtectedInbound opens a sealed protected envelope, verifies its outer
// signature and payload binding, then admits it.
func (n inboundOperation) admitProtectedInbound(ctx context.Context, e *envelope.Envelope, raw []byte, path delegationpath.Path,
	trusted delegationclock.TrustedTime, online, localRevoked bool, revokedKIDs, disabledAgents []string) (*ProtectedAdmission, error) {
	if n.Node == nil || e == nil || !envelope.IsProtectedKind(e.Kind) {
		return nil, errors.New("not a protected envelope")
	}
	if err := n.verifyProtectedEnvelopeSignature(e, raw); err != nil {
		return nil, err
	}
	if e.Payload == nil {
		return nil, errors.New("missing payload")
	}
	key, _, ok := n.encryptionKey(e.Payload.RcptKey)
	if !ok {
		return nil, errors.New("payload key unavailable")
	}
	plain, err := envelope.Open(e.Payload, key)
	if err != nil {
		return nil, err
	}
	if envelope.PayloadHash(plain) != e.PayloadHash || len(plain) > envelope.MaxInlinePayload {
		return nil, errors.New("payload binding mismatch")
	}
	admitted, _, err := n.admitProtectedEnvelope(ctx, raw, path, plain, trusted, online, localRevoked, revokedKIDs, disabledAgents)
	return admitted, err
}

// admitDelegationInbound prepares, obtains freshness, then commits one protected
// inbound request. It does not deliver or dispatch the message.
func (n inboundOperation) admitDelegationInbound(ctx context.Context, in delegationreceiver.Inbound, rawEnvelope []byte,
	trusted delegationclock.TrustedTime, online, localRevoked bool, revokedKIDs, disabledAgents []string) (*ProtectedAdmission, *delegationreceiver.Prepared, error) {
	if ctx == nil || n.Node == nil || n.cfg == nil || !n.cfg.DelegationReceiverEnabled ||
		n.delegationChallenges == nil || n.delegationAdmission == nil || n.delegationAvailability == nil {
		return nil, nil, ErrDelegationReceiverUnavailable
	}
	if trusted.Now.IsZero() {
		return nil, nil, errors.New("missing trusted time")
	}
	outer, err := envelope.Parse(rawEnvelope)
	if err != nil {
		return nil, nil, err
	}
	if err := n.verifyProtectedEnvelopeSignature(outer, rawEnvelope); err != nil {
		return nil, nil, err
	}
	if err := envelope.ValidateProtectedOuter(rawEnvelope); err != nil {
		return nil, nil, err
	}
	in.Trusted = trusted
	ready, err := n.prepareDelegationInbound(in)
	if err != nil {
		return nil, nil, err
	}
	digest, err := delegationEnvelopeDigest(rawEnvelope, in)
	if err != nil {
		return nil, nil, err
	}
	statusKey, err := identity.ParseSignKey(ready.Rule.StatusKey)
	if err != nil {
		return nil, nil, err
	}
	request := delegationreceiver.ExchangeRequest{
		Prepared: ready, Challenges: n.delegationChallenges, Availability: n.delegationAvailability,
		Trusted: trusted, StatusKey: statusKey, Online: online, LocalRevoked: localRevoked,
		RevokedKIDs: revokedKIDs, DisabledAgents: disabledAgents,
	}
	fresh, err := n.acquireDelegationFreshness(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	rechecked, err := n.recheckDelegationTime(trusted)
	if err != nil {
		return nil, nil, err
	}
	admission, err := n.admitDelegationProtectedTrusted(ready, fresh, in.Envelope.From, in.Envelope.MsgID, digest, rechecked)
	if err != nil {
		return nil, nil, err
	}
	return admission, ready, nil
}
