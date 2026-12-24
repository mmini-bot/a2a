package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// prepareDelegationInbound authenticates one protected inbound document using
// the node's pinned policy and protection snapshot. It performs no durable
// admission and does not consult the network.
func (n *Node) prepareDelegationInbound(in delegationreceiver.Inbound) (*delegationreceiver.Prepared, error) {
	if n == nil || n.cfg == nil || !n.cfg.DelegationReceiverEnabled || n.delegationPolicy == nil || n.protection == nil {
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
	in.Selector = n.protection
	in.PolicyRaw = raw
	in.PolicyKey = key
	return delegationreceiver.PrepareInbound(in)
}

// delegationEnvelopeDigest returns the Section 3.2 digest of the complete
// signed outer envelope (JCS including sig).
func delegationEnvelopeDigest(raw []byte) (string, error) {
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

// admitDelegationInbound prepares, obtains freshness, then commits one protected
// inbound request. It does not deliver or dispatch the message.
func (n *Node) admitDelegationInbound(ctx context.Context, in delegationreceiver.Inbound, rawEnvelope []byte,
	trusted delegationclock.TrustedTime, online, localRevoked bool, revokedKIDs, disabledAgents []string) (*ProtectedAdmission, *delegationreceiver.Prepared, error) {
	if ctx == nil || n == nil || n.cfg == nil || !n.cfg.DelegationReceiverEnabled ||
		n.delegationChallenges == nil || n.delegationAdmission == nil || n.delegationAvailability == nil {
		return nil, nil, ErrDelegationReceiverUnavailable
	}
	ready, err := n.prepareDelegationInbound(in)
	if err != nil {
		return nil, nil, err
	}
	if trusted.Now.IsZero() {
		return nil, nil, errors.New("missing trusted time")
	}
	statusKey, err := identity.ParseSignKey(ready.Rule.StatusKey)
	if err != nil {
		return nil, nil, err
	}
	fresh, err := n.acquireDelegationFreshness(ctx, delegationreceiver.ExchangeRequest{
		Prepared: ready, Challenges: n.delegationChallenges, Availability: n.delegationAvailability,
		Trusted: trusted, StatusKey: statusKey, Online: online, LocalRevoked: localRevoked,
		RevokedKIDs: revokedKIDs, DisabledAgents: disabledAgents,
	})
	if err != nil {
		return nil, nil, err
	}
	digest, err := delegationEnvelopeDigest(rawEnvelope)
	if err != nil {
		return nil, nil, err
	}
	admission, err := n.admitDelegationProtected(ready, fresh, in.Envelope.From, in.Envelope.MsgID, digest, trusted.Now.UTC())
	if err != nil {
		return nil, nil, err
	}
	return admission, ready, nil
}
