package daemon

import (
	"github.com/mmini-bot/a2a/internal/delegationreceiver"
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
