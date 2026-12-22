package daemon

import (
	"errors"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Keep only the immutable startup snapshot. The daemon never applies changes.
func loadProtection(dataDir string, cfg *config.Config, keys *identity.Keys) (*delegationprotection.Selector, error) {
	if !cfg.ProtectionEnabled {
		return nil, nil
	}
	s, err := delegationprotection.OpenStore(filepath.Join(dataDir, "state", "protection"), filepath.Join(dataDir, "protected", "protection.head"), keys.Sign)
	if err != nil {
		return nil, err
	}
	change, selector, err := s.Current()
	if err = errors.Join(err, s.Close()); err != nil {
		return nil, err
	}
	if !identity.ValidNodeID(change.ReceiverNode) || change.ReceiverNode != cfg.NodeID {
		return nil, errors.New("invalid protection receiver for this node")
	}
	return selector, nil
}

func inboundPath(path string) delegationpath.Path {
	switch path {
	case pathPushedByPeer:
		return delegationpath.SyncRequest
	case pathPull:
		return delegationpath.SyncResponse
	case pathHub:
		return delegationpath.RelayRetrieval
	default:
		return ""
	}
}

func (n *Node) protectionReason(e *envelope.Envelope, p delegationpath.Path) string {
	if n.protection == nil {
		return ""
	}
	var op string
	switch e.Kind {
	case envelope.KindText:
		op = "send.text"
	case envelope.KindTask:
		op = "send.task"
	case envelope.KindReply:
		op = "send.reply"
	default:
		return ""
	}
	kind := string(e.Kind)
	d, err := delegationpath.Evaluate(delegationpath.Request{
		Path: p, Selector: n.protection, ProtectedKind: false, OuterKind: kind, Operation: op, MessageKind: kind,
		RepresentedAgent: e.FromAgent, DestinationAgent: e.ToAgent, WildcardDestination: e.To == "*",
		// Evaluate treats this as informational. Even a valid signature cannot
		// replace protection. Ordinary signature verification still follows.
		SignatureVerified: true,
	})
	if errors.Is(err, delegationpath.ErrProtectedRequired) {
		return "protected_required"
	}
	if err != nil {
		return "protection_invalid"
	}
	switch d.Action {
	case delegationpath.Ordinary:
		return ""
	case delegationpath.Observe:
		n.log.Info("protected observation", "path", p, "msg_id", e.MsgID, "kind", kind, "state", d.State, "operation", op, "represented_agent", e.FromAgent, "destination_agent", e.ToAgent)
		return ""
	default:
		return "protection_invalid"
	}
}
