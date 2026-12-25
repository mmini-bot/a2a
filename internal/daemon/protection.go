package daemon

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Keep only the immutable startup snapshot. Runtime protection changes require
// a restart after applying an audited change on disk.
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

// applyProtectionChange validates and applies an authorized signed protection
// change to disk while durably recording its administrative audit events. It
// fails closed when protection is disabled or admin audit storage is
// unavailable, and never mutates a running Node's immutable startup snapshot.
func applyProtectionChange(dataDir string, cfg *config.Config, keys *identity.Keys, raw []byte, reason string) (*delegationprotection.AuditedApplyResult, error) {
	if cfg == nil || !cfg.ProtectionEnabled {
		return nil, errors.New("protection is disabled")
	}
	if keys == nil || len(keys.Sign) != ed25519.PrivateKeySize {
		return nil, errors.New("missing node signing key")
	}
	change, err := delegationprotection.Verify(raw, keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if !identity.ValidNodeID(change.ReceiverNode) || change.ReceiverNode != cfg.NodeID {
		return nil, errors.New("invalid protection receiver for this node")
	}
	auditStream, err := delegationadminaudit.Open(
		filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head"),
		keys.Sign,
	)
	if err != nil {
		return nil, err
	}
	store, err := delegationprotection.OpenStore(
		filepath.Join(dataDir, "state", "protection"),
		filepath.Join(dataDir, "protected", "protection.head"),
		keys.Sign,
	)
	if err != nil {
		return nil, errors.Join(err, auditStream.Close())
	}
	current, _, err := store.Current()
	if err != nil {
		return nil, errors.Join(err, store.Close(), auditStream.Close())
	}
	if !identity.ValidNodeID(current.ReceiverNode) || current.ReceiverNode != cfg.NodeID {
		return nil, errors.Join(errors.New("invalid protection receiver for this node"), store.Close(), auditStream.Close())
	}
	res, err := store.ApplyAudited(auditStream, raw, reason)
	return res, errors.Join(err, store.Close(), auditStream.Close())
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
