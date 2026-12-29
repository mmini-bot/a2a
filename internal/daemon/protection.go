package daemon

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
)

// The node keeps this handle for its lifetime. Only writers need the lock,
// which covers both durable application and publication to readers.
type runtimeProtection struct {
	mu       sync.Mutex
	digest   string // Last published change, guarded by mu.
	selector atomic.Pointer[delegationprotection.Selector]
}

// Each envelope pins one immutable selector before parsing or waiting for
// admission. Cached answers and protected admission use the same snapshot.
type inboundOperation struct {
	*Node
	selector *delegationprotection.Selector
}

func (n *Node) beginInbound() inboundOperation {
	op := inboundOperation{Node: n}
	if n != nil && n.protection != nil {
		op.selector = n.protection.selector.Load()
	}
	return op
}

func openProtectionAudit(dataDir string, keys *identity.Keys) (*delegationadminaudit.Stream, error) {
	return delegationadminaudit.OpenNoRecovery(
		filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head"),
		keys.Sign,
	)
}

func loadProtection(dataDir string, cfg *config.Config, keys *identity.Keys) (*runtimeProtection, error) {
	dir := filepath.Join(dataDir, "state", "protection")
	cp := filepath.Join(dataDir, "protected", "protection.head")
	_, dirErr := os.Lstat(dir)
	_, cpErr := os.Lstat(cp)
	dirExists := dirErr == nil
	cpExists := cpErr == nil
	if dirErr != nil && !os.IsNotExist(dirErr) {
		return nil, dirErr
	}
	if cpErr != nil && !os.IsNotExist(cpErr) {
		return nil, cpErr
	}
	if !dirExists && !cpExists {
		if cfg.ProtectionEnabled {
			return nil, delegationprotection.ErrMissing
		}
		return nil, nil
	}
	if keys == nil || len(keys.Sign) != ed25519.PrivateKeySize {
		return nil, errors.New("missing node signing key for protection head")
	}
	s, err := delegationprotection.OpenStoreNoRecovery(dir, cp, keys.Sign)
	if err != nil {
		return nil, err
	}
	change, selector, err := s.Current()
	if err == nil && change != nil && change.Revision > 1 {
		var audit *delegationadminaudit.Stream
		audit, err = openProtectionAudit(dataDir, keys)
		if err == nil {
			err = errors.Join(s.VerifyHeadAudit(audit), audit.Close())
		}
	}
	if err != nil {
		err = fmt.Errorf("%w: protection head audit: %w", delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if err = errors.Join(err, s.Close()); err != nil {
		return nil, err
	}
	if !identity.ValidNodeID(change.ReceiverNode) || change.ReceiverNode != cfg.NodeID {
		return nil, errors.New("invalid protection receiver for this node")
	}
	// A non-disabled protection head is never honored with protection off: the
	// audited head must first be downgraded to all-disabled. An audited
	// all-disabled head starts with protection off.
	if !cfg.ProtectionEnabled && !delegationprovisioning.IsAllDisabled(change) {
		return nil, errors.New("protection head is not all-disabled and protection_enabled is false")
	}
	if !cfg.ProtectionEnabled {
		return nil, nil
	}
	digest, err := change.Digest()
	if err != nil {
		return nil, err
	}
	p := &runtimeProtection{digest: digest}
	p.selector.Store(selector)
	return p, nil
}

type appliedProtection struct {
	*delegationprotection.AuditedApplyResult
	selector *delegationprotection.Selector
}

var errProtectionInput = errors.New("invalid protection input")

// applyProtectionChange validates and applies an authorized signed protection
// change to disk while durably recording its administrative audit events. It
// fails closed when protection is disabled or admin audit storage is
// unavailable. Only the caller can publish the returned selector.
func applyProtectionChange(dataDir string, cfg *config.Config, keys *identity.Keys, raw []byte, reason, activeDigest string) (*appliedProtection, error) {
	if cfg == nil || !cfg.ProtectionEnabled {
		return nil, errors.New("protection is disabled")
	}
	if keys == nil || len(keys.Sign) != ed25519.PrivateKeySize {
		return nil, errors.New("missing node signing key")
	}
	change, err := delegationprotection.Verify(raw, keys.Sign.Public().(ed25519.PublicKey))
	if err != nil || change.Revision < 2 || change.ReceiverNode != cfg.NodeID || !delegationadminaudit.ValidReason(reason) {
		return nil, errProtectionInput
	}
	digest, err := change.Digest()
	if err != nil {
		return nil, errProtectionInput
	}
	auditStream, err := openProtectionAudit(dataDir, keys)
	if err != nil {
		return nil, err
	}
	store, err := delegationprotection.OpenStoreNoRecovery(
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
	curDigest, err := current.Digest()
	if err != nil {
		return nil, errors.Join(err, store.Close(), auditStream.Close())
	}
	// A journal append can commit before its audit or checkpoint publication
	// fails. While the head is ahead of the last published digest, allow only
	// retrying that pending change, never skipping it with a later revision.
	if activeDigest != "" && curDigest != activeDigest && change.PrevDigest != activeDigest && digest != activeDigest {
		return nil, errors.Join(delegationprotection.ErrConflict, store.Close(), auditStream.Close())
	}
	if err := delegationprotection.CheckExpectedPredecessor(current, change); err != nil {
		return nil, errors.Join(err, store.Close(), auditStream.Close())
	}
	if err := checkProtectionChangeProfile(dataDir, cfg, keys, change); err != nil {
		return nil, errors.Join(err, store.Close(), auditStream.Close())
	}
	res, err := store.ApplyAudited(auditStream, raw, reason)
	var applied *appliedProtection
	if res != nil {
		applied = &appliedProtection{AuditedApplyResult: res}
	}
	if err == nil {
		if applied == nil || applied.Notice == nil {
			err = errors.New("missing protection apply result")
		} else {
			// Recheck the persisted head on the same store handle. An external
			// write or a pending checkpoint must never publish a different change.
			var head *delegationprotection.Change
			head, applied.selector, err = store.Current()
			if err == nil && head.Sig != change.Sig {
				err = errors.New("protection head changed during apply")
			}
		}
	}
	return applied, errors.Join(err, store.Close(), auditStream.Close())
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

func (n inboundOperation) protectionReason(e *envelope.Envelope, p delegationpath.Path) string {
	if n.Node != nil && n.delegationMode == delegationprovisioning.ModeRetired {
		// Retired nodes do not honor delegation switches: ordinary transport
		// runs without protection and protected envelopes stay refused.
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
	if n.selector == nil {
		if n.cfg != nil && n.cfg.ProtectionEnabled {
			return "protection_invalid"
		}
		return ""
	}
	kind := string(e.Kind)
	d, err := delegationpath.Evaluate(delegationpath.Request{
		Path: p, Selector: n.selector, ProtectedKind: false, OuterKind: kind, Operation: op, MessageKind: kind,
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

// checkProtectionChangeProfile wires firstprofile.Check into direct protection
// changes (including calls that bypass the local API handler).
func checkProtectionChangeProfile(dataDir string, cfg *config.Config, keys *identity.Keys, change *delegationprotection.Change) error {
	if change == nil || cfg == nil || keys == nil {
		return errProtectionInput
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil {
		return err
	}
	if m == nil {
		return nil
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, switches)
	if err != nil {
		return err
	}
	if mode == delegationprovisioning.ModeUnprovisioned || mode == "" {
		return nil
	}
	if mode == delegationprovisioning.ModeContained {
		prev, perr := delegationprovisioning.LoadProtectionHead(dataDir, keys.Sign)
		if perr != nil || prev == nil {
			return fmt.Errorf("%w: containment predecessor unavailable", delegationprovisioning.ErrProfileViolation)
		}
		pd, e1 := prev.Digest()
		cd, e2 := change.Digest()
		if e1 != nil || e2 != nil {
			return delegationprotection.ErrInvalid
		}
		if pd != cd && !delegationprotection.IsDowngradeOnly(prev, change) {
			return fmt.Errorf("%w: contained mode accepts only protection downgrades", delegationprovisioning.ErrProfileViolation)
		}
	} else if mode != delegationprovisioning.ModeNormal {
		return &delegationprovisioning.ModeRefusal{Mode: mode}
	}
	policy, _, perr := loadStartupPolicy(dataDir, keys, cfg)
	if perr != nil {
		return perr
	}
	rs, r, raw, rerr := loadStartupRoster(dataDir, cfg)
	if rerr != nil {
		return rerr
	}
	roles, rerr := delegationprovisioning.RolesOf(m)
	if rerr != nil {
		return rerr
	}
	pinnedRaw := authenticatedPinnedRosterRaw(rs, policy)
	return delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
		DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
		Policy: policy, Roster: r, RosterRaw: raw, PinnedRosterRaw: pinnedRaw,
		Mode: mode, Roles: roles,
		Protection: change, Switches: switches,
		ContainedRuleID: delegationprovisioning.ContainedRuleID(m),
		StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
	})
}
