package delegationrecovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
)

func intentsArtifactExists(dataDir string) bool {
	if dataDir == "" {
		return false
	}
	for _, p := range []string{
		filepath.Join(dataDir, "state", "delegation-intents"),
		filepath.Join(dataDir, "protected", "delegation-intents.head"),
	} {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

func wrapIntentError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, delegationintents.ErrConflictPublication) &&
		!errors.Is(err, delegationintents.ErrConflict) {
		return err
	}
	if errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) || errors.Is(err, delegationprovisioning.ErrInconsistent) {
		return err
	}
	return fmt.Errorf("%w: %w: intents: %v", delegationprovisioning.ErrInconsistent,
		delegationprovisioning.ErrStorageIntegrityFailure, err)
}

func openOfflineIntentManager(ctx *P6Context) (*delegationintents.Manager, error) {
	if ctx == nil || ctx.DataDir == "" || !intentsArtifactExists(ctx.DataDir) {
		return nil, nil
	}
	m, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: ctx.DataDir, NodeID: ctx.NodeID, NodeKey: ctx.NodeKey,
		Outbox: nil, Policy: ctx.Policy,
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// RunSenderRecovery confirms outbox durability and runs sender intent and
// evidence reconciliation to completion before an offline operator mutation.
// It must run under the daemon lock.
func RunSenderRecovery(dataDir, nodeID string, nodeKey ed25519.PrivateKey) error {
	ctx := &P6Context{DataDir: dataDir, NodeID: nodeID, NodeKey: nodeKey}
	m, err := openOfflineIntentManager(ctx)
	if err != nil || m == nil {
		return wrapIntentError(err)
	}
	defer m.Close()
	if err := m.EnsureDurability(); err != nil {
		return wrapIntentError(err)
	}
	for pass := 0; pass < 16; pass++ {
		changed, rerr := m.Reconcile()
		if rerr != nil {
			return wrapIntentError(rerr)
		}
		outstanding, eerr := m.ReconcileEvidence()
		if eerr != nil {
			return wrapIntentError(eerr)
		}
		if !changed && !outstanding {
			return nil
		}
		if pass == 15 {
			return wrapIntentError(fmt.Errorf("%w: sender recovery did not reach a stable state",
				delegationintents.ErrStorageIntegrityFailure))
		}
	}
	return nil
}

// defaultP6Hooks fills the later-slice intent and evidence hooks when the
// caller did not install its own. The durability of the sender outbox is
// confirmed before any receipt-derived state is consumed.
func defaultP6Hooks(h P6Hooks) P6Hooks {
	if h.IntentReconciliation == nil {
		h.IntentReconciliation = func(ctx *P6Context) (bool, error) {
			m, err := openOfflineIntentManager(ctx)
			if err != nil || m == nil {
				return false, wrapIntentError(err)
			}
			defer m.Close()
			if err := m.EnsureDurability(); err != nil {
				return false, wrapIntentError(err)
			}
			changed, err := m.Reconcile()
			return changed, wrapIntentError(err)
		}
	}
	if h.EvidenceReconciliation == nil {
		h.EvidenceReconciliation = func(ctx *P6Context) (bool, error) {
			m, err := openOfflineIntentManager(ctx)
			if err != nil || m == nil {
				return false, wrapIntentError(err)
			}
			defer m.Close()
			if err := m.EnsureDurability(); err != nil {
				return true, wrapIntentError(err)
			}
			outstanding, err := m.ReconcileEvidence()
			return outstanding, wrapIntentError(err)
		}
	}
	if h.IntentOutstanding == nil {
		h.IntentOutstanding = func(ctx *P6Context) (bool, error) {
			m, err := openOfflineIntentManager(ctx)
			if err != nil || m == nil {
				return false, wrapIntentError(err)
			}
			defer m.Close()
			out, err := m.IntentOutstanding()
			return out, wrapIntentError(err)
		}
	}
	return h
}
