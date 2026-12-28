package delegationprovisioning

import (
	"crypto/ed25519"
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
)

// ensurePolicyGenesisAudited creates or validates the genesis policy store and
// records its policy_installation event through Store.InstallAudited so the
// pending record precedes the policy document and the event bytes are reused
// on retry.
func ensurePolicyGenesisAudited(m *Manifest, opts StoreOptions, policy *delegationpolicy.Policy, policyDigest string) (string, error) {
	if m == nil || policy == nil {
		return "", fmt.Errorf("%w: policy store requires manifest and policy", ErrInvalid)
	}
	if len(opts.PolicyPublicKey) != ed25519.PublicKeySize || len(opts.PolicyRaw) == 0 || opts.Policy == nil {
		return "", fmt.Errorf("%w: policy store requires a signed policy and pinned policy key", ErrInvalid)
	}
	expected := opts.PolicyDigest
	if expected == "" {
		d, err := opts.Policy.Digest()
		if err != nil {
			return "", err
		}
		expected = d
	}
	if expected != policyDigest {
		return "", fmt.Errorf("%w: %w: selected policy digest does not match begin", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	dir, cp := storePaths(opts.DataDir, StorePolicy)
	var s *delegationpolicy.Store
	if !storeArtifactExists(opts.DataDir, StorePolicy) {
		if err := ensureProtectedDir(opts.DataDir); err != nil {
			return "", err
		}
		created, err := delegationpolicy.CreateStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if err != nil {
			return "", fmt.Errorf("%w: create policy store: %w", ErrStorageIntegrityFailure, err)
		}
		s = created
	} else {
		state, err := delegationpolicy.InspectRecovery(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if err != nil {
			return "", fmt.Errorf("%w: policy store: %w", ErrStorageIntegrityFailure, err)
		}
		if state.HeadSeq > state.CheckpointSeq {
			if state.HeadSeq != 1 || state.HeadDigest != expected {
				return "", fmt.Errorf("%w: %w: outstanding policy head does not match the signed begin policy", ErrInconsistent, ErrStorageIntegrityFailure)
			}
			// Validate any pending policy record before the recovery-capable
			// opener advances the checkpoint.
			pending, perr := readPendingRecords(opts.DataDir, opts.NodeKey)
			if perr != nil {
				return "", perr
			}
			for _, p := range pending {
				if p.rec.Locator.Type != pendingLocatorPolicyInit {
					continue
				}
				if p.rec.Locator.PolicySeq != 1 || p.rec.Locator.PolicyDigest != expected {
					return "", fmt.Errorf("%w: %w: pending policy record %s does not match the genesis policy",
						ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, p.rec.EventID)
				}
			}
		} else if state.CheckpointSeq == 0 && state.HeadSeq == 0 {
			// Empty store ready for the genesis install.
		} else if state.CheckpointSeq > 1 || state.HeadSeq > 1 {
			return "", fmt.Errorf("%w: policy store already contains a longer chain", ErrInconsistent)
		} else if state.HeadSeq != 1 || state.HeadDigest != expected || state.CheckpointDigest != expected {
			return "", fmt.Errorf("%w: %w: policy store genesis digest %s does not match the selected policy %s",
				ErrInconsistent, ErrStorageIntegrityFailure, state.HeadDigest, expected)
		}
		opened, oerr := delegationpolicy.OpenStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if oerr != nil {
			return "", fmt.Errorf("%w: policy store recovery: %w", ErrStorageIntegrityFailure, oerr)
		}
		s = opened
	}
	s.SetNodeID(m.NodeID())
	audit, err := openAdminAuditStream(opts)
	if err != nil {
		_ = s.Close()
		return "", err
	}
	_, installErr := s.InstallGenesisAudited(audit, opts.PolicyRaw, "bootstrap")
	closeErr := audit.Close()
	storeCloseErr := s.Close()
	if installErr != nil {
		return "", fmt.Errorf("%w: %w", ErrInconsistent, installErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("%w: %w: admin audit close: %w", ErrInconsistent, ErrStorageIntegrityFailure, closeErr)
	}
	if storeCloseErr != nil {
		return "", fmt.Errorf("%w: policy store close: %v", ErrStorageIntegrityFailure, storeCloseErr)
	}
	insp := inspectStore(opts, StorePolicy)
	if insp.err != nil {
		return "", insp.err
	}
	if !insp.genesis {
		return "", fmt.Errorf("%w: policy store already contains a longer chain", ErrInconsistent)
	}
	if insp.digest != expected {
		return "", fmt.Errorf("%w: policy store genesis digest %s does not match the selected policy %s", ErrInconsistent, insp.digest, expected)
	}
	return insp.digest, nil
}
