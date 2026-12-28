package delegationrecovery

import (
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
)

func p5(opts *Options, st *state) error {
	policyDir, policyCP := storePaths(opts.DataDir, labelPolicy)
	ps, err := delegationpolicy.OpenStore(policyDir, policyCP, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return fmt.Errorf("%w: %w: policy store: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	ps.SetNodeID(opts.NodeID)
	adminDir, adminCP := storePaths(opts.DataDir, labelAdminAudit)
	audit, err := delegationadminaudit.Open(adminDir, adminCP, opts.NodeKey)
	if err != nil {
		_ = ps.Close()
		return fmt.Errorf("%w: %w: admin audit: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	verifyErr := ps.VerifyPolicyChainAudit(audit)
	auditCloseErr := audit.Close()
	if verifyErr != nil {
		_ = ps.Close()
		if errors.Is(verifyErr, delegationpolicy.ErrPredecessorUnaudited) {
			return fmt.Errorf("%w: %w: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, verifyErr)
		}
		return fmt.Errorf("%w: %w: policy chain audit: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, verifyErr)
	}
	if auditCloseErr != nil {
		_ = ps.Close()
		return fmt.Errorf("%w: %w: admin audit close: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, auditCloseErr)
	}
	head, err := ps.VerifiedHead()
	closeErr := ps.Close()
	if err != nil || head == nil {
		if err == nil {
			err = fmt.Errorf("missing delegation policy head")
		}
		return fmt.Errorf("%w: %w: policy store head: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: policy store close: %w", delegationprovisioning.ErrStorageIntegrityFailure, closeErr)
	}
	st.policy = head
	storeOpts := provisioningStoreOptions(opts, st)
	if err := delegationprovisioning.CrossCheckStores(st.manifest, storeOpts); err != nil {
		return err
	}
	if err := delegationcaller.VerifyInstalledActivations(opts.DataDir, opts.NodeID, opts.NodeKey, opts.PolicyPublicKey, head); err != nil {
		return fmt.Errorf("%w: %w: activation verification: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	return nil
}
