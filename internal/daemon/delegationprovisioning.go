package daemon

import (
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// checkDelegationProvisioning derives the protected delegation lifecycle mode
// before any delegation switch or loader is honored. Unprovisioned nodes keep
// the ordinary startup path unchanged. Provisioning nodes refuse with
// provisioning_incomplete; contained, released and retired nodes are
// classified and refused with a typed ModeRefusal naming the mode because
// their start behavior belongs to later slices (role predicates, retirement
// and containment). A normal node verifies the policy-key fingerprint, every
// recorded store's genesis digest, manifest-to-lifecycle-event correspondence
// when the admin audit store exists, and the absence of unrecorded store
// artifacts.
func checkDelegationProvisioning(dataDir string, cfg *config.Config, keys *identity.Keys, log *slog.Logger) error {
	// Read-only admin audit preflight runs before any recovery-capable manifest
	// opener so corrupt or rolled-back audit leaves manifest, .next files and
	// all stores byte-for-byte unchanged.
	if err := delegationrecovery.PreflightAdminAudit(dataDir, keys.Sign); err != nil {
		return err
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil {
		return err
	}
	if m != nil && log != nil {
		for _, w := range m.Warnings() {
			log.Warn("protected provisioning manifest", "warning", w)
		}
	}
	var policyPub ed25519.PublicKey
	if m != nil {
		begin := m.Begin()
		pub, err := cfg.PolicyPublicKey()
		if err != nil {
			return fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
		}
		if fp := identity.Fingerprint(pub); begin.PolicyKeyFingerprint != fp {
			return fmt.Errorf("%w: manifest policy key %s differs from configured policy key %s",
				delegationprovisioning.ErrPolicyKeyChanged, begin.PolicyKeyFingerprint, fp)
		}
		policyPub = pub
	}
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return err
	}
	switch mode {
	case delegationprovisioning.ModeUnprovisioned:
		return nil
	case delegationprovisioning.ModeProvisioning:
		return fmt.Errorf("%w: protected provisioning is incomplete; run `a2a protected init` to resume", delegationprovisioning.ErrProvisioningIncomplete)
	case delegationprovisioning.ModeContained, delegationprovisioning.ModeReleased, delegationprovisioning.ModeRetired:
		// Mode classification is complete in slice 2. Starting a contained,
		// released or retired node is intentionally refused until later slices
		// implement their restricted start behavior.
		return &delegationprovisioning.ModeRefusal{Mode: mode}
	case delegationprovisioning.ModeNormal:
		if err := delegationclock.CheckOSClockReader(); err != nil {
			return err
		}
		begin := m.Begin()
		_, rerr := delegationrecovery.Run(delegationrecovery.Options{
			DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
			PolicyPublicKey: policyPub, Profile: begin.Profile,
			StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
			Switches: delegationprovisioning.SwitchesFromConfig(cfg),
			Warn: func(w string) {
				if log != nil {
					log.Warn("protected recovery", "warning", w)
				}
			},
		})
		return rerr
	default:
		return fmt.Errorf("%w: unknown provisioning mode %q", delegationprovisioning.ErrStorageIntegrityFailure, mode)
	}
}

// checkDelegationRosterBinding verifies that the installed policy names the
// authenticated installed roster (pins) and that the policy is consistent with
// that roster (section 7.1). It runs after roster.OpenStore has authenticated
// the roster and before any delegation behaviour is enabled.
func checkDelegationRosterBinding(dataDir string, cfg *config.Config, keys *identity.Keys, rs *roster.Store, policy *delegationpolicy.Policy) error {
	if rs == nil {
		return nil
	}
	if err := delegationrecovery.PreflightAdminAudit(dataDir, keys.Sign); err != nil {
		return err
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil {
		return err
	}
	if m == nil {
		return nil
	}
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return err
	}
	if mode != delegationprovisioning.ModeNormal {
		return nil
	}
	if policy == nil {
		pub, err := cfg.PolicyPublicKey()
		if err != nil {
			return fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
		}
		s, err := delegationpolicy.OpenStore(
			filepath.Join(dataDir, "state", "delegation-policy"),
			filepath.Join(dataDir, "protected", "delegation-policy.head"), keys.Sign, pub)
		if err != nil {
			return fmt.Errorf("%w: %w: policy store: %v", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		head, err := s.VerifiedHead()
		if err != nil || head == nil {
			return fmt.Errorf("%w: %w: policy store head: %v", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		policy = head
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return fmt.Errorf("%w: no roster installed", delegationprovisioning.ErrInconsistent)
	}
	if err := delegationfirstprofile.CheckRosterPins(policy, raw, r); err != nil {
		return fmt.Errorf("%w: %w: installed roster does not match the policy pins: %v",
			delegationprovisioning.ErrPolicyKeyChanged, delegationprovisioning.ErrInconsistent, err)
	}
	if err := delegationfirstprofile.CheckPolicy(policy, r); err != nil {
		return fmt.Errorf("%w: policy is inconsistent with the installed roster: %v",
			delegationprovisioning.ErrInconsistent, err)
	}
	return nil
}
