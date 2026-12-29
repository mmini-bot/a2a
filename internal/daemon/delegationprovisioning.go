package daemon

import (
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

// delegationP6Hooks lets tests inject later-slice P6 hooks into startup.
var delegationP6Hooks delegationrecovery.P6Hooks

type delegationStartupState struct {
	Mode            delegationprovisioning.Mode
	Profile         string
	ContainedRuleID string
	Roles           []delegationprovisioning.Role
}

func loadStartupPolicy(dataDir string, keys *identity.Keys, cfg *config.Config) (*delegationpolicy.Policy, ed25519.PublicKey, error) {
	pub, err := cfg.PolicyPublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
	}
	s, err := delegationpolicy.OpenStore(
		filepath.Join(dataDir, "state", "delegation-policy"),
		filepath.Join(dataDir, "protected", "delegation-policy.head"), keys.Sign, pub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w: policy store: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	s.SetNodeID(cfg.NodeID)
	head, herr := s.VerifiedHead()
	closeErr := s.Close()
	if herr != nil || head == nil {
		if herr == nil {
			herr = fmt.Errorf("missing delegation policy head")
		}
		return nil, nil, fmt.Errorf("%w: %w: policy store head: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, herr)
	}
	if closeErr != nil {
		return nil, nil, fmt.Errorf("%w: policy store close: %w", delegationprovisioning.ErrStorageIntegrityFailure, closeErr)
	}
	return head, pub, nil
}

func loadStartupRoster(dataDir string, cfg *config.Config) (*roster.Store, *roster.Roster, []byte, error) {
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pinned roster keys: %w", err)
	}
	if err := kr.SuccessorWindowProblem(); err != nil {
		return nil, nil, nil, err
	}
	rs, err := roster.OpenStore(dataDir, kr)
	if err != nil {
		return nil, nil, nil, err
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: no roster installed", delegationprovisioning.ErrInconsistent)
	}
	return rs, r, raw, nil
}

// authenticatedPinnedRosterRaw returns the raw roster at the policy's pinned
// sequence only from the roster store's authenticated history. A missing or
// unauthenticated history version yields nil, which makes the caller's
// history-aware pin check refuse unless the exact pin matches.
func authenticatedPinnedRosterRaw(rs *roster.Store, policy *delegationpolicy.Policy) []byte {
	if rs == nil || policy == nil || policy.RosterSeq <= 0 {
		return nil
	}
	raw, err := rs.Get(uint64(policy.RosterSeq))
	if err != nil {
		return nil
	}
	return raw
}

// prepareDelegationProvisioning derives the protected delegation lifecycle
// mode before any delegation switch or loader is honored and runs the
// mode-appropriate recovery plus role predicates.
func prepareDelegationProvisioning(dataDir string, cfg *config.Config, keys *identity.Keys, log *slog.Logger) (delegationStartupState, error) {
	var state delegationStartupState
	if err := delegationrecovery.PreflightAdminAudit(dataDir, keys.Sign); err != nil {
		return state, err
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil {
		return state, err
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
			return state, fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
		}
		if fp := identity.Fingerprint(pub); begin.PolicyKeyFingerprint != fp {
			return state, fmt.Errorf("%w: manifest policy key %s differs from configured policy key %s",
				delegationprovisioning.ErrPolicyKeyChanged, begin.PolicyKeyFingerprint, fp)
		}
		policyPub = pub
		state.Profile = begin.Profile
		if state.Profile == "" {
			state.Profile = "first"
		}
		state.ContainedRuleID = delegationprovisioning.ContainedRuleID(m)
		if roles, rerr := delegationprovisioning.RolesOf(m); rerr == nil {
			state.Roles = roles
		}
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, switches)
	if err != nil {
		return state, err
	}
	state.Mode = mode
	switch mode {
	case delegationprovisioning.ModeUnprovisioned:
		return state, nil
	case delegationprovisioning.ModeProvisioning:
		return state, fmt.Errorf("%w: protected provisioning is incomplete; run `a2a protected init` to resume", delegationprovisioning.ErrProvisioningIncomplete)
	case delegationprovisioning.ModeNormal, delegationprovisioning.ModeContained, delegationprovisioning.ModeReleased, delegationprovisioning.ModeRetired:
		if mode != delegationprovisioning.ModeRetired {
			if err := delegationclock.CheckOSClockReader(); err != nil {
				return state, err
			}
		}
		begin := m.Begin()
		var warn func(string)
		if log != nil {
			warn = func(w string) { log.Warn("protected recovery", "warning", w) }
		}
		if _, rerr := delegationrecovery.Run(delegationrecovery.Options{
			DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
			PolicyPublicKey: policyPub, Profile: begin.Profile,
			StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
			Switches: switches, Warn: warn, Hooks: delegationP6Hooks,
		}); rerr != nil {
			return state, rerr
		}
		if mode == delegationprovisioning.ModeRetired {
			if switches.Any() {
				if log != nil {
					log.Warn("retired_switches_set", "detail", "delegation switches are set on a retired node and are not honored")
				}
			}
			return state, nil
		}
		// Re-check mode after recovery in case pending work changed records.
		m2, oerr := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
		if oerr != nil {
			return state, oerr
		}
		if m2 == nil {
			return state, fmt.Errorf("%w: manifest disappeared during recovery", delegationprovisioning.ErrStorageIntegrityFailure)
		}
		mode2, derr := delegationprovisioning.DeriveMode(m2, dataDir, switches)
		if derr != nil {
			return state, derr
		}
		state.Mode = mode2
		state.ContainedRuleID = delegationprovisioning.ContainedRuleID(m2)
		roles, rerr := delegationprovisioning.RolesOf(m2)
		if rerr == nil {
			state.Roles = roles
		}
		if rerr != nil {
			return state, rerr
		}
		policy, _, perr := loadStartupPolicy(dataDir, keys, cfg)
		if perr != nil {
			return state, perr
		}
		rs, r, rosterRaw, rerr := loadStartupRoster(dataDir, cfg)
		if rerr != nil {
			return state, rerr
		}
		pinnedRaw := authenticatedPinnedRosterRaw(rs, policy)
		protection, protErr := delegationprovisioning.LoadProtectionHead(dataDir, keys.Sign)
		if protErr != nil {
			return state, fmt.Errorf("%w: %w: protection head: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, protErr)
		}
		if err := delegationfirstprofile.CheckRosterPinsWithHistory(policy, rosterRaw, r, pinnedRaw); err != nil {
			return state, fmt.Errorf("%w: %w: installed roster does not match the policy pins: %v",
				delegationprovisioning.ErrPolicyKeyChanged, delegationprovisioning.ErrInconsistent, err)
		}
		if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
			DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
			Policy: policy, Roster: r, RosterRaw: rosterRaw, PinnedRosterRaw: pinnedRaw,
			Mode: state.Mode, Roles: roles,
			Protection: protection, Switches: switches, ContainedRuleID: state.ContainedRuleID,
			StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
			Warn: warn,
		}); err != nil {
			return state, fmt.Errorf("%w: %w: %v", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrProfileViolation, err)
		}
		return state, nil
	default:
		return state, fmt.Errorf("%w: unknown provisioning mode %q", delegationprovisioning.ErrStorageIntegrityFailure, mode)
	}
}

// checkDelegationProvisioning derives the protected delegation lifecycle mode
// before any delegation switch or loader is honored. Every mode past
// provisioning runs P1-P5 and the mode-appropriate P6 pass; contained,
// released and retired nodes are admitted with their restricted predicates.
func checkDelegationProvisioning(dataDir string, cfg *config.Config, keys *identity.Keys, log *slog.Logger) error {
	_, err := prepareDelegationProvisioning(dataDir, cfg, keys, log)
	return err
}

// checkDelegationRosterBinding verifies that the installed policy names the
// authenticated installed roster (pins) and that the policy and protection
// satisfy the mode predicates for that roster (sections 3.1, 3.2, 7.1).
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
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, switches)
	if err != nil {
		return err
	}
	if mode == delegationprovisioning.ModeRetired || mode == delegationprovisioning.ModeProvisioning || mode == delegationprovisioning.ModeUnprovisioned {
		return nil
	}
	var policyPub ed25519.PublicKey
	if policy == nil {
		var pubErr error
		policy, policyPub, pubErr = loadStartupPolicy(dataDir, keys, cfg)
		if pubErr != nil {
			return pubErr
		}
	} else {
		pub, pubErr := cfg.PolicyPublicKey()
		if pubErr != nil {
			return fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, pubErr)
		}
		policyPub = pub
	}
	_ = policyPub
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return fmt.Errorf("%w: no roster installed", delegationprovisioning.ErrInconsistent)
	}
	pinnedRaw := authenticatedPinnedRosterRaw(rs, policy)
	if err := delegationfirstprofile.CheckRosterPinsWithHistory(policy, raw, r, pinnedRaw); err != nil {
		return fmt.Errorf("%w: %w: installed roster does not match the policy pins: %v",
			delegationprovisioning.ErrPolicyKeyChanged, delegationprovisioning.ErrInconsistent, err)
	}
	if err := delegationfirstprofile.CheckPolicy(policy, r); err != nil {
		return fmt.Errorf("%w: %w: policy is inconsistent with the installed roster: %v",
			delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrProfileViolation, err)
	}
	roles, rerr := delegationprovisioning.RolesOf(m)
	if rerr != nil {
		return rerr
	}
	protection, perr := delegationprovisioning.LoadProtectionHead(dataDir, keys.Sign)
	if perr != nil {
		return perr
	}
	if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
		DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
		Policy: policy, Roster: r, RosterRaw: raw, PinnedRosterRaw: pinnedRaw,
		Mode: mode, Roles: roles,
		Protection: protection, Switches: switches,
		ContainedRuleID: delegationprovisioning.ContainedRuleID(m),
		StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
	}); err != nil {
		return fmt.Errorf("%w: %w: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrProfileViolation, err)
	}
	return nil
}

// publishProfileViolation runs the roster-change hook: it evaluates Check with
// the newly installed roster and publishes a profile_violation audit event and
// warning when the protected profile no longer holds.
func (n *Node) publishProfileViolationCheck() {
	if n == nil || n.cfg == nil || n.keys == nil {
		return
	}
	fail := func(stage string, err error) {
		if n.log != nil {
			n.log.Warn("profile_check_failed", "stage", stage, "err", err.Error())
		}
	}
	if n.delegationMode == "" || n.delegationMode == delegationprovisioning.ModeUnprovisioned ||
		n.delegationMode == delegationprovisioning.ModeRetired {
		return
	}
	m, err := delegationprovisioning.Open(n.dataDir, n.cfg.NodeID, n.keys.Sign)
	if err != nil || m == nil {
		fail("manifest", fmt.Errorf("open manifest: %v", err))
		return
	}
	mode, derr := delegationprovisioning.DeriveMode(m, n.dataDir, delegationprovisioning.SwitchesFromConfig(n.cfg))
	if derr != nil || (mode != delegationprovisioning.ModeNormal && mode != delegationprovisioning.ModeContained && mode != delegationprovisioning.ModeReleased) {
		if derr != nil {
			fail("mode", derr)
		}
		return
	}
	roles, rerr := delegationprovisioning.RolesOf(m)
	if rerr != nil {
		fail("roles", rerr)
		return
	}
	policy, _, perr := loadStartupPolicy(n.dataDir, n.keys, n.cfg)
	if perr != nil {
		policy = n.delegationPolicy
	}
	r, raw := n.rs.Current()
	if policy == nil || r == nil || len(raw) == 0 {
		fail("inputs", fmt.Errorf("policy=%t roster=%t raw_bytes=%d", policy != nil, r != nil, len(raw)))
		return
	}
	protection, proterr := n.protectionChange()
	if proterr != nil {
		fail("protection", proterr)
		return
	}
	pinnedRaw := authenticatedPinnedRosterRaw(n.rs, policy)
	checkErr := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
		DataDir: n.dataDir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
		Policy: policy, Roster: r, RosterRaw: raw, PinnedRosterRaw: pinnedRaw,
		Mode: mode, Roles: roles,
		Protection: protection, Switches: delegationprovisioning.SwitchesFromConfig(n.cfg),
		ContainedRuleID: delegationprovisioning.ContainedRuleID(m),
		StatusRuleID:    n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	})
	if checkErr == nil {
		if n.log != nil {
			n.log.Info("profile_check_ok", "mode", string(mode))
		}
		return
	}
	if n.log != nil {
		n.log.Warn("profile_violation", "mode", string(mode), "err", checkErr.Error())
	}
	// Publish a deterministic integrity_failure event best-effort.
	digest, derr := roster.Hash(raw)
	if derr != nil {
		fail("roster_hash", derr)
		return
	}
	actor := n.keys.KeyID()
	ev, eerr := delegationadminaudit.NewIntegrityFailureEvent(n.cfg.NodeID, actor, "protected-delegation",
		"profile_violation", digest, ids.Now(), "profile_violation\n"+digest)
	if eerr != nil {
		fail("audit_event", eerr)
		return
	}
	stream, serr := delegationadminaudit.Open(
		filepath.Join(n.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if serr != nil {
		fail("audit_open", serr)
		return
	}
	if _, _, lerr := stream.LookupDigest(ev.EventID); lerr == nil {
		if _, aerr := stream.Append(*ev); aerr != nil {
			fail("audit_append", aerr)
		}
	} else {
		fail("audit_lookup", lerr)
	}
	if cerr := stream.Close(); cerr != nil {
		fail("audit_close", cerr)
	}
}

func (n *Node) protectionChange() (*delegationprotection.Change, error) {
	if n == nil || n.cfg == nil {
		return nil, nil
	}
	if n.keys == nil {
		return nil, fmt.Errorf("missing node keys")
	}
	head, err := delegationprovisioning.LoadProtectionHead(n.dataDir, n.keys.Sign)
	if err != nil {
		return nil, err
	}
	return head, nil
}

// currentDelegationMode returns the node's lifecycle mode, deriving it from
// disk for legacy test nodes that were built without startup mode state.
func (n *Node) currentDelegationMode() (delegationprovisioning.Mode, string, error) {
	if n == nil {
		return "", "", nil
	}
	if n.delegationMode != "" {
		return n.delegationMode, n.delegationContainedRule, nil
	}
	if n.dataDir == "" || n.cfg == nil || n.keys == nil {
		return "", "", nil
	}
	m, err := delegationprovisioning.Open(n.dataDir, n.cfg.NodeID, n.keys.Sign)
	if err != nil {
		return "", "", err
	}
	if m == nil {
		return delegationprovisioning.ModeUnprovisioned, "", nil
	}
	mode, err := delegationprovisioning.DeriveMode(m, n.dataDir, delegationprovisioning.SwitchesFromConfig(n.cfg))
	if err != nil {
		return "", "", err
	}
	return mode, delegationprovisioning.ContainedRuleID(m), nil
}

func (n *Node) delegationAllowsNormalEndpoint() bool {
	mode, _, err := n.currentDelegationMode()
	if err != nil {
		return false
	}
	return mode == "" || mode == delegationprovisioning.ModeUnprovisioned || mode == delegationprovisioning.ModeNormal
}

func (n *Node) hasDelegationRole(want delegationprovisioning.Role) bool {
	if len(n.delegationRoles) > 0 {
		for _, r := range n.delegationRoles {
			if r == want {
				return true
			}
		}
		return false
	}
	// Legacy nodes without manifest state: derive roles if a manifest exists.
	if n == nil || n.dataDir == "" || n.cfg == nil || n.keys == nil {
		return false
	}
	m, err := delegationprovisioning.Open(n.dataDir, n.cfg.NodeID, n.keys.Sign)
	if err != nil || m == nil {
		return false
	}
	roles, err := delegationprovisioning.RolesOf(m)
	if err != nil {
		return false
	}
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

func (n *Node) currentDelegationProfile() string {
	if n == nil {
		return ""
	}
	if n.delegationProfile != "" {
		return n.delegationProfile
	}
	if n.dataDir == "" || n.cfg == nil || n.keys == nil {
		return ""
	}
	m, err := delegationprovisioning.Open(n.dataDir, n.cfg.NodeID, n.keys.Sign)
	if err != nil || m == nil {
		return ""
	}
	p := m.Begin().Profile
	if p == "" {
		p = "first"
	}
	return p
}
