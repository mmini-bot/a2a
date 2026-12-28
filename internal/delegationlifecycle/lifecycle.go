// Package delegationlifecycle implements the offline containment, release and
// retirement commands of Stage 4.1 operator enablement (design sections 4.3,
// 9.2, 9.3, 10.3). Callers hold run/daemon.lock. Each operation runs the
// ordered recovery P1-P5 first, then evaluates role predicates and appends the
// lifecycle manifest transition through the write-ahead pending-record
// protocol.
package delegationlifecycle

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Options configures one lifecycle operation.
type Options struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	Config          *config.Config
	Reason          string
	RuleID          string
	Hooks           delegationrecovery.P6Hooks
	Warn            func(string)
}

// Result reports the completed lifecycle transition.
type Result struct {
	Mode        string                     `json:"mode"`
	EntryKind   string                     `json:"entry_kind,omitempty"`
	EntryDigest string                     `json:"entry_digest,omitempty"`
	Recovery    *delegationrecovery.Result `json:"recovery,omitempty"`
}

type context struct {
	opts          Options
	cfg           *config.Config
	manifest      *delegationprovisioning.Manifest
	mode          delegationprovisioning.Mode
	roles         []delegationprovisioning.Role
	policy        *delegationpolicy.Policy
	roster        *roster.Roster
	rosterRaw     []byte
	protection    *delegationprotection.Change
	containedRule string
	switches      delegationprovisioning.Switches
	recOpts       delegationrecovery.Options
	recovery      *delegationrecovery.Result
	adminDir      string
	adminCP       string
}

func (c *context) warn(format string, args ...any) {
	if c.opts.Warn != nil {
		c.opts.Warn(fmt.Sprintf(format, args...))
	}
}

func (c *context) storeOpts() delegationprovisioning.StoreOptions {
	begin := c.manifest.Begin()
	return delegationprovisioning.StoreOptions{
		DataDir: c.opts.DataDir, NodeID: c.opts.NodeID, NodeKey: c.opts.NodeKey,
		PolicyPublicKey: c.opts.PolicyPublicKey, PolicyDigest: begin.PolicyDigest,
		Profile: begin.Profile, StatusRuleID: c.cfg.DelegationStatusRuleID,
		IssuerRuleID: c.cfg.DelegationIssuerRuleID,
	}
}

func validReason(reason string) bool { return delegationadminaudit.ValidReason(reason) }

func validRuleID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func prepare(opts Options) (*context, error) {
	if opts.DataDir == "" || len(opts.NodeKey) != ed25519.PrivateKeySize {
		return nil, delegationprovisioning.ErrInvalid
	}
	cfg := opts.Config
	if cfg == nil {
		var err error
		cfg, err = config.Load(opts.DataDir)
		if err != nil {
			return nil, err
		}
	}
	if opts.NodeID == "" {
		opts.NodeID = cfg.NodeID
	}
	if opts.NodeID == "" || opts.NodeID != cfg.NodeID {
		return nil, fmt.Errorf("%w: node id does not match the data directory", delegationprovisioning.ErrInvalid)
	}
	if len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		pub, err := cfg.PolicyPublicKey()
		if err != nil {
			return nil, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
		}
		opts.PolicyPublicKey = pub
	}
	switch opts.NodeKey {
	case nil:
	default:
		if len(opts.NodeKey) != ed25519.PrivateKeySize {
			return nil, delegationprovisioning.ErrInvalid
		}
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	recOpts := delegationrecovery.Options{
		DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
		PolicyPublicKey: opts.PolicyPublicKey,
		StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Switches: switches, Warn: opts.Warn, Hooks: opts.Hooks,
	}
	recRes, err := delegationrecovery.RecoverAdmin(recOpts)
	if err != nil {
		return nil, err
	}
	m, err := delegationprovisioning.Open(opts.DataDir, opts.NodeID, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, &delegationprovisioning.ModeRefusal{Mode: delegationprovisioning.ModeUnprovisioned}
	}
	mode, err := delegationprovisioning.DeriveMode(m, opts.DataDir, switches)
	if err != nil {
		return nil, err
	}
	roles, err := delegationprovisioning.RolesOf(m)
	if err != nil {
		return nil, err
	}
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(opts.DataDir, "state", "delegation-policy"),
		filepath.Join(opts.DataDir, "protected", "delegation-policy.head"),
		opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: policy store: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	ps.SetNodeID(opts.NodeID)
	policy, err := ps.VerifiedHead()
	closeErr := ps.Close()
	if err != nil || policy == nil {
		if err == nil {
			err = errors.New("missing delegation policy head")
		}
		return nil, fmt.Errorf("%w: %w: policy head: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: policy close: %w", delegationprovisioning.ErrStorageIntegrityFailure, closeErr)
	}
	r, raw, err := loadNodeRoster(opts.DataDir, cfg, opts.NodeID, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	prot, err := delegationprovisioning.LoadProtectionHead(opts.DataDir, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	adminDir := filepath.Join(opts.DataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(opts.DataDir, "protected", "delegation-admin-audit.head")
	return &context{
		opts: opts, cfg: cfg, manifest: m, mode: mode, roles: roles,
		policy: policy, roster: r, rosterRaw: raw, protection: prot,
		containedRule: delegationprovisioning.ContainedRuleID(m), switches: switches,
		recOpts: recOpts, recovery: recRes, adminDir: adminDir, adminCP: adminCP,
	}, nil
}

func loadNodeRoster(dataDir string, cfg *config.Config, nodeID string, nodeKey ed25519.PrivateKey) (*roster.Roster, []byte, error) {
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, nil, fmt.Errorf("pinned roster keys: %w", err)
	}
	if err := kr.SuccessorWindowProblem(); err != nil {
		return nil, nil, err
	}
	rs, err := roster.OpenStore(dataDir, kr)
	if err != nil {
		return nil, nil, fmt.Errorf("roster store: %w", err)
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, nil, fmt.Errorf("%w: no roster installed", delegationprovisioning.ErrInvalid)
	}
	node, ok := r.Lookup(nodeID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: node %q is not in roster seq %d", delegationprovisioning.ErrInvalid, nodeID, r.Seq)
	}
	if node.SignKey != identity.SignKeyString(nodeKey.Public().(ed25519.PublicKey)) {
		return nil, nil, fmt.Errorf("%w: loaded node signing key does not match roster seq %d", delegationprovisioning.ErrInvalid, r.Seq)
	}
	return r, raw, nil
}

func (c *context) checkNode(mode delegationprovisioning.Mode, protection *delegationprotection.Change, containedRule string, requireKeys bool) error {
	return delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
		DataDir: c.opts.DataDir, NodeID: c.opts.NodeID, NodeKey: c.opts.NodeKey,
		Policy: c.policy, Roster: c.roster, RosterRaw: c.rosterRaw,
		Mode: mode, Roles: c.roles, Protection: protection, Switches: c.switches,
		ContainedRuleID: containedRule, StatusRuleID: c.cfg.DelegationStatusRuleID,
		IssuerRuleID: c.cfg.DelegationIssuerRuleID, RequireLocalKeys: requireKeys,
		Warn: c.opts.Warn,
	})
}

func (c *context) checkNoPending() error {
	pending, err := delegationwriteahead.ReadAll(c.opts.DataDir, c.opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: pending records: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if len(pending) > 0 {
		return fmt.Errorf("%w: %d administrative pending record(s) remain", delegationprovisioning.ErrAdminOperationIncomplete, len(pending))
	}
	return nil
}

func (c *context) checkOutstanding(mode delegationprovisioning.Mode) error {
	ctx := &delegationrecovery.P6Context{
		DataDir: c.opts.DataDir, NodeID: c.opts.NodeID, Mode: mode,
		NodeKey: c.opts.NodeKey, Policy: c.policy, Pass: 1,
	}
	return delegationrecovery.CheckOutstanding(c.recOpts, ctx)
}

func (c *context) checkProtectionHeadAllDisabledAudited() error {
	for _, role := range c.roles {
		if role != delegationprovisioning.RoleIssuer && role != delegationprovisioning.RoleReceiver {
			continue
		}
		dir := filepath.Join(c.opts.DataDir, "state", "protection")
		cp := filepath.Join(c.opts.DataDir, "protected", "protection.head")
		s, err := delegationprotection.OpenStore(dir, cp, c.opts.NodeKey)
		if err != nil {
			return fmt.Errorf("%w: %s protection store: %w", delegationprovisioning.ErrProfileViolation, role, err)
		}
		head, _, curErr := s.Current()
		if curErr != nil {
			_ = s.Close()
			return fmt.Errorf("%w: %s protection head: %w", delegationprovisioning.ErrProfileViolation, role, curErr)
		}
		audit, aerr := delegationadminaudit.Open(c.adminDir, c.adminCP, c.opts.NodeKey)
		if aerr != nil {
			_ = s.Close()
			return fmt.Errorf("%w: admin audit: %w", delegationprovisioning.ErrProfileViolation, aerr)
		}
		verr := s.VerifyHeadAudit(audit)
		closeErr := errors.Join(s.Close(), audit.Close())
		if verr != nil {
			return fmt.Errorf("%w: %s protection head is not audited: %w", delegationprovisioning.ErrProfileViolation, role, verr)
		}
		if closeErr != nil {
			return fmt.Errorf("%w: %s protection close: %w", delegationprovisioning.ErrProfileViolation, role, closeErr)
		}
		if !delegationprovisioning.IsAllDisabled(head) {
			return fmt.Errorf("%w: %s protection head is not all-disabled", delegationprovisioning.ErrProfileViolation, role)
		}
	}
	return nil
}

func (c *context) checkSReadyNormal() error {
	if err := delegationcaller.VerifyInstalledActivations(c.opts.DataDir, c.opts.NodeID, c.opts.NodeKey, c.opts.PolicyPublicKey, c.policy); err != nil {
		return fmt.Errorf("%w: caller activation verification: %w", delegationprovisioning.ErrProfileViolation, err)
	}
	return nil
}

func (c *context) issuerStatusKeysPresent() (bool, error) {
	issuerPath := filepath.Join(c.opts.DataDir, "keys", "delegation-issuer.ed25519")
	statusPath := filepath.Join(c.opts.DataDir, "keys", "delegation-status.ed25519")
	_, ie := os.Lstat(issuerPath)
	_, se := os.Lstat(statusPath)
	issuerExists := ie == nil
	statusExists := se == nil
	if ie != nil && !os.IsNotExist(ie) {
		return false, ie
	}
	if se != nil && !os.IsNotExist(se) {
		return false, se
	}
	return issuerExists || statusExists, nil
}

func (c *context) checkIReadyNormal() error {
	var rule *delegationpolicy.Rule
	for i := range c.policy.Rules {
		r := &c.policy.Rules[i]
		if r.Enabled && r.Issuer == c.opts.NodeID && r.StatusNode == c.opts.NodeID {
			rule = r
			break
		}
	}
	if rule == nil {
		return fmt.Errorf("%w: this issuer node has no enabled issuer/status rule", delegationprovisioning.ErrProfileViolation)
	}
	anyPresent, err := c.issuerStatusKeysPresent()
	if err != nil {
		return fmt.Errorf("%w: issuer/status keys: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	require := anyPresent || c.cfg.DelegationIssuerEnabled || c.cfg.DelegationStatusEnabled
	if !require {
		return nil
	}
	issuerPath := filepath.Join(c.opts.DataDir, "keys", "delegation-issuer.ed25519")
	statusPath := filepath.Join(c.opts.DataDir, "keys", "delegation-status.ed25519")
	issuerKey, ierr := identity.LoadEd25519(issuerPath)
	if ierr != nil {
		return fmt.Errorf("%w: issuer key is not loaded: %v", delegationprovisioning.ErrProfileViolation, ierr)
	}
	if identity.SignKeyString(issuerKey.Public().(ed25519.PublicKey)) != rule.IssuerKey {
		return fmt.Errorf("%w: loaded issuer key does not match rule %q", delegationprovisioning.ErrProfileViolation, rule.RuleID)
	}
	statusKey, serr := identity.LoadEd25519(statusPath)
	if serr != nil {
		return fmt.Errorf("%w: status key is not loaded: %v", delegationprovisioning.ErrProfileViolation, serr)
	}
	if identity.SignKeyString(statusKey.Public().(ed25519.PublicKey)) != rule.StatusKey {
		return fmt.Errorf("%w: loaded status key does not match rule %q", delegationprovisioning.ErrProfileViolation, rule.RuleID)
	}
	return nil
}

func (c *context) checkRReadyNormal() error {
	uncertainty := time.Duration(c.cfg.DelegationClockUncertaintyMS) * time.Millisecond
	if uncertainty <= 0 {
		uncertainty = 2000 * time.Millisecond
	}
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return fmt.Errorf("%w: clock reader unavailable: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	if _, err := delegationclock.SampleOSClock(uncertainty); err != nil {
		return fmt.Errorf("%w: clock is not synchronized: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	dir := filepath.Join(c.opts.DataDir, "state", "delegation-clock")
	cp := filepath.Join(c.opts.DataDir, "protected", "delegation-clock.head")
	m, err := delegationclock.Open(dir, cp, c.opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: receiver clock store is not loaded: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	if err := m.Close(); err != nil {
		return fmt.Errorf("%w: receiver clock close: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	return nil
}

func (c *context) checkNormalReady() error {
	uncertainty := time.Duration(c.cfg.DelegationClockUncertaintyMS) * time.Millisecond
	if uncertainty <= 0 {
		uncertainty = 2000 * time.Millisecond
	}
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return fmt.Errorf("%w: clock reader unavailable: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	if _, err := delegationclock.SampleOSClock(uncertainty); err != nil {
		return fmt.Errorf("%w: clock is not synchronized: %v", delegationprovisioning.ErrProfileViolation, err)
	}
	for _, role := range c.roles {
		switch role {
		case delegationprovisioning.RoleSender:
			if err := c.checkSReadyNormal(); err != nil {
				return err
			}
		case delegationprovisioning.RoleIssuer:
			if err := c.checkIReadyNormal(); err != nil {
				return err
			}
		case delegationprovisioning.RoleReceiver:
			if err := c.checkRReadyNormal(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *context) publish(entry delegationprovisioning.Entry, extras ...*delegationadminaudit.Event) (*Result, error) {
	published, err := delegationprovisioning.PublishLifecycleTransition(c.manifest, c.storeOpts(), entry, extras...)
	if err != nil {
		return nil, err
	}
	digest, err := published.Digest()
	if err != nil {
		return nil, err
	}
	return &Result{
		Mode: string(c.manifest.Mode()), EntryKind: string(published.Kind),
		EntryDigest: digest, Recovery: c.recovery,
	}, nil
}

// Contain implements `a2a protected contain --rule RULE_ID --reason CODE`.
func Contain(opts Options) (*Result, error) {
	if !validReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", delegationprovisioning.ErrInvalid)
	}
	if !validRuleID(opts.RuleID) {
		return nil, fmt.Errorf("%w: --rule is required and must be a printable token", delegationprovisioning.ErrInvalid)
	}
	c, err := prepare(opts)
	if err != nil {
		return nil, err
	}
	if c.mode != delegationprovisioning.ModeNormal {
		return nil, &delegationprovisioning.ModeRefusal{Mode: c.mode}
	}
	// Containment validates the contained switches and role predicates against
	// the candidate rule before mutating the manifest.
	if err := c.checkNode(delegationprovisioning.ModeContained, c.protection, opts.RuleID, false); err != nil {
		return nil, err
	}
	if err := c.checkNoPending(); err != nil {
		return nil, err
	}
	base := delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: opts.RuleID}
	prepared, err := delegationprovisioning.PrepareLifecycleEntry(c.manifest, base)
	if err != nil {
		return nil, err
	}
	entryDigest, err := prepared.Digest()
	if err != nil {
		return nil, err
	}
	actor := identity.Fingerprint(c.opts.NodeKey.Public().(ed25519.PublicKey))
	integrity, err := delegationadminaudit.NewIntegrityFailureEvent(c.opts.NodeID, actor, "protected-delegation",
		opts.Reason, entryDigest, prepared.EventTime, "containment\n"+opts.RuleID+"\n"+entryDigest)
	if err != nil {
		return nil, err
	}
	entry := delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: opts.RuleID, EventTime: prepared.EventTime}
	return c.publish(entry, integrity)
}

// Release implements `a2a protected contain --release --reason CODE`.
func Release(opts Options) (*Result, error) {
	if !validReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", delegationprovisioning.ErrInvalid)
	}
	c, err := prepare(opts)
	if err != nil {
		return nil, err
	}
	if c.mode != delegationprovisioning.ModeContained {
		return nil, &delegationprovisioning.ModeRefusal{Mode: c.mode}
	}
	if err := c.checkNode(delegationprovisioning.ModeContained, c.protection, c.containedRule, false); err != nil {
		return nil, err
	}
	if err := c.checkOutstanding(delegationprovisioning.ModeContained); err != nil {
		return nil, err
	}
	if err := c.checkNoPending(); err != nil {
		return nil, err
	}
	if err := c.checkProtectionHeadAllDisabledAudited(); err != nil {
		return nil, err
	}
	return c.publish(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainmentReleased})
}

// Retire implements `a2a protected retire --reason CODE` for normal and
// released nodes.
func Retire(opts Options) (*Result, error) {
	if !validReason(opts.Reason) {
		return nil, fmt.Errorf("%w: --reason must match [a-z0-9_]{1,64}", delegationprovisioning.ErrInvalid)
	}
	c, err := prepare(opts)
	if err != nil {
		return nil, err
	}
	if c.mode == delegationprovisioning.ModeRetired {
		if c.recovery != nil {
			for _, k := range c.recovery.PendingResolved {
				if k == "lifecycle_transition" {
					return &Result{Mode: string(c.mode), Recovery: c.recovery}, nil
				}
			}
		}
		return nil, &delegationprovisioning.ModeRefusal{Mode: c.mode}
	}
	if c.mode != delegationprovisioning.ModeNormal && c.mode != delegationprovisioning.ModeReleased {
		return nil, &delegationprovisioning.ModeRefusal{Mode: c.mode}
	}
	if err := c.checkNode(c.mode, c.protection, c.containedRule, false); err != nil {
		return nil, err
	}
	if err := c.checkOutstanding(c.mode); err != nil {
		return nil, err
	}
	if err := c.checkNoPending(); err != nil {
		return nil, err
	}
	// Retirement uses the separate 9.2/9.3 predicate: no pending records,
	// E complete, S intents resolved and an all-disabled audited protection
	// head on I and R. Normal operational readiness (synchronized clock,
	// enabled issuer rule) is not required to retire.
	if err := c.checkProtectionHeadAllDisabledAudited(); err != nil {
		return nil, err
	}
	return c.publish(delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired})
}

// String renders a concise description for CLI output.
func (r *Result) String() string {
	if r == nil {
		return ""
	}
	parts := []string{"mode: " + r.Mode}
	if r.EntryKind != "" {
		parts = append(parts, "entry: "+r.EntryKind+" "+r.EntryDigest)
	}
	return strings.Join(parts, " ")
}
