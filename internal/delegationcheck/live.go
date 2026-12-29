package delegationcheck

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Predicate is one section 9.2 readiness predicate and its result.
type Predicate struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	OK       bool   `json:"ok"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
}

// LiveReport is the stable JSON schema of `a2a protected check --live --json`,
// run/ready.json delegation fields and summary readiness:
//
//	{
//	  "v": 1,
//	  "mode": "normal|contained|released|retired|provisioning|unprovisioned",
//	  "roles": ["S"|"I"|"R"...],
//	  "ready": bool,
//	  "state": "ready"|"not_ready",
//	  "reason": "first failing predicate detail" (omitted when ready),
//	  "predicates": [{name,required,ok,result:"pass"|"fail",detail?}]
//	}
//
// Predicate names are mode_normal, clock_synchronized, policy_current,
// caller_activation_verified, issuer_loaded, status_loaded, protection_audited
// and receiver_loaded, in deterministic order.
type LiveReport struct {
	Version    int         `json:"v"`
	Mode       string      `json:"mode"`
	Roles      []string    `json:"roles"`
	Ready      bool        `json:"ready"`
	State      string      `json:"state"`
	Reason     string      `json:"reason,omitempty"`
	Predicates []Predicate `json:"predicates"`
	// Source is "runtime" when the report came from the running daemon's
	// run/ready.json, and "disk" when it was re-derived from on-disk state.
	Source string `json:"source,omitempty"`
}

// LiveOptions carries the OS clock reader seam. A nil Clock uses
// delegationclock.SampleOSClock. Live check never holds a write lock path that
// would block a running daemon and never mutates storage: it reads config.json,
// keys/, the manifest, the roster and each store through read-only Inspect*
// APIs plus the OS clock status reader.
//
// When a running daemon holds run/daemon.lock, live readiness prefers that
// daemon's validated runtime run/ready.json instead of re-deriving
// configuration and service predicates from disk. The runtime file is the
// startup snapshot the daemon loaded and published; configuration, services,
// roster and store predicates are not refreshed until restart (section 9.5).
// The clock predicate and the policy validity interval are temporal, however:
// every live request re-samples the OS clock and re-evaluates policy_current
// against the current time for every provisioned role, so losing clock
// synchronization or policy validity after startup is reported without waiting
// for a restart. If the ready file is
// absent, unreadable, fails the strict record schema or process-identity check,
// names a different data directory, or a live lock holder does not match the
// record, live falls back to the disk derivation. The daemon evaluates its own
// start readiness with DiskOnly so it never reads a stale ready.json from an
// earlier process.
type LiveOptions struct {
	Clock func(uncertainty time.Duration) error
	// Now supplies the evaluation time for policy validity. A nil Now uses
	// the package clock (time.Now unless a test injects one).
	Now      func() time.Time
	DiskOnly bool
}

var liveEvaluationNow = struct {
	sync.RWMutex
	fn func() time.Time
}{}

// SetNowForTest replaces the evaluation time used for policy validity in live
// readiness and summary until the returned restore function is called. It is
// the test seam used to exercise not-yet-valid/valid/expired transitions
// without sleeping on the wall clock.
func SetNowForTest(fn func() time.Time) func() {
	liveEvaluationNow.Lock()
	old := liveEvaluationNow.fn
	liveEvaluationNow.fn = fn
	liveEvaluationNow.Unlock()
	return func() {
		liveEvaluationNow.Lock()
		liveEvaluationNow.fn = old
		liveEvaluationNow.Unlock()
	}
}

func evaluationTime(opts LiveOptions) time.Time {
	if opts.Now != nil {
		return opts.Now().UTC()
	}
	liveEvaluationNow.RLock()
	fn := liveEvaluationNow.fn
	liveEvaluationNow.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// Live evaluates the section 9.2 ready predicate read-only for the current
// mode and node roles.
func Live(dataDir string) (*LiveReport, error) {
	return LiveWithOptions(dataDir, LiveOptions{})
}

// LiveWithOptions is Live with an injectable clock sample.
func LiveWithOptions(dataDir string, opts LiveOptions) (*LiveReport, error) {
	if !opts.DiskOnly {
		if rt, ok := runtimeReadyReport(dataDir); ok {
			return refreshRuntimeReport(dataDir, rt, opts), nil
		}
	}
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mi, merr := delegationprovisioning.InspectManifest(dataDir, cfg.NodeID, keys.Sign, switches)
	report := &LiveReport{Version: ReportVersion, Roles: []string{}, Predicates: []Predicate{}, Source: "disk"}
	if merr != nil {
		report.Mode = ""
		report.State = "not_ready"
		report.Predicates = append(report.Predicates, predFail("mode_normal", "manifest: "+merr.Error()))
		report.Reason = report.Predicates[0].Detail
		return report, nil
	}
	report.Mode = string(mi.Mode)
	roles := mi.Roles
	for _, r := range roles {
		report.Roles = append(report.Roles, string(r))
	}
	if mi.Mode == delegationprovisioning.ModeUnprovisioned {
		// Default-off: ordinary node readiness is unchanged; there are no
		// protected delegation predicates to satisfy.
		report.Ready = true
		report.State = "ready"
		return report, nil
	}
	policyPub, policyKeyErr := cfg.PolicyPublicKey()
	policy, policyDigest, policyStructuralErr := policyStructuralReadOnly(dataDir, cfg, keys, policyPub, policyKeyErr)

	addPred := func(p Predicate) {
		report.Predicates = append(report.Predicates, p)
	}
	normal := mi.Mode == delegationprovisioning.ModeNormal
	if !normal {
		addPred(predFail("mode_normal", fmt.Sprintf("mode %s is not normal", mi.Mode)))
		if len(roles) > 0 {
			addPred(predFail("policy_current", fmt.Sprintf("mode %s is not normal", mi.Mode)))
		}
		for _, r := range roles {
			switch r {
			case delegationprovisioning.RoleSender:
				addPred(predFail("caller_activation_verified", fmt.Sprintf("mode %s is not normal", mi.Mode)))
			case delegationprovisioning.RoleIssuer:
				addPred(predFail("issuer_loaded", fmt.Sprintf("mode %s is not normal", mi.Mode)))
				addPred(predFail("status_loaded", fmt.Sprintf("mode %s is not normal", mi.Mode)))
				addPred(predFail("protection_audited", fmt.Sprintf("mode %s is not normal", mi.Mode)))
			case delegationprovisioning.RoleReceiver:
				addPred(predFail("receiver_loaded", fmt.Sprintf("mode %s is not normal", mi.Mode)))
				addPred(predFail("protection_audited", fmt.Sprintf("mode %s is not normal", mi.Mode)))
			}
		}
		report.Ready = false
		report.State = "not_ready"
		report.Reason = report.Predicates[0].Detail
		return report, nil
	}
	addPred(predPass("mode_normal"))
	// Policy structural/current checks and sender activation verification are
	// independent of the temporal validity window. Temporal validity is a
	// separate failure on policy_current and is re-evaluated on every request.
	var policyTemporalErr error
	if policyStructuralErr == nil && policy != nil {
		policyTemporalErr = policyWindowError(policy.IssuedAt, policy.NotAfter, evaluationTime(opts))
	}
	uncertainty := time.Duration(cfg.DelegationClockUncertaintyMS) * time.Millisecond
	if uncertainty <= 0 || uncertainty > delegationclock.MaxUncertainty {
		uncertainty = delegationclock.MaxUncertainty
	}
	clockFn := opts.Clock
	if clockFn == nil {
		clockFn = func(u time.Duration) error {
			_, err := delegationclock.SampleOSClock(u)
			return err
		}
	}
	if cerr := clockFn(uncertainty); cerr != nil {
		addPred(predFail("clock_synchronized", cerr.Error()))
	} else {
		addPred(predPass("clock_synchronized"))
	}

	protectionOK, protectionDetail := protectionAudited(dataDir, cfg, keys)
	if len(roles) > 0 {
		if policyStructuralErr != nil {
			addPred(predFail("policy_current", policyStructuralErr.Error()))
		} else if policyTemporalErr != nil {
			addPred(predFail("policy_current", policyTemporalErr.Error()))
		} else {
			addPred(predPass("policy_current"))
		}
	}
	for _, r := range roles {
		switch r {
		case delegationprovisioning.RoleSender:
			if policyStructuralErr != nil {
				addPred(predFail("caller_activation_verified", "policy unavailable: "+policyStructuralErr.Error()))
				break
			}
			if aerr := callerActivationVerified(dataDir, cfg, keys, policyPub, policy); aerr != nil {
				addPred(predFail("caller_activation_verified", aerr.Error()))
			} else {
				addPred(predPass("caller_activation_verified"))
			}
		case delegationprovisioning.RoleIssuer:
			if err := issuerLoaded(dataDir, cfg, keys, policyPub, policy, policyDigest, policyStructuralErr); err != nil {
				addPred(predFail("issuer_loaded", err.Error()))
			} else {
				addPred(predPass("issuer_loaded"))
			}
			if err := statusLoaded(dataDir, cfg, keys, policyPub, policy, policyDigest, policyStructuralErr); err != nil {
				addPred(predFail("status_loaded", err.Error()))
			} else {
				addPred(predPass("status_loaded"))
			}
			if protectionOK {
				addPred(predPass("protection_audited"))
			} else {
				addPred(predFail("protection_audited", protectionDetail))
			}
		case delegationprovisioning.RoleReceiver:
			if err := receiverLoaded(dataDir, cfg, keys, policyPub, policyDigest, policyStructuralErr); err != nil {
				addPred(predFail("receiver_loaded", err.Error()))
			} else {
				addPred(predPass("receiver_loaded"))
			}
			if protectionOK {
				addPred(predPass("protection_audited"))
			} else {
				addPred(predFail("protection_audited", protectionDetail))
			}
		}
	}
	ready := true
	for _, p := range report.Predicates {
		if p.Required && !p.OK {
			ready = false
			if report.Reason == "" {
				report.Reason = p.Name + ": " + p.Detail
			}
		}
	}
	report.Ready = ready
	if ready {
		report.State = "ready"
		report.Reason = ""
	} else {
		report.State = "not_ready"
	}
	return report, nil
}

func predPass(name string) Predicate {
	return Predicate{Name: name, Required: true, OK: true, Result: "pass"}
}

func predFail(name, detail string) Predicate {
	return Predicate{Name: name, Required: true, OK: false, Result: "fail", Detail: detail}
}

// policyStructuralReadOnly verifies the installed policy's authenticity,
// roster binding and consistency without applying the temporal validity
// window. The caller evaluates policyWindowError separately so activation can
// be verified even when the policy is not yet valid or has expired.
func policyStructuralReadOnly(dataDir string, cfg *config.Config, keys *identity.Keys, policyPub ed25519.PublicKey, policyPubErr error) (*delegationpolicy.Policy, string, error) {
	if !cfg.DelegationPolicyEnabled {
		return nil, "", errors.New("delegation_policy_enabled is false")
	}
	if policyPubErr != nil {
		return nil, "", fmt.Errorf("delegation_policy_key unusable: %v", policyPubErr)
	}
	if len(policyPub) != ed25519.PublicKeySize {
		return nil, "", errors.New("delegation_policy_key unusable")
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, "", fmt.Errorf("pinned roster keys: %v", err)
	}
	rs, err := roster.OpenStoreReadOnly(dataDir, kr)
	if err != nil {
		return nil, "", fmt.Errorf("roster store: %v", err)
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, "", errors.New("no roster installed")
	}
	digest, err := roster.Hash(raw)
	if err != nil {
		return nil, "", fmt.Errorf("roster digest: %v", err)
	}
	p, headDigest, err := inspectInstalledPolicyHead(dataDir, keys.Sign, policyPub)
	if err != nil {
		return nil, "", err
	}
	var pinnedRaw []byte
	if p.RosterSeq > 0 {
		if b, gerr := rs.Get(uint64(p.RosterSeq)); gerr == nil {
			pinnedRaw = b
		}
	}
	if err := delegationfirstprofile.CheckRosterPinsWithHistory(p, raw, r, pinnedRaw); err != nil {
		if p.RosterSeq != int64(r.Seq) || p.RosterDigest != digest {
			return nil, "", fmt.Errorf("stale_heads: installed policy does not match the installed roster: %v", err)
		}
		return nil, "", fmt.Errorf("policy roster pins: %v", err)
	}
	if err := delegationfirstprofile.CheckPolicy(p, r); err != nil {
		return nil, "", fmt.Errorf("policy is inconsistent with roster: %v", err)
	}
	return p, headDigest, nil
}

// inspectInstalledPolicyHead reads the installed policy head read-only and
// authenticates it against the pinned policy key and checkpoint. It does not
// decide whether the policy is current or temporally valid.
func inspectInstalledPolicyHead(dataDir string, nodeKey ed25519.PrivateKey, policyPub ed25519.PublicKey) (*delegationpolicy.Policy, string, error) {
	if len(policyPub) != ed25519.PublicKeySize {
		return nil, "", errors.New("delegation_policy_key unusable")
	}
	dir, cp := delegationprovisioning.StorePaths(dataDir, delegationprovisioning.StorePolicy)
	insp, err := delegationpolicy.InspectRecovery(dir, cp, nodeKey, policyPub)
	if err != nil {
		return nil, "", fmt.Errorf("policy store: %v", err)
	}
	if insp.Ahead {
		return nil, "", errors.New("policy store is ahead of its checkpoint (recovery pending)")
	}
	if insp.HeadSeq < 1 {
		return nil, "", errors.New("installed policy head is missing")
	}
	p, err := delegationpolicy.InspectPolicyAt(dir, cp, nodeKey, policyPub, insp.HeadSeq)
	if err != nil || p == nil {
		if err == nil {
			err = errors.New("installed policy head is missing")
		}
		return nil, "", fmt.Errorf("policy store: %v", err)
	}
	return p, insp.HeadDigest, nil
}

// policyWindowError enforces the policy validity interval:
// issued_at <= now <= not_after.
func policyWindowError(issuedAt, notAfter string, now time.Time) error {
	issued, err := ids.Parse(issuedAt)
	if err != nil || ids.Format(issued) != issuedAt {
		return errors.New("policy issued_at is not a canonical UTC timestamp")
	}
	end, err := ids.Parse(notAfter)
	if err != nil || ids.Format(end) != notAfter {
		return errors.New("policy not_after is not a canonical UTC timestamp")
	}
	if !issued.Before(end) {
		return errors.New("policy validity interval is empty")
	}
	now = now.UTC()
	if now.Before(issued) {
		return fmt.Errorf("policy not yet valid: issued_at %s is after now %s", issuedAt, ids.Format(now))
	}
	if now.After(end) {
		return fmt.Errorf("policy expired: not_after %s is before now %s", notAfter, ids.Format(now))
	}
	return nil
}

func callerActivationVerified(dataDir string, cfg *config.Config, keys *identity.Keys, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy) error {
	if len(policyPub) != ed25519.PublicKeySize || policy == nil {
		return errors.New("installed policy unavailable")
	}
	if err := delegationcaller.VerifyInstalledActivations(dataDir, cfg.NodeID, keys.Sign, policyPub, policy); err != nil {
		return fmt.Errorf("activation records: %v", err)
	}
	checked := 0
	for i := range policy.Rules {
		rule := &policy.Rules[i]
		if !rule.Enabled || rule.SubjectNode != cfg.NodeID {
			continue
		}
		checked++
		if _, _, err := delegationcaller.VerifyRuleActivation(dataDir, cfg.NodeID, keys.Sign, policyPub, policy, rule); err != nil {
			return fmt.Errorf("rule %q caller activation: %v", rule.RuleID, err)
		}
	}
	if checked == 0 {
		return errors.New("no enabled sender rule is installed")
	}
	return nil
}

func issuerRuleForNode(policy *delegationpolicy.Policy, cfg *config.Config) (*delegationpolicy.Rule, error) {
	if policy == nil {
		return nil, errors.New("installed policy unavailable")
	}
	var found *delegationpolicy.Rule
	for i := range policy.Rules {
		rule := &policy.Rules[i]
		if cfg.DelegationIssuerRuleID != "" {
			if rule.RuleID == cfg.DelegationIssuerRuleID {
				found = rule
				break
			}
			continue
		}
		if rule.Enabled && rule.Issuer == cfg.NodeID {
			if found != nil {
				return nil, errors.New("multiple enabled issuer rules for this node")
			}
			found = rule
		}
	}
	if found == nil {
		return nil, errors.New("no issuer rule configured for this node")
	}
	if !found.Enabled {
		return nil, fmt.Errorf("issuer rule %q is disabled", found.RuleID)
	}
	if found.Issuer != cfg.NodeID {
		return nil, fmt.Errorf("issuer rule %q does not name this node as issuer", found.RuleID)
	}
	return found, nil
}

func statusRuleForNode(policy *delegationpolicy.Policy, cfg *config.Config) (*delegationpolicy.Rule, error) {
	if policy == nil {
		return nil, errors.New("installed policy unavailable")
	}
	var found *delegationpolicy.Rule
	for i := range policy.Rules {
		rule := &policy.Rules[i]
		if cfg.DelegationStatusRuleID != "" {
			if rule.RuleID == cfg.DelegationStatusRuleID {
				found = rule
				break
			}
			continue
		}
		if rule.Enabled && rule.StatusNode == cfg.NodeID && rule.Issuer == rule.StatusNode {
			if found != nil {
				return nil, errors.New("multiple enabled status rules for this node")
			}
			found = rule
		}
	}
	if found == nil {
		return nil, errors.New("no status rule configured for this node")
	}
	if !found.Enabled {
		return nil, fmt.Errorf("status rule %q is disabled", found.RuleID)
	}
	if found.StatusNode != cfg.NodeID || found.Issuer != found.StatusNode {
		return nil, fmt.Errorf("status rule %q does not name this node as status_node", found.RuleID)
	}
	return found, nil
}

func issuerLoaded(dataDir string, cfg *config.Config, keys *identity.Keys, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, digest string, policyErr error) error {
	if !cfg.DelegationIssuerEnabled {
		return errors.New("delegation_issuer_enabled is false")
	}
	if policyErr != nil {
		return policyErr
	}
	rule, err := issuerRuleForNode(policy, cfg)
	if err != nil {
		return err
	}
	stagedMatches := func() bool {
		raw, rerr := os.ReadFile(filepath.Join(dataDir, "keys", "delegation-issuer.next.pub"))
		if rerr != nil {
			return false
		}
		p, perr := identity.ParseSignKey(strings.TrimSpace(string(raw)))
		return perr == nil && identity.SignKeyString(p) == rule.IssuerKey
	}
	key, err := identity.LoadEd25519(filepath.Join(dataDir, "keys", "delegation-issuer.ed25519"))
	if err != nil {
		if stagedMatches() {
			return fmt.Errorf("%w: issuer rule %q names the staged issuer key", delegationissuer.ErrIssuerKeyNotActivated, rule.RuleID)
		}
		return fmt.Errorf("issuer key not loaded: %v", err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if identity.SignKeyString(pub) != rule.IssuerKey {
		if stagedMatches() {
			return fmt.Errorf("%w: issuer rule %q names the staged issuer key", delegationissuer.ErrIssuerKeyNotActivated, rule.RuleID)
		}
		return fmt.Errorf("loaded issuer key does not match rule %q", rule.RuleID)
	}
	if pub.Equal(keys.Sign.Public().(ed25519.PublicKey)) {
		return errors.New("issuer key reuses the node signing key")
	}
	dir, cp := delegationprovisioning.StorePaths(dataDir, delegationprovisioning.StoreIssuance)
	insp, err := delegationissuance.InspectRecovery(dir, cp, keys.Sign)
	if err != nil {
		return fmt.Errorf("issuance store not loaded: %v", err)
	}
	if insp.Ahead {
		return errors.New("issuance store is ahead of its checkpoint (recovery pending)")
	}
	_ = policyPub
	_ = digest
	return nil
}

func statusLoaded(dataDir string, cfg *config.Config, keys *identity.Keys, policyPub ed25519.PublicKey, policy *delegationpolicy.Policy, digest string, policyErr error) error {
	if !cfg.DelegationStatusEnabled {
		return errors.New("delegation_status_enabled is false")
	}
	if policyErr != nil {
		return policyErr
	}
	rule, err := statusRuleForNode(policy, cfg)
	if err != nil {
		return err
	}
	statusPub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		return fmt.Errorf("status key: %v", err)
	}
	key, err := identity.LoadEd25519(filepath.Join(dataDir, "keys", "delegation-status.ed25519"))
	if err != nil {
		return fmt.Errorf("status key not loaded: %v", err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if identity.SignKeyString(pub) != rule.StatusKey || !pub.Equal(statusPub) {
		return fmt.Errorf("loaded status key does not match rule %q", rule.RuleID)
	}
	dir, cp := delegationprovisioning.StorePaths(dataDir, delegationprovisioning.StoreStatus)
	insp, err := delegationstatus.InspectRecovery(dir, cp, keys.Sign)
	if err != nil {
		return fmt.Errorf("status store not loaded: %v", err)
	}
	if insp.Ahead || insp.NeedsRecovery {
		return errors.New("status store needs recovery")
	}
	if insp.Config.Domain != policy.Domain || insp.Config.Issuer != rule.Issuer ||
		insp.Config.RuleID != rule.RuleID || insp.Config.StatusNode != cfg.NodeID ||
		insp.Config.StatusKID != identity.Fingerprint(statusPub) {
		return errors.New("status store genesis configuration does not match the installed policy")
	}
	_ = policyPub
	_ = digest
	return nil
}

func receiverLoaded(dataDir string, cfg *config.Config, keys *identity.Keys, policyPub ed25519.PublicKey, digest string, policyErr error) error {
	if !cfg.DelegationReceiverEnabled {
		return errors.New("delegation_receiver_enabled is false")
	}
	if !cfg.DelegationPolicyEnabled || !cfg.ProtectionEnabled {
		return errors.New("receiver requires delegation_policy_enabled and protection_enabled")
	}
	if policyErr != nil {
		return policyErr
	}
	_ = policyPub
	_ = digest
	for _, store := range []delegationprovisioning.StoreName{
		delegationprovisioning.StoreAudit, delegationprovisioning.StoreAvailability,
		delegationprovisioning.StoreAdmission, delegationprovisioning.StoreClock,
	} {
		si := inspectContainedStore(dataDir, keys.Sign, policyPub, store)
		label := roleLabelForStore(store)
		if !si.exists {
			return fmt.Errorf("receiver store %s is missing", label)
		}
		if si.err != nil {
			return fmt.Errorf("receiver store %s: %v", label, si.err)
		}
		if !si.inspected || si.ahead || si.needsRec {
			return fmt.Errorf("receiver store %s needs recovery", label)
		}
	}
	prot := inspectContainedStore(dataDir, keys.Sign, policyPub, delegationprovisioning.StoreProtection)
	if !prot.exists {
		return errors.New("protection store is missing")
	}
	if prot.err != nil {
		return fmt.Errorf("protection store: %v", prot.err)
	}
	if !prot.inspected || prot.ahead || prot.needsRec {
		return errors.New("protection store needs recovery")
	}
	return nil
}

func protectionAudited(dataDir string, cfg *config.Config, keys *identity.Keys) (bool, string) {
	dir := filepath.Join(dataDir, "state", "protection")
	cp := filepath.Join(dataDir, "protected", "protection.head")
	insp, err := delegationprotection.InspectRecovery(dir, cp, keys.Sign)
	if err != nil {
		return false, fmt.Sprintf("protection store: %v", err)
	}
	if insp.Ahead {
		return false, "protection store is ahead of its checkpoint (recovery pending)"
	}
	if insp.Head == nil {
		return false, "protection head is missing"
	}
	head := insp.Head
	if head.ReceiverNode != cfg.NodeID {
		return false, "protection head names another receiver node"
	}
	if !cfg.ProtectionEnabled && !delegationprovisioning.IsAllDisabled(head) {
		return false, "protection head is not all-disabled and protection_enabled is false"
	}
	adminDir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	auditInsp, aerr := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign)
	if aerr != nil {
		return false, fmt.Sprintf("admin audit unavailable: %v", aerr)
	}
	if auditInsp.Ahead {
		return false, "admin audit journal is ahead of its checkpoint (recovery pending)"
	}
	if verr := delegationprotection.VerifyHeadAuditRecords(insp.Previous, head, insp.HeadDigest, auditInsp.Records); verr != nil {
		return false, fmt.Sprintf("protection head audit: %v", verr)
	}
	return true, ""
}
