package delegationprovisioning

import (
	"crypto/ed25519"
	"fmt"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

// checkOSClockReader is a seam over delegationclock.CheckOSClockReader so
// unsupported-platform initialization can be exercised on every platform.
var checkOSClockReader = delegationclock.CheckOSClockReader

// Fault-injection seams for tests. They simulate a process crash at a
// production write boundary: after a manifest entry is durable and before its
// lifecycle event is appended, or after a lifecycle event is durable.
var (
	faultAfterManifestAppend func(Entry) error
	faultAfterLifecycleEvent func(Entry) error
)

func appendManifestEntry(m *Manifest, e Entry) (Entry, error) {
	entry, err := m.Append(e)
	if err != nil {
		return Entry{}, err
	}
	if faultAfterManifestAppend != nil {
		if err := faultAfterManifestAppend(entry); err != nil {
			return Entry{}, err
		}
	}
	return entry, nil
}

// InitOptions configures a provisioning init or resume.
type InitOptions struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	PolicyRaw       []byte
	Policy          *delegationpolicy.Policy
	ExpectPolicyKID string
	Roles           []Role
	Switches        Switches
	StatusRuleID    string
	IssuerRuleID    string
	Profile         string
	Warn            func(string)
}

// InitResult reports the completed manifest state.
type InitResult struct {
	Mode    Mode
	Roles   []Role
	Stores  []StoreName
	Entries []Entry
}

// NormalizePolicyKID accepts a policy key fingerprint or a canonical ed25519
// public key and returns the fingerprint form.
func NormalizePolicyKID(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if pub, err := identity.ParseSignKey(s); err == nil {
		return identity.Fingerprint(pub), nil
	}
	if !kidRE.MatchString(s) {
		return "", fmt.Errorf("%w: expected policy kid must be a sha256 fingerprint or ed25519 public key", ErrInvalid)
	}
	return s, nil
}

func verifyInitPolicy(opts InitOptions) (*delegationpolicy.Policy, []byte, string, error) {
	if len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, nil, "", fmt.Errorf("%w: policy public key is required", ErrInvalid)
	}
	raw := opts.PolicyRaw
	if len(raw) == 0 && opts.Policy != nil {
		var err error
		raw, err = jcs.Marshal(opts.Policy)
		if err != nil {
			return nil, nil, "", fmt.Errorf("%w: policy: %v", ErrInvalid, err)
		}
	}
	if len(raw) == 0 {
		return nil, nil, "", fmt.Errorf("%w: --policy signed policy document is required", ErrInvalid)
	}
	p, err := delegationpolicy.Verify(raw, opts.PolicyPublicKey)
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: policy verification: %w", ErrInvalid, err)
	}
	if p.Seq != 1 || p.Prev != "" {
		return nil, nil, "", fmt.Errorf("%w: initial provisioning requires the genesis policy at seq 1", ErrInvalid)
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, nil, "", fmt.Errorf("%w: policy digest: %v", ErrInvalid, err)
	}
	return p, raw, digest, nil
}

func authenticateInstalledRoster(opts InitOptions) (*roster.Roster, []byte, error) {
	cfg, err := config.Load(opts.DataDir)
	if err != nil {
		return nil, nil, err
	}
	if cfg.NodeID != opts.NodeID {
		return nil, nil, fmt.Errorf("%w: config node id %q does not match --node %q", ErrInvalid, cfg.NodeID, opts.NodeID)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, nil, fmt.Errorf("pinned roster keys: %w", err)
	}
	if err := kr.SuccessorWindowProblem(); err != nil {
		return nil, nil, err
	}
	rs, err := roster.OpenStore(opts.DataDir, kr)
	if err != nil {
		return nil, nil, fmt.Errorf("roster store: %w", err)
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, nil, fmt.Errorf("%w: no roster installed (a2a roster install <file>)", ErrInvalid)
	}
	node, ok := r.Lookup(opts.NodeID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: node %q is not in roster seq %d", ErrInvalid, opts.NodeID, r.Seq)
	}
	nodePub := opts.NodeKey.Public().(ed25519.PublicKey)
	if node.SignKey != identity.SignKeyString(nodePub) {
		return nil, nil, fmt.Errorf("%w: loaded node signing key does not match roster seq %d", ErrInvalid, r.Seq)
	}
	return r, raw, nil
}

func checkRolesInPolicy(p *delegationpolicy.Policy, nodeID string, roles []Role) error {
	for _, role := range roles {
		switch role {
		case RoleSender:
			found := false
			for i := range p.Rules {
				r := &p.Rules[i]
				if r.Enabled && r.SubjectNode == nodeID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%w: node %s is not subject_node of an enabled policy rule", ErrProfileViolation, nodeID)
			}
		case RoleIssuer:
			found := false
			for i := range p.Rules {
				r := &p.Rules[i]
				if r.Enabled && r.Issuer == nodeID && r.StatusNode == nodeID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%w: node %s is not issuer and status_node of an enabled policy rule", ErrProfileViolation, nodeID)
			}
		case RoleReceiver:
			found := false
			for i := range p.Rules {
				r := &p.Rules[i]
				if r.Enabled && r.AudienceNode == nodeID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%w: node %s is not audience_node of an enabled policy rule", ErrProfileViolation, nodeID)
			}
		}
	}
	return nil
}

// Init provisions an unprovisioned node or resumes an interrupted
// provisioning run. It also completes an established node whose admin audit
// stream is exactly behind its manifest by missing deterministic lifecycle
// events. Complete established nodes and later modes are refused.
func Init(opts InitOptions) (*InitResult, error) {
	if opts.DataDir == "" || !identity.ValidNodeID(opts.NodeID) || len(opts.NodeKey) != ed25519.PrivateKeySize ||
		len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: init requires data dir, node id, node key and policy key", ErrInvalid)
	}
	if err := checkOSClockReader(); err != nil {
		return nil, fmt.Errorf("protected delegation initialization requires an OS clock reader: %w", err)
	}
	profile := opts.Profile
	if profile == "" {
		profile = "first"
	}
	policyFP := identity.Fingerprint(opts.PolicyPublicKey)
	expect, err := NormalizePolicyKID(opts.ExpectPolicyKID)
	if err != nil {
		return nil, err
	}
	if expect == "" {
		return nil, fmt.Errorf("%w: --expect-policy-kid is required for initial provisioning", ErrInvalid)
	}
	if expect != policyFP {
		return nil, fmt.Errorf("%w: --expect-policy-kid does not match configured delegation_policy_key", ErrPolicyKeyChanged)
	}
	policy, policyRaw, policyDigest, err := verifyInitPolicy(opts)
	if err != nil {
		return nil, err
	}
	r, rosterRaw, err := authenticateInstalledRoster(opts)
	if err != nil {
		return nil, err
	}
	if err := delegationfirstprofile.CheckRosterPins(policy, rosterRaw, r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfileViolation, err)
	}
	if err := delegationfirstprofile.CheckPolicy(policy, r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProfileViolation, err)
	}
	if err := CheckStagingAvailable(opts.DataDir); err != nil {
		return nil, err
	}
	// Init is an operation-locked administrative mutation (the CLI holds
	// run/daemon.lock). Cleanup of abandoned write-ahead pending temporaries
	// is an explicit caller-owned step here; read-only inspections never
	// delete them.
	if err := delegationwriteahead.CleanupAbandonedTemps(opts.DataDir); err != nil {
		return nil, err
	}

	m, err := Open(opts.DataDir, opts.NodeID, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	var roles []Role
	recoverEstablished := false
	if m == nil {
		mode, derr := DeriveMode(nil, opts.DataDir, opts.Switches)
		if derr != nil {
			return nil, derr
		}
		if mode != ModeUnprovisioned {
			return nil, &ModeRefusal{Mode: mode}
		}
		roles, err = NormalizeRoles(deepCopyRoles(opts.Roles))
		if err != nil {
			return nil, err
		}
		if err := checkRolesInPolicy(policy, opts.NodeID, roles); err != nil {
			return nil, err
		}
		if len(roles) == 0 {
			return nil, fmt.Errorf("%w: --roles is required", ErrInvalid)
		}
		if err := CheckNode(NodeCheckOptions{
			DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
			Policy: policy, Roster: r, RosterRaw: rosterRaw, Mode: ModeNormal, Roles: roles,
			Switches: opts.Switches, StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
			Warn: opts.Warn,
		}); err != nil {
			return nil, err
		}
		storeOpts := StoreOptions{
			DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
			PolicyPublicKey: opts.PolicyPublicKey, PolicyRaw: policyRaw, Policy: policy,
			PolicyDigest: policyDigest, Profile: profile, StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
		}
		if hasRole(roles, RoleIssuer) {
			if _, err := issuerStatusRule(storeOpts); err != nil {
				return nil, err
			}
		}
		stores := StoresForRoles(roles)
		staged, serr := delegationcaller.ListStagedRequests(opts.DataDir, delegationcaller.VerifyRequestOptions{
			NodeID: opts.NodeID, NodeKey: opts.NodeKey, Roster: r, Policy: policy,
			Now: stagingNow(), Unexpired: true,
		})
		if serr != nil {
			return nil, serr
		}
		digests := make([]string, 0, len(staged))
		for _, item := range staged {
			digests = append(digests, item.Digest)
		}
		sort.Strings(digests)
		begin := Entry{
			Kind:                 KindBegin,
			Profile:              profile,
			Roles:                roleStrings(roles),
			PolicyKeyFingerprint: policyFP,
			PolicyDigest:         policyDigest,
			StagedRequestDigests: digests,
			IntendedStores:       storeStrings(stores),
		}
		m, err = NewManifest(opts.DataDir, opts.NodeID, opts.NodeKey)
		if err != nil {
			return nil, err
		}
		if _, err := appendManifestEntry(m, begin); err != nil {
			return nil, err
		}
		if err := ReconcileStagedRequests(m, opts.DataDir, opts.NodeID, opts.NodeKey, r, policy); err != nil {
			return nil, err
		}
	} else {
		for _, w := range m.Warnings() {
			if opts.Warn != nil {
				opts.Warn(w)
			}
		}
		begin := m.Begin()
		if begin.PolicyKeyFingerprint != policyFP {
			return nil, fmt.Errorf("%w: manifest policy key %s does not match configured delegation_policy_key %s",
				ErrPolicyKeyChanged, begin.PolicyKeyFingerprint, policyFP)
		}
		if expect != begin.PolicyKeyFingerprint {
			return nil, fmt.Errorf("%w: --expect-policy-kid does not match the manifest", ErrPolicyKeyChanged)
		}
		if begin.PolicyDigest != policyDigest {
			return nil, fmt.Errorf("%w: manifest policy digest %s does not match the supplied policy %s",
				ErrPolicyKeyChanged, begin.PolicyDigest, policyDigest)
		}
		beginRoles, rerr := rolesFromStrings(begin.Roles)
		if rerr != nil {
			return nil, fmt.Errorf("%w: %w: %v", ErrInconsistent, ErrStorageIntegrityFailure, rerr)
		}
		if len(opts.Roles) > 0 {
			reqRoles, rerr := NormalizeRoles(deepCopyRoles(opts.Roles))
			if rerr != nil {
				return nil, rerr
			}
			if strings.Join(roleStrings(reqRoles), ",") != strings.Join(roleStrings(beginRoles), ",") {
				return nil, fmt.Errorf("%w: --roles does not match the begin entry", ErrInconsistent)
			}
		}
		roles = beginRoles
		if err := checkRolesInPolicy(policy, opts.NodeID, roles); err != nil {
			return nil, err
		}
		mode, derr := DeriveMode(m, opts.DataDir, opts.Switches)
		if derr != nil {
			return nil, derr
		}
		if mode == ModeProvisioning || mode == ModeNormal {
			prot, perr := LoadProtectionHead(opts.DataDir, opts.NodeKey)
			if perr != nil {
				return nil, fmt.Errorf("%w: %w: protection head: %w", ErrInconsistent, ErrStorageIntegrityFailure, perr)
			}
			if err := CheckNode(NodeCheckOptions{
				DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
				Policy: policy, Roster: r, RosterRaw: rosterRaw, Mode: ModeNormal, Roles: roles,
				Protection: prot, Switches: opts.Switches,
				StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
				Warn: opts.Warn,
			}); err != nil {
				return nil, fmt.Errorf("%w: %w: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
			}
		}
		switch mode {
		case ModeProvisioning:
			if err := ReconcileStagedRequests(m, opts.DataDir, opts.NodeID, opts.NodeKey, r, policy); err != nil {
				return nil, err
			}
		case ModeNormal:
			if err := ReconcileStagedRequests(m, opts.DataDir, opts.NodeID, opts.NodeKey, r, policy); err != nil {
				return nil, err
			}
			recoverEstablished = true
		default:
			return nil, &ModeRefusal{Mode: mode}
		}
	}
	begin := m.Begin()
	if begin.PolicyDigest == "" && policyDigest != "" {
		// A manifest created without the digest cannot be resumed safely: the
		// digest is part of the signed bootstrap evidence.
		return nil, fmt.Errorf("%w: begin entry lacks the policy digest", ErrPolicyKeyChanged)
	}
	storeOpts := StoreOptions{
		DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey,
		PolicyPublicKey: opts.PolicyPublicKey, PolicyRaw: policyRaw, Policy: policy,
		PolicyDigest: policyDigest, Profile: begin.Profile, StatusRuleID: opts.StatusRuleID, IssuerRuleID: opts.IssuerRuleID,
	}
	if hasRole(roles, RoleIssuer) {
		if _, err := issuerStatusRule(storeOpts); err != nil {
			return nil, err
		}
	}
	if recoverEstablished {
		return recoverEstablishedInit(m, storeOpts)
	}
	if err := verifyInventoryForResumption(m, storeOpts); err != nil {
		return nil, err
	}
	// Bootstrap order (section 5.1): the admin audit store is created before the
	// policy store and every other store; right after its own store_created
	// entry is recorded, lifecycle events for begin and every store_created
	// recorded so far are backfilled from the signed manifest.
	if !m.hasStoreCreated(StoreAdminAudit) {
		digest, err := EnsureStoreForResumption(storeOpts, StoreAdminAudit)
		if err != nil {
			return nil, err
		}
		if _, err := appendManifestEntry(m, Entry{Kind: KindStoreCreated, Store: string(StoreAdminAudit), GenesisHeadDigest: digest}); err != nil {
			return nil, err
		}
	}
	if _, err := reconcileLifecycleAudit(m, storeOpts); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	// Every lifecycle transition after the bootstrap prefix writes its signed
	// pending record before the manifest entry, appends the recorded event
	// bytes and removes the pending record only after publication completes.
	for _, s := range begin.IntendedStores {
		name := StoreName(s)
		if name == StoreAdminAudit || m.hasStoreCreated(name) {
			continue
		}
		var digest string
		if name == StorePolicy {
			digest, err = ensurePolicyGenesisAudited(m, storeOpts, policy, policyDigest)
		} else {
			digest, err = EnsureStoreForResumption(storeOpts, name)
		}
		if err != nil {
			return nil, err
		}
		if _, err := publishLifecycleTransition(m, storeOpts, Entry{Kind: KindStoreCreated, Store: s, GenesisHeadDigest: digest}); err != nil {
			return nil, err
		}
	}
	if _, err := reconcileLifecycleAudit(m, storeOpts); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	if err := syncAuditPolicy(m, storeOpts, policy, policyDigest); err != nil {
		return nil, err
	}
	if err := CrossCheckStores(m, storeOpts); err != nil {
		return nil, err
	}
	if m.Last().Kind != KindEstablished {
		if _, err := publishLifecycleTransition(m, storeOpts, Entry{Kind: KindEstablished}); err != nil {
			return nil, err
		}
		if err := CrossCheckStores(m, storeOpts); err != nil {
			return nil, err
		}
	}
	return initResult(m), nil
}

// recoverEstablishedInit completes an established node whose admin audit
// stream is exactly behind its manifest by missing lifecycle_transition events
// authorized by signed pending records. A manifest ahead of the audit with no
// pending record (rolled back administrative history), an audit ahead of the
// manifest, conflicting event bytes or any other cross-check failure refuses
// without modifying storage.
func recoverEstablishedInit(m *Manifest, opts StoreOptions) (*InitResult, error) {
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	if !lstatExists(dir) || !lstatExists(cp) {
		return nil, fmt.Errorf("%w: %w: missing admin audit store", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	plan, err := planLifecycleAudit(m, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	if !plan.hasWork() {
		if plan.existing == len(m.entries) {
			return nil, &ModeRefusal{Mode: ModeNormal}
		}
		return nil, fmt.Errorf("%w: %w: incomplete lifecycle events without recovery work", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	if err := verifyStoresAndPolicyExceptLifecycle(m, opts, plan.records); err != nil {
		return nil, err
	}
	if err := applyLifecyclePlan(m, opts, plan); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	if err := CrossCheckStores(m, opts); err != nil {
		return nil, err
	}
	return initResult(m), nil
}

func initResult(m *Manifest) *InitResult {
	begin := m.Begin()
	res := &InitResult{Mode: m.Mode(), Stores: []StoreName{}, Entries: m.Entries()}
	for _, r := range begin.Roles {
		res.Roles = append(res.Roles, Role(r))
	}
	for _, s := range begin.IntendedStores {
		res.Stores = append(res.Stores, StoreName(s))
	}
	return res
}

func hasRole(roles []Role, want Role) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

func openAdminAuditStream(opts StoreOptions) (*delegationadminaudit.Stream, error) {
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	if !lstatExists(dir) || !lstatExists(cp) {
		return nil, fmt.Errorf("%w: %w: missing admin audit store", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	s, err := delegationadminaudit.Open(dir, cp, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: admin audit: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	return s, nil
}

// syncAuditLifecycle resolves authorized pending lifecycle publication and
// verifies the admin audit stream's lifecycle_transition events match the
// manifest.
func syncAuditLifecycle(m *Manifest, opts StoreOptions) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest for admin audit", ErrInvalid)
	}
	_, err := reconcileLifecycleAudit(m, opts)
	return err
}

// syncAuditPolicy ensures the admin audit stream contains the exact genesis
// policy_installation event through the audited installation path.
func syncAuditPolicy(m *Manifest, opts StoreOptions, policy *delegationpolicy.Policy, policyDigest string) error {
	if m == nil || policy == nil {
		return fmt.Errorf("%w: missing manifest or policy for admin audit", ErrInvalid)
	}
	_, err := ensurePolicyGenesisAudited(m, opts, policy, policyDigest)
	return err
}

// syncAudit makes the admin audit stream match the manifest: lifecycle
// transition events are backfilled in manifest order, and the policy
// installation event for the genesis policy exists.
func syncAudit(m *Manifest, opts StoreOptions, policy *delegationpolicy.Policy, policyDigest string) error {
	if err := syncAuditLifecycle(m, opts); err != nil {
		return err
	}
	return syncAuditPolicy(m, opts, policy, policyDigest)
}

func deepCopyRoles(in []Role) []Role { return append([]Role(nil), in...) }

func roleStrings(roles []Role) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = string(r)
	}
	return out
}

func storeStrings(stores []StoreName) []string {
	out := make([]string, len(stores))
	for i, s := range stores {
		out[i] = string(s)
	}
	return out
}
