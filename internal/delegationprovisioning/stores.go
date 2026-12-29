package delegationprovisioning

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// StoreName identifies one durable artifact of the provisioning lifecycle.
type StoreName string

const (
	StorePolicy       StoreName = "policy"
	StoreAdminAudit   StoreName = "admin_audit"
	StoreProtection   StoreName = "protection"
	StoreStatus       StoreName = "status"
	StoreIssuance     StoreName = "issuance"
	StoreIntents      StoreName = "intents"
	StoreAudit        StoreName = "audit"
	StoreAdmission    StoreName = "admission"
	StoreAvailability StoreName = "availability"
	StoreClock        StoreName = "clock"
)

// storeOrder is the deterministic order used to list intended stores and to
// create and inspect them: the admin audit store first (section 5.1
// bootstrap), then the policy store and role-specific stores in the recovery
// order of design section 5.2.
var storeOrder = []StoreName{
	StoreAdminAudit, StorePolicy, StoreProtection, StoreStatus, StoreIssuance, StoreIntents,
	StoreAudit, StoreAdmission, StoreAvailability, StoreClock,
}

// StoresForRoles returns the intended stores for roles in canonical order: the
// admin audit and policy stores for every role; intents for sender;
// protection, status and issuance for issuer; protection, receiver audit,
// admission, availability and clock for receiver.
func StoresForRoles(roles []Role) []StoreName {
	norm, err := NormalizeRoles(roles)
	if err != nil {
		return nil
	}
	have := map[StoreName]bool{StorePolicy: true, StoreAdminAudit: true}
	for _, r := range norm {
		switch r {
		case RoleSender:
			have[StoreIntents] = true
		case RoleIssuer:
			have[StoreProtection] = true
			have[StoreStatus] = true
			have[StoreIssuance] = true
		case RoleReceiver:
			have[StoreProtection] = true
			have[StoreAudit] = true
			have[StoreAdmission] = true
			have[StoreAvailability] = true
			have[StoreClock] = true
		}
	}
	var out []StoreName
	for _, s := range storeOrder {
		if have[s] {
			out = append(out, s)
		}
	}
	return out
}

func knownStoreName(s StoreName) bool {
	for _, known := range storeOrder {
		if s == known {
			return true
		}
	}
	return false
}

func storePaths(dataDir string, s StoreName) (dir, cp string) {
	switch s {
	case StorePolicy:
		return filepath.Join(dataDir, "state", "delegation-policy"), filepath.Join(dataDir, "protected", "delegation-policy.head")
	case StoreAdminAudit:
		return filepath.Join(dataDir, "state", "delegation-admin-audit"), filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	case StoreProtection:
		return filepath.Join(dataDir, "state", "protection"), filepath.Join(dataDir, "protected", "protection.head")
	case StoreStatus:
		return filepath.Join(dataDir, "state", "delegation-status"), filepath.Join(dataDir, "protected", "delegation-status.head")
	case StoreIssuance:
		return filepath.Join(dataDir, "state", "delegation-issuance"), filepath.Join(dataDir, "protected", "delegation-issuance.head")
	case StoreIntents:
		return intentsPaths(dataDir)
	case StoreAudit:
		return filepath.Join(dataDir, "state", "delegation-audit"), filepath.Join(dataDir, "protected", "delegation-audit.head")
	case StoreAdmission:
		return filepath.Join(dataDir, "state", "delegation-admission"), filepath.Join(dataDir, "protected", "delegation-admission.head")
	case StoreAvailability:
		return filepath.Join(dataDir, "state", "delegation-availability"), filepath.Join(dataDir, "protected", "delegation-availability.head")
	case StoreClock:
		return filepath.Join(dataDir, "state", "delegation-clock"), filepath.Join(dataDir, "protected", "delegation-clock.head")
	}
	return "", ""
}

func lstatExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func storeArtifactExists(dataDir string, s StoreName) bool {
	dir, cp := storePaths(dataDir, s)
	if lstatExists(dir) || lstatExists(cp) {
		return true
	}
	if s == StoreAdmission {
		if lstatExists(cp+".rejections") || lstatExists(cp+".outcomes") || lstatExists(cp+".fences") {
			return true
		}
	}
	return false
}

// StoreOptions supplies the node facts needed to create and inspect stores.
type StoreOptions struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	PolicyRaw       []byte
	Policy          *delegationpolicy.Policy
	PolicyDigest    string
	Profile         string
	StatusRuleID    string
	IssuerRuleID    string
}

type storeInspection struct {
	exists  bool
	genesis bool
	empty   bool
	digest  string
	err     error
}

func inspectStore(opts StoreOptions, name StoreName) storeInspection {
	if !storeArtifactExists(opts.DataDir, name) {
		return storeInspection{exists: false}
	}
	fail := func(err error) storeInspection {
		return storeInspection{exists: true, err: fmt.Errorf("%w: store %s: %w", ErrStorageIntegrityFailure, name, err)}
	}
	dir, cp := storePaths(opts.DataDir, name)
	switch name {
	case StorePolicy:
		if len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
			return fail(errors.New("missing policy public key"))
		}
		insp, err := delegationpolicy.Inspect(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if err != nil {
			return fail(err)
		}
		if insp.Seq == 0 {
			return storeInspection{exists: true, genesis: false, empty: true, digest: GenesisDigest}
		}
		return storeInspection{exists: true, genesis: insp.Seq == 1, digest: insp.FirstDigest}
	case StoreAdminAudit:
		insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		empty := len(insp.Records) == 0
		return storeInspection{exists: true, genesis: empty, empty: empty, digest: delegationadminaudit.GenesisLink}
	case StoreProtection:
		rev, first, change, err := delegationprotection.InspectGenesisChange(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		policy, err := policyForStoreExpectation(opts)
		if err != nil {
			return fail(err)
		}
		if change == nil || change.Revision != 1 || change.Domain != policy.Domain ||
			change.ReceiverNode != opts.NodeID || change.DefaultState != delegationprotection.Disabled ||
			len(change.Rules) != 0 {
			return fail(fmt.Errorf("%w: protection genesis is not the expected all-disabled profile for node %s and domain %s",
				ErrInconsistent, opts.NodeID, policy.Domain))
		}
		return storeInspection{exists: true, genesis: rev == 1, digest: first}
	case StoreStatus:
		cfg, first, count, err := delegationstatus.InspectGenesis(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		want, err := expectedStatusConfig(opts)
		if err != nil {
			return fail(err)
		}
		if cfg != want {
			return fail(fmt.Errorf("%w: status genesis config does not match the verified policy", ErrInconsistent))
		}
		return storeInspection{exists: true, genesis: count == 1, digest: first}
	case StoreIssuance:
		seq, err := delegationissuance.InspectGenesis(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		return storeInspection{exists: true, genesis: seq == 0, empty: seq == 0, digest: GenesisDigest}
	case StoreIntents:
		exists, genesis, digest, err := inspectIntentsStore(opts.DataDir, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		if !exists {
			return storeInspection{exists: false}
		}
		return storeInspection{exists: true, genesis: genesis, empty: genesis, digest: digest}
	case StoreAudit:
		records, err := delegationaudit.Inspect(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		empty := len(records) == 0
		return storeInspection{exists: true, genesis: empty, empty: empty, digest: delegationaudit.GenesisLink}
	case StoreAdmission:
		total, err := delegationadmission.InspectGenesis(dir, cp, opts.NodeKey, nil)
		if err != nil {
			return fail(err)
		}
		return storeInspection{exists: true, genesis: total == 0, empty: total == 0, digest: GenesisDigest}
	case StoreAvailability:
		seq, err := delegationavailability.InspectGenesis(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		return storeInspection{exists: true, genesis: seq == 0, empty: seq == 0, digest: GenesisDigest}
	case StoreClock:
		seq, pending, err := delegationclock.InspectGenesis(dir, cp, opts.NodeKey)
		if err != nil {
			return fail(err)
		}
		return storeInspection{exists: true, genesis: seq == 0 && !pending, digest: delegationclock.GenesisDigest()}
	}
	return fail(errors.New("unknown store"))
}

func policyForStoreExpectation(opts StoreOptions) (*delegationpolicy.Policy, error) {
	if opts.Policy != nil {
		return opts.Policy, nil
	}
	if len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("missing policy public key")
	}
	dir, cp := storePaths(opts.DataDir, StorePolicy)
	insp, err := delegationpolicy.Inspect(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return nil, fmt.Errorf("expected policy: %w", err)
	}
	if insp.First == nil {
		return nil, errors.New("expected policy is missing")
	}
	return insp.First, nil
}

func expectedStatusConfig(opts StoreOptions) (delegationstatus.Config, error) {
	policy, err := policyForStoreExpectation(opts)
	if err != nil {
		return delegationstatus.Config{}, err
	}
	ruleOpts := opts
	ruleOpts.Policy = policy
	rule, err := issuerStatusRule(ruleOpts)
	if err != nil {
		return delegationstatus.Config{}, err
	}
	statusPub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		return delegationstatus.Config{}, fmt.Errorf("%w: status key: %v", ErrInvalid, err)
	}
	return delegationstatus.Config{
		Domain: policy.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: rule.StatusNode, StatusKID: identity.Fingerprint(statusPub),
	}, nil
}

func issuerStatusRule(opts StoreOptions) (*delegationpolicy.Rule, error) {
	if opts.Policy == nil {
		return nil, fmt.Errorf("%w: policy is required to construct the issuer status store", ErrInvalid)
	}
	var found *delegationpolicy.Rule
	for i := range opts.Policy.Rules {
		r := &opts.Policy.Rules[i]
		if !r.Enabled {
			continue
		}
		if r.Issuer == opts.NodeID && r.StatusNode == opts.NodeID {
			if found != nil {
				return nil, fmt.Errorf("%w: multiple enabled issuer status rules for node %s", ErrInvalid, opts.NodeID)
			}
			found = r
		}
	}
	if found == nil {
		return nil, fmt.Errorf("%w: policy has no enabled rule where node %s is issuer and status_node", ErrInvalid, opts.NodeID)
	}
	if opts.StatusRuleID != "" && opts.StatusRuleID != found.RuleID {
		return nil, fmt.Errorf("%w: configured delegation_status_rule_id %q does not match policy rule %q", ErrInvalid, opts.StatusRuleID, found.RuleID)
	}
	if opts.IssuerRuleID != "" && opts.IssuerRuleID != found.RuleID {
		return nil, fmt.Errorf("%w: configured delegation_issuer_rule_id %q does not match policy rule %q", ErrInvalid, opts.IssuerRuleID, found.RuleID)
	}
	return found, nil
}

func createStore(opts StoreOptions, name StoreName) error {
	if err := ensureProtectedDir(opts.DataDir); err != nil {
		return err
	}
	dir, cp := storePaths(opts.DataDir, name)
	pub := opts.NodeKey.Public().(ed25519.PublicKey)
	switch name {
	case StorePolicy:
		if len(opts.PolicyPublicKey) != ed25519.PublicKeySize || len(opts.PolicyRaw) == 0 || opts.Policy == nil {
			return fmt.Errorf("%w: policy store requires a signed policy and pinned policy key", ErrInvalid)
		}
		s, err := delegationpolicy.CreateStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if err != nil {
			return err
		}
		if _, err := s.Install(opts.PolicyRaw, opts.PolicyPublicKey); err != nil {
			return err
		}
		return nil
	case StoreAdminAudit:
		s, err := delegationadminaudit.Create(dir, cp, opts.NodeKey)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreProtection:
		if opts.Policy == nil || opts.Policy.Domain == "" {
			return fmt.Errorf("%w: protection genesis requires a verified policy domain", ErrInvalid)
		}
		raw, err := delegationprotection.Sign(&delegationprotection.Change{
			V: 1, Type: delegationprotection.ChangeType, Domain: opts.Policy.Domain,
			ReceiverNode: opts.NodeID, Revision: 1, PrevDigest: delegationprotection.GenesisDigest,
			DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{},
			IssuedAt: ids.Now(), KeyID: identity.Fingerprint(pub),
		}, opts.NodeKey)
		if err != nil {
			return err
		}
		s, err := delegationprotection.CreateStore(dir, cp, opts.NodeKey, raw)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreStatus:
		rule, err := issuerStatusRule(opts)
		if err != nil {
			return err
		}
		statusPub, err := identity.ParseSignKey(rule.StatusKey)
		if err != nil {
			return fmt.Errorf("%w: status key: %v", ErrInvalid, err)
		}
		cfg := delegationstatus.Config{
			Domain: opts.Policy.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
			StatusNode: rule.StatusNode, StatusKID: identity.Fingerprint(statusPub),
		}
		s, err := delegationstatus.CreateStore(dir, cp, opts.NodeKey, cfg)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreIssuance:
		s, err := delegationissuance.CreateStore(dir, cp, opts.NodeKey)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreIntents:
		return createIntentsStore(opts.DataDir, opts.NodeKey)
	case StoreAudit:
		s, err := delegationaudit.Create(dir, cp, opts.NodeKey)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreAdmission:
		auditDir, auditCP := storePaths(opts.DataDir, StoreAudit)
		audit, err := delegationaudit.Open(auditDir, auditCP, opts.NodeKey)
		if err != nil {
			return fmt.Errorf("admission requires receiver audit: %w", err)
		}
		s, err := delegationadmission.Create(dir, cp, opts.NodeKey, audit)
		if err != nil {
			_ = audit.Close()
			return err
		}
		if err := s.Close(); err != nil {
			_ = audit.Close()
			return err
		}
		return audit.Close()
	case StoreAvailability:
		s, err := delegationavailability.CreateStore(dir, cp, opts.NodeKey)
		if err != nil {
			return err
		}
		return s.Close()
	case StoreClock:
		m, err := delegationclock.Create(dir, cp, opts.NodeKey)
		if err != nil {
			return err
		}
		return m.Close()
	}
	return fmt.Errorf("unknown store %q", name)
}

func ensurePolicyStore(opts StoreOptions) (string, error) {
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
	insp := inspectStore(opts, StorePolicy)
	if !insp.exists {
		if err := createStore(opts, StorePolicy); err != nil {
			return "", err
		}
		insp = inspectStore(opts, StorePolicy)
	}
	if insp.err != nil {
		if errors.Is(insp.err, delegationpolicy.ErrStorageRollback) {
			// Complete an interrupted Install: the verified policy document is
			// durable while the signed checkpoint still names the previous head.
			// Verify the outstanding document read-only under the pinned policy
			// key and require it to equal the policy digest recorded in the
			// signed begin before the recovery-capable opener may advance the
			// checkpoint.
			if err := verifyOutstandingPolicy(opts, expected); err != nil {
				return "", err
			}
			dir, cp := storePaths(opts.DataDir, StorePolicy)
			s, oerr := delegationpolicy.OpenStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
			if oerr != nil {
				return "", fmt.Errorf("%w: policy store recovery: %w", ErrStorageIntegrityFailure, oerr)
			}
			head, herr := s.VerifiedHead()
			if herr != nil {
				return "", fmt.Errorf("%w: policy store recovery: %w", ErrStorageIntegrityFailure, herr)
			}
			if head == nil {
				return "", fmt.Errorf("%w: %w: recovered policy store has no head", ErrInconsistent, ErrStorageIntegrityFailure)
			}
			d, derr := head.Digest()
			if derr != nil || head.Seq != 1 || d != expected {
				return "", fmt.Errorf("%w: %w: recovered policy head does not match the signed begin policy", ErrInconsistent, ErrStorageIntegrityFailure)
			}
			insp = inspectStore(opts, StorePolicy)
		}
	}
	if insp.err != nil {
		return "", insp.err
	}
	if insp.empty {
		// Complete an interrupted policy store creation by installing the signed
		// genesis policy as sequence 1.
		dir, cp := storePaths(opts.DataDir, StorePolicy)
		s, err := delegationpolicy.OpenStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
		if err != nil {
			return "", err
		}
		_, installErr := s.Install(opts.PolicyRaw, opts.PolicyPublicKey)
		if installErr != nil {
			return "", installErr
		}
		insp = inspectStore(opts, StorePolicy)
		if insp.err != nil {
			return "", insp.err
		}
	}
	if !insp.genesis {
		return "", fmt.Errorf("%w: policy store already contains a longer chain", ErrInconsistent)
	}
	if insp.digest != expected {
		return "", fmt.Errorf("%w: policy store genesis digest %s does not match the selected policy %s", ErrInconsistent, insp.digest, expected)
	}
	return insp.digest, nil
}

func verifyOutstandingPolicy(opts StoreOptions, expected string) error {
	dir, cp := storePaths(opts.DataDir, StorePolicy)
	outstanding, err := delegationpolicy.InspectOutstanding(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return fmt.Errorf("%w: policy store recovery inspection: %w", ErrStorageIntegrityFailure, err)
	}
	if outstanding == nil {
		return fmt.Errorf("%w: %w: policy store has no outstanding document", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	digest, derr := outstanding.Digest()
	if derr != nil || outstanding.Seq != 1 || digest != expected {
		return fmt.Errorf("%w: %w: outstanding policy head does not match the signed begin policy", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	return nil
}

// EnsureStoreForResumption returns the genesis digest of an intended store
// that has no store_created entry yet. It creates an absent store, accepts an
// existing complete genesis signed by this node key, and refuses anything
// else.
func EnsureStoreForResumption(opts StoreOptions, name StoreName) (string, error) {
	if name == StorePolicy {
		return ensurePolicyStore(opts)
	}
	insp := inspectStore(opts, name)
	if !insp.exists {
		if err := createStore(opts, name); err != nil {
			return "", err
		}
		insp = inspectStore(opts, name)
		if !insp.exists || insp.err != nil || !insp.genesis {
			return "", fmt.Errorf("%w: created store %s is not genesis: %w", ErrInconsistent, name, insp.err)
		}
		return insp.digest, nil
	}
	if insp.err != nil {
		return "", insp.err
	}
	if !insp.genesis {
		return "", fmt.Errorf("%w: store %s already contains entries", ErrInconsistent, name)
	}
	return insp.digest, nil
}

// VerifyRecordedStores checks each store_created entry against the store on
// disk read-only: the store must exist and its genesis head digest must equal
// the recorded digest.
func VerifyRecordedStores(m *Manifest, opts StoreOptions) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	for _, e := range m.entries {
		if e.Kind != KindStoreCreated {
			continue
		}
		name := StoreName(e.Store)
		if !knownStoreName(name) {
			return fmt.Errorf("%w: %w: unknown recorded store %q", ErrInconsistent, ErrStorageIntegrityFailure, name)
		}
		insp := inspectStore(opts, name)
		if !insp.exists {
			return fmt.Errorf("%w: missing recorded store %s", ErrInconsistent, name)
		}
		if insp.err != nil {
			return fmt.Errorf("%w: %w", ErrInconsistent, insp.err)
		}
		if insp.digest != e.GenesisHeadDigest {
			return fmt.Errorf("%w: %w: recorded genesis digest for store %s does not match", ErrInconsistent, ErrStorageIntegrityFailure, name)
		}
	}
	return nil
}

func rolesFromStrings(in []string) ([]Role, error) {
	roles := make([]Role, 0, len(in))
	for _, s := range in {
		roles = append(roles, Role(s))
	}
	return NormalizeRoles(roles)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa, bb := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

func verifyInventoryStructure(m *Manifest) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	begin := m.Begin()
	roles, err := rolesFromStrings(begin.Roles)
	if err != nil {
		return fmt.Errorf("%w: %w: begin roles: %v", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	expected := StoresForRoles(roles)
	if !sameStringSet(begin.IntendedStores, storeStrings(expected)) {
		return fmt.Errorf("%w: %w: begin intended stores %v do not match the role inventory %v",
			ErrInconsistent, ErrStorageIntegrityFailure, begin.IntendedStores, storeStrings(expected))
	}
	for _, e := range m.entries {
		if e.Kind == KindStoreCreated && !containsString(storeStrings(expected), e.Store) {
			return fmt.Errorf("%w: %w: store_created names %q outside the role inventory", ErrInconsistent, ErrStorageIntegrityFailure, e.Store)
		}
	}
	for _, s := range expected {
		if !m.hasStoreCreated(s) {
			return fmt.Errorf("%w: missing recorded store %s", ErrInconsistent, s)
		}
	}
	return nil
}

func scanUnrecordedArtifacts(m *Manifest, dataDir string) error {
	begin := m.Begin()
	intended := map[StoreName]bool{}
	for _, s := range begin.IntendedStores {
		intended[StoreName(s)] = true
	}
	for _, name := range storeOrder {
		if storeArtifactExists(dataDir, name) && !intended[name] {
			return fmt.Errorf("%w: %w: unrecorded store %s", ErrInconsistent, ErrStorageIntegrityFailure, name)
		}
	}
	knownStateDirs := map[string]bool{}
	knownCheckpoints := map[string]StoreName{}
	for _, name := range storeOrder {
		dir, cp := storePaths(dataDir, name)
		knownStateDirs[filepath.Base(dir)] = true
		knownCheckpoints[filepath.Base(cp)] = name
		if name == StoreAdmission {
			knownCheckpoints[filepath.Base(cp)+".rejections"] = name
			knownCheckpoints[filepath.Base(cp)+".outcomes"] = name
			knownCheckpoints[filepath.Base(cp)+".fences"] = name
		}
	}
	if entries, err := os.ReadDir(filepath.Join(dataDir, "state")); err == nil {
		for _, e := range entries {
			name := e.Name()
			if name != "protection" && !strings.HasPrefix(name, "delegation-") {
				continue
			}
			base := name
			for _, suffix := range []string{".lock", ".previous"} {
				if trimmed := strings.TrimSuffix(base, suffix); trimmed != base {
					base = trimmed
					break
				}
			}
			if !knownStateDirs[name] && !knownStateDirs[base] {
				return fmt.Errorf("%w: %w: unrecorded store artifact state/%s", ErrInconsistent, ErrStorageIntegrityFailure, name)
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if entries, err := os.ReadDir(filepath.Join(dataDir, "protected")); err == nil {
		for _, e := range entries {
			name := e.Name()
			if isPolicyWorkstationFile(name) {
				continue
			}
			switch name {
			case "provisioning.json", "provisioning.json.next", "admin-pending", "caller-requests", "caller-activations":
				continue
			}
			if store, ok := knownCheckpoints[name]; ok {
				if !intended[store] {
					return fmt.Errorf("%w: %w: unrecorded store %s", ErrInconsistent, ErrStorageIntegrityFailure, store)
				}
				continue
			}
			base := name
			if trimmed := strings.TrimSuffix(base, ".lock"); trimmed != base {
				base = trimmed
			}
			if store, ok := knownCheckpoints[base]; ok {
				if !intended[store] {
					return fmt.Errorf("%w: %w: unrecorded store %s", ErrInconsistent, ErrStorageIntegrityFailure, store)
				}
				continue
			}
			if strings.HasSuffix(name, ".head") || strings.Contains(name, ".head.") {
				return fmt.Errorf("%w: %w: unrecorded store artifact protected/%s", ErrInconsistent, ErrStorageIntegrityFailure, name)
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// verifyInventoryForResumption checks the role-derived inventory before init
// creates or records anything. It permits intended stores that are not yet
// recorded (genesis acceptance happens when they are ensured) but refuses
// recorded stores that are missing and any unrecorded non-intended store.
func verifyInventoryForResumption(m *Manifest, opts StoreOptions) error {
	if m == nil {
		return fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	begin := m.Begin()
	roles, err := rolesFromStrings(begin.Roles)
	if err != nil {
		return fmt.Errorf("%w: %w: begin roles: %v", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	expected := StoresForRoles(roles)
	if !sameStringSet(begin.IntendedStores, storeStrings(expected)) {
		return fmt.Errorf("%w: %w: begin intended stores %v do not match the role inventory %v",
			ErrInconsistent, ErrStorageIntegrityFailure, begin.IntendedStores, storeStrings(expected))
	}
	for _, e := range m.entries {
		if e.Kind == KindStoreCreated && !containsString(storeStrings(expected), e.Store) {
			return fmt.Errorf("%w: %w: store_created names %q outside the role inventory", ErrInconsistent, ErrStorageIntegrityFailure, e.Store)
		}
	}
	if err := VerifyRecordedStores(m, opts); err != nil {
		return err
	}
	if err := scanUnrecordedArtifacts(m, opts.DataDir); err != nil {
		return err
	}
	// Validate any already-present unrecorded genesis before init mutates the
	// manifest or admin audit. The policy store's interrupted-install state is
	// completed later by ensurePolicyStore using its verified document.
	for _, s := range expected {
		if m.hasStoreCreated(s) || !storeArtifactExists(opts.DataDir, s) {
			continue
		}
		insp := inspectStore(opts, s)
		if s == StorePolicy && insp.err != nil && errors.Is(insp.err, delegationpolicy.ErrStorageRollback) {
			expected := m.Begin().PolicyDigest
			if expected == "" {
				expected = opts.PolicyDigest
			}
			if err := verifyOutstandingPolicy(opts, expected); err != nil {
				return err
			}
			continue
		}
		if insp.err != nil {
			return insp.err
		}
		if !insp.genesis {
			if s == StorePolicy && insp.empty {
				continue
			}
			return fmt.Errorf("%w: store %s already contains entries", ErrInconsistent, s)
		}
	}
	return nil
}

// inspectPolicy returns the read-only policy store inspection.
func inspectPolicy(opts StoreOptions) (*delegationpolicy.StoreInspection, error) {
	dir, cp := storePaths(opts.DataDir, StorePolicy)
	return delegationpolicy.Inspect(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
}

// CrossCheckStores runs the local cross-checks of section 4.5 read-only:
// exact role-derived inventory, recorded store genesis digests, manifest to
// lifecycle-event correspondence and the policy_installation event. It never
// repairs storage.
func CrossCheckStores(m *Manifest, opts StoreOptions) error {
	if err := checkOSClockReader(); err != nil {
		return fmt.Errorf("protected delegation cross-check requires an OS clock reader: %w", err)
	}
	if err := verifyInventoryStructure(m); err != nil {
		return err
	}
	if err := scanUnrecordedArtifacts(m, opts.DataDir); err != nil {
		return err
	}
	if err := VerifyRecordedStores(m, opts); err != nil {
		return err
	}
	dir, cp := storePaths(opts.DataDir, StoreAdminAudit)
	if !lstatExists(dir) || !lstatExists(cp) {
		return fmt.Errorf("%w: %w: missing admin audit store", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	records, err := delegationadminaudit.Inspect(dir, cp, opts.NodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: admin audit: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	if err := VerifyLifecycleEvents(m.entries, records); err != nil {
		return fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	return crossCheckStoresRest(m, opts, records)
}

// crossCheckStoresRest validates everything except the manifest-to-lifecycle
// event correspondence. It is shared by CrossCheckStores and by init recovery,
// which validates the lifecycle prefix read-only before appending missing
// events.
func crossCheckStoresRest(m *Manifest, opts StoreOptions, records []delegationadminaudit.Record) error {
	begin := m.Begin()
	if begin.PolicyDigest == "" {
		return fmt.Errorf("%w: %w: begin lacks policy digest", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	insp, err := inspectPolicy(opts)
	if err != nil {
		return fmt.Errorf("%w: %w: policy store: %w", ErrInconsistent, ErrStorageIntegrityFailure, err)
	}
	if insp.Seq < 1 || insp.First == nil || insp.FirstDigest != begin.PolicyDigest {
		return fmt.Errorf("%w: %w: policy store genesis does not match begin policy digest", ErrInconsistent, ErrStorageIntegrityFailure)
	}
	nodePub := opts.NodeKey.Public().(ed25519.PublicKey)
	if err := VerifyPolicyInstallationEvent(records, insp.First, m.NodeID(), identity.Fingerprint(nodePub), begin.PolicyDigest); err != nil {
		return fmt.Errorf("%w: %w", ErrInconsistent, err)
	}
	return nil
}

// verifyStoresAndPolicyExceptLifecycle validates the inventory, recorded
// stores and policy/audit evidence other than the manifest-to-lifecycle event
// correspondence, read-only.
func verifyStoresAndPolicyExceptLifecycle(m *Manifest, opts StoreOptions, records []delegationadminaudit.Record) error {
	if err := verifyInventoryStructure(m); err != nil {
		return err
	}
	if err := scanUnrecordedArtifacts(m, opts.DataDir); err != nil {
		return err
	}
	if err := VerifyRecordedStores(m, opts); err != nil {
		return err
	}
	return crossCheckStoresRest(m, opts, records)
}

func (m *Manifest) hasStoreCreated(name StoreName) bool {
	if m == nil {
		return false
	}
	for _, e := range m.entries {
		if e.Kind == KindStoreCreated && e.Store == string(name) {
			return true
		}
	}
	return false
}

// StatusKeyFromNode returns the status key fingerprint init records when a
// status key file exists, or the node key fingerprint otherwise.
func StatusKeyFromNode(dataDir string, nodeKey ed25519.PrivateKey) (string, error) {
	pub := nodeKey.Public().(ed25519.PublicKey)
	keyPath := filepath.Join(dataDir, "keys", "delegation-status.ed25519")
	if _, err := os.Lstat(keyPath); err != nil {
		if os.IsNotExist(err) {
			return identity.Fingerprint(pub), nil
		}
		return "", err
	}
	key, err := identity.LoadEd25519(keyPath)
	if err != nil {
		return "", err
	}
	return identity.Fingerprint(key.Public().(ed25519.PublicKey)), nil
}
