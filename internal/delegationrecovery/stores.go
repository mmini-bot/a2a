package delegationrecovery

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

const (
	labelAdminAudit    = "admin-audit"
	labelPolicy        = "policy"
	labelProtection    = "protection"
	labelStatus        = "status"
	labelIssuance      = "issuance"
	labelIntents       = "intents"
	labelReceiverAudit = "receiver-audit"
	labelAdmission     = "admission"
	labelAvailability  = "availability"
	labelClock         = "clock"
)

func canonicalRecoveryLabel(store string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(store)) {
	case "admin-audit", "admin_audit":
		return labelAdminAudit, true
	case "policy":
		return labelPolicy, true
	case "protection":
		return labelProtection, true
	case "status":
		return labelStatus, true
	case "issuance":
		return labelIssuance, true
	case "intents":
		return labelIntents, true
	case "receiver-audit", "receiver_audit", "audit", "delegation-audit":
		return labelReceiverAudit, true
	case "admission":
		return labelAdmission, true
	case "availability":
		return labelAvailability, true
	case "clock":
		return labelClock, true
	}
	return "", false
}

func storePaths(dataDir, label string) (dir, cp string) {
	switch label {
	case labelPolicy:
		return filepath.Join(dataDir, "state", "delegation-policy"), filepath.Join(dataDir, "protected", "delegation-policy.head")
	case labelAdminAudit:
		return filepath.Join(dataDir, "state", "delegation-admin-audit"), filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	case labelProtection:
		return filepath.Join(dataDir, "state", "protection"), filepath.Join(dataDir, "protected", "protection.head")
	case labelStatus:
		return filepath.Join(dataDir, "state", "delegation-status"), filepath.Join(dataDir, "protected", "delegation-status.head")
	case labelIssuance:
		return filepath.Join(dataDir, "state", "delegation-issuance"), filepath.Join(dataDir, "protected", "delegation-issuance.head")
	case labelIntents:
		return filepath.Join(dataDir, "state", "delegation-intents"), filepath.Join(dataDir, "protected", "delegation-intents.head")
	case labelReceiverAudit:
		return filepath.Join(dataDir, "state", "delegation-audit"), filepath.Join(dataDir, "protected", "delegation-audit.head")
	case labelAdmission:
		return filepath.Join(dataDir, "state", "delegation-admission"), filepath.Join(dataDir, "protected", "delegation-admission.head")
	case labelAvailability:
		return filepath.Join(dataDir, "state", "delegation-availability"), filepath.Join(dataDir, "protected", "delegation-availability.head")
	case labelClock:
		return filepath.Join(dataDir, "state", "delegation-clock"), filepath.Join(dataDir, "protected", "delegation-clock.head")
	}
	return "", ""
}

type storeState struct {
	checkpointSeq     uint64
	checkpointDigest  string
	headSeq           uint64
	headDigest        string
	ahead             bool
	needsRecovery     bool
	prefixDigests     []string
	genesisDigest     string
	predecessorSeq    uint64
	predecessorDigest string
	journals          []storeJournalState
}

type storeJournalState struct {
	name             string
	checkpointSeq    uint64
	checkpointDigest string
	headSeq          uint64
	headDigest       string
	ahead            bool
	needsRecovery    bool
	prefixDigests    []string
	genesisDigest    string
}

type storeAdapter struct {
	label                   string
	inspect                 func() (*storeState, error)
	inspectForPendingRecord func() (*storeState, error)
	recover                 func() error
}

func (a *storeAdapter) inspectPending() (*storeState, error) {
	if a.inspectForPendingRecord != nil {
		return a.inspectForPendingRecord()
	}
	return a.inspect()
}

func wrapStoreInspectError(label string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w: store %s: %w", delegationprovisioning.ErrInconsistent,
		delegationprovisioning.ErrStorageIntegrityFailure, label, err)
}

func policyFirstForRecovery(opts *Options) (*delegationpolicy.Policy, error) {
	dir, cp := storePaths(opts.DataDir, labelPolicy)
	insp, err := delegationpolicy.Inspect(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
	if err != nil {
		return nil, wrapStoreInspectError(labelPolicy, err)
	}
	p := insp.First
	if p == nil {
		p = insp.Head
	}
	if p == nil {
		return nil, fmt.Errorf("%w: %w: policy store has no installed policy",
			delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure)
	}
	return p, nil
}

func statusConfigForRecovery(opts *Options) (delegationstatus.Config, error) {
	p, err := policyFirstForRecovery(opts)
	if err != nil {
		return delegationstatus.Config{}, err
	}
	var rule *delegationpolicy.Rule
	var disabled *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Issuer != opts.NodeID || r.StatusNode != opts.NodeID {
			continue
		}
		if opts.StatusRuleID != "" && opts.StatusRuleID != r.RuleID {
			continue
		}
		if r.Enabled {
			if rule != nil {
				return delegationstatus.Config{}, fmt.Errorf("%w: multiple enabled issuer status rules for node %s",
					delegationprovisioning.ErrInvalid, opts.NodeID)
			}
			rule = r
		} else if disabled == nil {
			disabled = r
		}
	}
	if rule == nil {
		// Contained/released policy may disable the issuer's rule; the status
		// store genesis config still names that rule so pending issuance
		// records resolve in P4 without issuer or status keys.
		rule = disabled
	}
	if rule == nil {
		return delegationstatus.Config{}, fmt.Errorf("%w: policy has no enabled rule where node %s is issuer and status_node",
			delegationprovisioning.ErrInvalid, opts.NodeID)
	}
	if opts.StatusRuleID != "" && opts.StatusRuleID != rule.RuleID {
		return delegationstatus.Config{}, fmt.Errorf("%w: configured delegation_status_rule_id %q does not match policy rule %q",
			delegationprovisioning.ErrInvalid, opts.StatusRuleID, rule.RuleID)
	}
	if opts.IssuerRuleID != "" && opts.IssuerRuleID != rule.RuleID {
		return delegationstatus.Config{}, fmt.Errorf("%w: configured delegation_issuer_rule_id %q does not match policy rule %q",
			delegationprovisioning.ErrInvalid, opts.IssuerRuleID, rule.RuleID)
	}
	statusPub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		return delegationstatus.Config{}, fmt.Errorf("%w: status key: %v", delegationprovisioning.ErrInvalid, err)
	}
	return delegationstatus.Config{
		Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: rule.StatusNode, StatusKID: identity.Fingerprint(statusPub),
	}, nil
}

func buildStoreAdapters(opts *Options) map[string]*storeAdapter {
	out := make(map[string]*storeAdapter, 10)
	out[labelPolicy] = &storeAdapter{
		label: labelPolicy,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelPolicy)
			insp, err := delegationpolicy.InspectRecovery(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelPolicy, err)
			}
			return &storeState{
				checkpointSeq: uint64(insp.CheckpointSeq), checkpointDigest: insp.CheckpointDigest,
				headSeq: uint64(insp.HeadSeq), headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelPolicy)
			s, err := delegationpolicy.OpenStore(dir, cp, opts.NodeKey, opts.PolicyPublicKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelProtection] = &storeAdapter{
		label: labelProtection,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelProtection)
			insp, err := delegationprotection.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelProtection, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelProtection)
			s, err := delegationprotection.OpenStore(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelStatus] = &storeAdapter{
		label: labelStatus,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelStatus)
			insp, err := delegationstatus.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelStatus, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.NeedsRecovery,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			cfg, err := statusConfigForRecovery(opts)
			if err != nil {
				return err
			}
			dir, cp := storePaths(opts.DataDir, labelStatus)
			s, err := delegationstatus.OpenStore(dir, cp, opts.NodeKey, cfg)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelIssuance] = &storeAdapter{
		label: labelIssuance,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelIssuance)
			insp, err := delegationissuance.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelIssuance, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelIssuance)
			s, err := delegationissuance.OpenStore(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelIntents] = &storeAdapter{
		label: labelIntents,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelIntents)
			insp, err := delegationintents.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelIntents, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelIntents)
			s, err := delegationintents.OpenStore(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelReceiverAudit] = &storeAdapter{
		label: labelReceiverAudit,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelReceiverAudit)
			insp, err := delegationaudit.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelReceiverAudit, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelReceiverAudit)
			s, err := delegationaudit.Open(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	out[labelAdmission] = &storeAdapter{
		label: labelAdmission,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelAdmission)
			insp, err := delegationadmission.InspectRecovery(dir, cp, opts.NodeKey, nil)
			if err != nil {
				return nil, wrapStoreInspectError(labelAdmission, err)
			}
			journals := make([]storeJournalState, 0, len(insp.Journals))
			for _, j := range insp.Journals {
				journals = append(journals, storeJournalState{
					name:          j.Name,
					checkpointSeq: j.CheckpointSeq, checkpointDigest: j.CheckpointDigest,
					headSeq: j.HeadSeq, headDigest: j.HeadDigest,
					ahead: j.Ahead, needsRecovery: j.NeedsRecovery,
					prefixDigests: j.PrefixDigests, genesisDigest: j.GenesisDigest,
				})
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.NeedsRecovery,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
				journals: journals,
			}, nil
		},
		recover: func() error {
			auditDir, auditCP := storePaths(opts.DataDir, labelReceiverAudit)
			audit, err := delegationaudit.Open(auditDir, auditCP, opts.NodeKey)
			if err != nil {
				return err
			}
			dir, cp := storePaths(opts.DataDir, labelAdmission)
			profile := opts.Profile
			if profile == "" {
				profile = "first"
			}
			s, err := delegationadmission.OpenWithOptions(dir, cp, opts.NodeKey, audit,
				delegationadmission.WithLocalNode(opts.NodeID),
				delegationadmission.WithProfile(profile))
			if err != nil {
				_ = audit.Close()
				return err
			}
			closeErr := s.Close()
			auditErr := audit.Close()
			if closeErr != nil {
				return closeErr
			}
			return auditErr
		},
	}
	out[labelAvailability] = &storeAdapter{
		label: labelAvailability,
		inspect: func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelAvailability)
			insp, err := delegationavailability.InspectRecovery(dir, cp, opts.NodeKey)
			if err != nil {
				return nil, wrapStoreInspectError(labelAvailability, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
			}, nil
		},
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelAvailability)
			s, err := delegationavailability.OpenStore(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return s.Close()
		},
	}
	clockInspect := func(requirePredecessor bool) func() (*storeState, error) {
		return func() (*storeState, error) {
			dir, cp := storePaths(opts.DataDir, labelClock)
			var insp *delegationclock.RecoveryInspection
			var err error
			if requirePredecessor {
				insp, err = delegationclock.InspectRecoveryRequiringPredecessor(dir, cp, opts.NodeKey)
			} else {
				insp, err = delegationclock.InspectRecovery(dir, cp, opts.NodeKey)
			}
			if err != nil {
				return nil, wrapStoreInspectError(labelClock, err)
			}
			return &storeState{
				checkpointSeq: insp.CheckpointSeq, checkpointDigest: insp.CheckpointDigest,
				headSeq: insp.HeadSeq, headDigest: insp.HeadDigest,
				ahead: insp.Ahead, needsRecovery: insp.Ahead,
				prefixDigests: insp.PrefixDigests, genesisDigest: insp.GenesisDigest,
				predecessorSeq: insp.PredecessorSeq, predecessorDigest: insp.PredecessorDigest,
			}, nil
		}
	}
	out[labelClock] = &storeAdapter{
		label:                   labelClock,
		inspect:                 clockInspect(false),
		inspectForPendingRecord: clockInspect(true),
		recover: func() error {
			dir, cp := storePaths(opts.DataDir, labelClock)
			m, err := delegationclock.Open(dir, cp, opts.NodeKey)
			if err != nil {
				return err
			}
			return m.Close()
		},
	}
	return out
}

func checkStatePrefix(st *storeState, seq uint64, digest string) error {
	if seq == 0 {
		if st.genesisDigest != "" && digest == st.genesisDigest {
			return nil
		}
		return fmt.Errorf("%w: storage_recovery target seq 0 digest does not prefix store journal", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	if seq > st.headSeq {
		return fmt.Errorf("%w: storage_recovery target seq %d is beyond journal head %d", delegationprovisioning.ErrStorageIntegrityFailure, seq, st.headSeq)
	}
	if seq <= uint64(len(st.prefixDigests)) && st.prefixDigests[seq-1] != "" {
		if st.prefixDigests[seq-1] == digest {
			return nil
		}
		return fmt.Errorf("%w: storage_recovery target seq %d digest does not prefix store journal", delegationprovisioning.ErrStorageIntegrityFailure, seq)
	}
	if seq == st.headSeq && digest == st.headDigest {
		return nil
	}
	if seq == st.checkpointSeq && digest == st.checkpointDigest {
		return nil
	}
	if st.predecessorDigest != "" && seq == st.predecessorSeq && digest == st.predecessorDigest {
		return nil
	}
	return fmt.Errorf("%w: storage_recovery target seq %d digest does not prefix store journal", delegationprovisioning.ErrStorageIntegrityFailure, seq)
}

func checkJournalStatePrefix(j storeJournalState, seq uint64, digest string) error {
	if seq == 0 {
		if j.genesisDigest != "" && digest == j.genesisDigest {
			return nil
		}
		return fmt.Errorf("%w: storage_recovery target seq 0 digest does not prefix journal %s", delegationprovisioning.ErrStorageIntegrityFailure, j.name)
	}
	if seq > j.headSeq {
		return fmt.Errorf("%w: storage_recovery target seq %d is beyond journal %s head %d", delegationprovisioning.ErrStorageIntegrityFailure, seq, j.name, j.headSeq)
	}
	if seq <= uint64(len(j.prefixDigests)) && j.prefixDigests[seq-1] != "" {
		if j.prefixDigests[seq-1] == digest {
			return nil
		}
		return fmt.Errorf("%w: storage_recovery target seq %d digest does not prefix journal %s", delegationprovisioning.ErrStorageIntegrityFailure, seq, j.name)
	}
	if seq == j.headSeq && digest == j.headDigest {
		return nil
	}
	if seq == j.checkpointSeq && digest == j.checkpointDigest {
		return nil
	}
	return fmt.Errorf("%w: storage_recovery target seq %d digest does not prefix journal %s", delegationprovisioning.ErrStorageIntegrityFailure, seq, j.name)
}

func checkRecoveryTargets(st *storeState, loc delegationwriteahead.Locator) error {
	if len(st.journals) == 0 {
		if err := checkStatePrefix(st, loc.FromSeq, loc.FromDigest); err != nil {
			return err
		}
		return checkStatePrefix(st, loc.ToSeq, loc.ToDigest)
	}
	if len(loc.Journals) == 0 {
		// Legacy single-target admission record: validate it against the
		// primary journal's aggregate view.
		if err := checkStatePrefix(st, loc.FromSeq, loc.FromDigest); err != nil {
			return err
		}
		return checkStatePrefix(st, loc.ToSeq, loc.ToDigest)
	}
	if len(loc.Journals) != len(st.journals) {
		return fmt.Errorf("%w: storage_recovery admission journal target count does not match store", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	byName := map[string]storeJournalState{}
	for _, j := range st.journals {
		byName[j.name] = j
	}
	seen := map[string]bool{}
	matchedTop := false
	for _, jt := range loc.Journals {
		j, ok := byName[jt.Journal]
		if !ok || seen[jt.Journal] {
			return fmt.Errorf("%w: storage_recovery names unknown or duplicate journal %q", delegationprovisioning.ErrStorageIntegrityFailure, jt.Journal)
		}
		seen[jt.Journal] = true
		if err := checkJournalStatePrefix(j, jt.FromSeq, jt.FromDigest); err != nil {
			return err
		}
		if err := checkJournalStatePrefix(j, jt.ToSeq, jt.ToDigest); err != nil {
			return err
		}
		if jt.FromSeq == loc.FromSeq && jt.FromDigest == loc.FromDigest &&
			jt.ToSeq == loc.ToSeq && jt.ToDigest == loc.ToDigest {
			matchedTop = true
		}
	}
	for name := range byName {
		if !seen[name] {
			return fmt.Errorf("%w: storage_recovery is missing journal %q", delegationprovisioning.ErrStorageIntegrityFailure, name)
		}
	}
	if !matchedTop {
		return fmt.Errorf("%w: storage_recovery target does not match any admission journal target", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	return nil
}

func recoveryStateBeyondRecord(st *storeState, loc delegationwriteahead.Locator) bool {
	if len(st.journals) == 0 {
		return st.headSeq > loc.ToSeq || st.headSeq == loc.ToSeq && st.headDigest != loc.ToDigest
	}
	if len(loc.Journals) == 0 {
		return st.headSeq > loc.ToSeq || st.headSeq == loc.ToSeq && st.headDigest != loc.ToDigest
	}
	byName := map[string]storeJournalState{}
	for _, j := range st.journals {
		byName[j.name] = j
	}
	for _, jt := range loc.Journals {
		j, ok := byName[jt.Journal]
		if !ok {
			return true
		}
		if j.headSeq > jt.ToSeq || j.headSeq == jt.ToSeq && j.headDigest != jt.ToDigest {
			return true
		}
	}
	return false
}
