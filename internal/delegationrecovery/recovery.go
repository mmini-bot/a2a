// Package delegationrecovery implements the single ordered recovery sequence
// P1-P6 of Stage 4.1 operator enablement section 5.2. Daemon startup and the
// offline `a2a protected recover --admin` command share this implementation.
package delegationrecovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

var (
	ErrAdminOperationIncomplete = delegationprovisioning.ErrAdminOperationIncomplete
	ErrUnsupportedLocator       = delegationprovisioning.ErrUnsupportedLocator
	ErrConflict                 = delegationadminaudit.ErrConflict
	ErrStorageIntegrityFailure  = delegationprovisioning.ErrStorageIntegrityFailure
	ErrProvisioningIncomplete   = delegationprovisioning.ErrProvisioningIncomplete
)

// P6Context is passed to the pluggable P6 pass hooks.
type P6Context struct {
	DataDir string
	NodeID  string
	Mode    delegationprovisioning.Mode
	NodeKey ed25519.PrivateKey
	Policy  *delegationpolicy.Policy
	Pass    int
}

// OutstandingReporter is the explicit hook interface later slices implement
// to report outstanding intent or evidence work to release/retirement.
type OutstandingReporter interface {
	Outstanding(ctx *P6Context) (outstanding bool, err error)
}

// ErrIntentUnresolved is the refusal code for outstanding sender intent or
// evidence work that blocks release or retirement (including an open conflict
// that requires `a2a send --close-conflict`). Later-slice hooks return this
// error or an outstanding boolean to exercise the refusal path.
var ErrIntentUnresolved = errors.New("intent_unresolved")

// P6Hooks are the pluggable P6 pass hooks of design section 5.2. The real
// automatic-mutation, intent and evidence subsystems arrive in later slices;
// nil hooks report no work, so the pass loop stabilizes after one pass.
// IntentOutstanding is evaluated by release/retirement predicates after the E
// pass; it reports non-final or conflict intents without inventing a
// reconciliation implementation here.
type P6Hooks struct {
	AutomaticMutations     func(ctx *P6Context) (changed bool, err error)
	IntentReconciliation   func(ctx *P6Context) (transitioned bool, err error)
	EvidenceReconciliation func(ctx *P6Context) (outstanding bool, err error)
	IntentOutstanding      func(ctx *P6Context) (outstanding bool, err error)
}

// Options configures recovery for one node.
type Options struct {
	DataDir         string
	NodeID          string
	NodeKey         ed25519.PrivateKey
	PolicyPublicKey ed25519.PublicKey
	Profile         string
	StatusRuleID    string
	IssuerRuleID    string
	Switches        delegationprovisioning.Switches
	Warn            func(string)
	Hooks           P6Hooks
}

// Result reports the completed recovery.
type Result struct {
	Mode            string   `json:"mode"`
	Recovered       []string `json:"recovered,omitempty"`
	PendingResolved []string `json:"pending_resolved,omitempty"`
	P6Passes        int      `json:"p6_passes,omitempty"`
}

type state struct {
	mode           delegationprovisioning.Mode
	manifest       *delegationprovisioning.Manifest
	recoverySet    map[string]bool
	pending        []delegationwriteahead.Pending
	storageRecords map[string][]*delegationwriteahead.Pending
	adminInspect   *delegationadminaudit.Inspection
	policy         *delegationpolicy.Policy
	result         *Result
}

func (s *state) warn(opts *Options, format string, args ...any) {
	if opts.Warn != nil {
		opts.Warn(fmt.Sprintf(format, args...))
	}
}

func (s *state) recordRecovered(label string) {
	for _, v := range s.result.Recovered {
		if v == label {
			return
		}
	}
	s.result.Recovered = append(s.result.Recovered, label)
}

func (s *state) recordPendingResolved(kind string) {
	s.result.PendingResolved = append(s.result.PendingResolved, kind)
}

// PreflightAdminAudit performs the read-only administrative audit inspection
// required before any recovery-capable manifest or store opener may mutate
// storage. An existing store must verify read-only, allowing a journal ahead of
// its checkpoint but refusing corrupt or rolled-back storage. When both the
// audit directory and checkpoint are missing, the signed manifest is inspected
// read-only: if it records the admin audit store or is past provisioning, the
// store's total loss refuses before any manifest promotion or discard.
// Legitimate pre-bootstrap absence remains allowed.
func PreflightAdminAudit(dataDir string, nodeKey ed25519.PrivateKey) error {
	if dataDir == "" || len(nodeKey) != ed25519.PrivateKeySize {
		return delegationprovisioning.ErrInvalid
	}
	adminDir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	_, dirErr := os.Stat(adminDir)
	_, cpErr := os.Stat(adminCP)
	for _, err := range []error{dirErr, cpErr} {
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("%w: %w: admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
	}
	if dirErr == nil || cpErr == nil {
		if _, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, nodeKey); err != nil {
			return fmt.Errorf("%w: %w: admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		return nil
	}
	established, err := delegationprovisioning.InspectAdminAuditEstablished(dataDir, nodeKey)
	if err != nil {
		return fmt.Errorf("%w: %w: admin audit manifest preflight: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if established {
		return fmt.Errorf("%w: %w: admin audit store is missing after the manifest recorded it",
			delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure)
	}
	return nil
}

func roleLabels(stores []delegationprovisioning.StoreName) map[string]bool {
	out := map[string]bool{}
	for _, st := range stores {
		switch st {
		case delegationprovisioning.StoreAdminAudit:
			out[labelAdminAudit] = true
		case delegationprovisioning.StorePolicy:
			out[labelPolicy] = true
		case delegationprovisioning.StoreProtection:
			out[labelProtection] = true
		case delegationprovisioning.StoreStatus:
			out[labelStatus] = true
		case delegationprovisioning.StoreIssuance:
			out[labelIssuance] = true
		case delegationprovisioning.StoreIntents:
			out[labelIntents] = true
		case delegationprovisioning.StoreAudit:
			out[labelReceiverAudit] = true
		case delegationprovisioning.StoreAdmission:
			out[labelAdmission] = true
		case delegationprovisioning.StoreAvailability:
			out[labelAvailability] = true
		case delegationprovisioning.StoreClock:
			out[labelClock] = true
		}
	}
	out[labelAdminAudit] = true
	out[labelPolicy] = true
	return out
}

func p1(opts *Options) (*state, error) {
	if opts == nil || opts.DataDir == "" || !identity.ValidNodeID(opts.NodeID) ||
		len(opts.NodeKey) != ed25519.PrivateKeySize {
		return nil, delegationprovisioning.ErrInvalid
	}
	// Read-only admin audit preflight precedes any recovery-capable manifest
	// opener so corrupt or rolled-back audit leaves storage untouched.
	if err := PreflightAdminAudit(opts.DataDir, opts.NodeKey); err != nil {
		return nil, err
	}
	m, err := delegationprovisioning.Open(opts.DataDir, opts.NodeID, opts.NodeKey)
	if err != nil {
		return nil, err
	}
	if m == nil {
		mode, derr := delegationprovisioning.DeriveMode(nil, opts.DataDir, opts.Switches)
		if derr != nil {
			return nil, derr
		}
		if mode != delegationprovisioning.ModeUnprovisioned {
			return nil, &delegationprovisioning.ModeRefusal{Mode: mode}
		}
		return &state{mode: mode, result: &Result{Mode: string(mode)}}, nil
	}
	if opts.Profile == "" {
		opts.Profile = m.Begin().Profile
	}
	if opts.Profile == "" {
		opts.Profile = "first"
	}
	if opts.Warn != nil {
		for _, w := range m.Warnings() {
			opts.Warn("warning: " + w)
		}
	}
	if len(opts.PolicyPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: delegation policy public key is required for protected recovery",
			delegationprovisioning.ErrPolicyKeyChanged)
	}
	if fp := identity.Fingerprint(opts.PolicyPublicKey); m.Begin().PolicyKeyFingerprint != fp {
		return nil, fmt.Errorf("%w: manifest policy key %s differs from configured policy key %s",
			delegationprovisioning.ErrPolicyKeyChanged, m.Begin().PolicyKeyFingerprint, fp)
	}
	mode, err := delegationprovisioning.DeriveMode(m, opts.DataDir, opts.Switches)
	if err != nil {
		return nil, err
	}
	if mode == delegationprovisioning.ModeProvisioning {
		return nil, fmt.Errorf("%w: protected provisioning is incomplete; run `a2a protected init` to resume",
			delegationprovisioning.ErrProvisioningIncomplete)
	}
	if mode == "" || mode == delegationprovisioning.ModeUnprovisioned {
		return nil, fmt.Errorf("%w: unknown manifest mode", delegationprovisioning.ErrStorageIntegrityFailure)
	}
	roles := make([]delegationprovisioning.Role, 0, len(m.Begin().Roles))
	for _, r := range m.Begin().Roles {
		roles = append(roles, delegationprovisioning.Role(r))
	}
	norm, err := delegationprovisioning.NormalizeRoles(roles)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: begin roles: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	st := &state{
		mode: mode, manifest: m, recoverySet: roleLabels(delegationprovisioning.StoresForRoles(norm)),
		storageRecords: map[string][]*delegationwriteahead.Pending{},
		result:         &Result{Mode: string(mode)},
	}
	adminDir, adminCP := storePaths(opts.DataDir, labelAdminAudit)
	insp, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: admin audit inspect: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	st.adminInspect = insp
	all, err := delegationwriteahead.ReadAll(opts.DataDir, opts.NodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	st.pending = all
	actorKID := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	for i := range all {
		p := &all[i]
		if p.Record.Locator.Type == delegationwriteahead.LocatorRecovery {
			label, ok := canonicalRecoveryLabel(p.Record.Locator.Store)
			if !ok || !st.recoverySet[label] {
				return nil, fmt.Errorf("%w: storage_recovery record names store %q outside the role recovery set",
					delegationprovisioning.ErrStorageIntegrityFailure, p.Record.Locator.Store)
			}
			if p.Event.ReceiverNode != opts.NodeID || p.Event.ActorKID != actorKID {
				return nil, fmt.Errorf("%w: storage_recovery record %s does not match node identity",
					delegationprovisioning.ErrStorageIntegrityFailure, p.Record.EventID)
			}
			cp := *p
			st.storageRecords[label] = append(st.storageRecords[label], &cp)
		}
	}
	for label, recs := range st.storageRecords {
		ordered, oerr := orderStorageRecoveryRecords(recs, label)
		if oerr != nil {
			return nil, oerr
		}
		st.storageRecords[label] = ordered
	}
	return st, nil
}

func p6(opts *Options, st *state) error {
	if st.mode == delegationprovisioning.ModeRetired {
		return nil
	}
	ctx := &P6Context{
		DataDir: opts.DataDir, NodeID: opts.NodeID, Mode: st.mode,
		NodeKey: opts.NodeKey, Policy: st.policy,
	}
	for pass := 1; ; pass++ {
		ctx.Pass = pass
		st.result.P6Passes = pass
		changedIntent := false
		changedAuto := false
		outstanding := false
		// Automatic mutations (status SetHeads/SetRuleEnabled) are part of
		// normal-mode P6 only (design sections 5.2 and 11.2).
		if st.mode == delegationprovisioning.ModeNormal {
			changed, err := automaticMutations(opts, st, ctx)
			if err != nil {
				return err
			}
			changedAuto = changed
			if opts.Hooks.AutomaticMutations != nil {
				extra, err := opts.Hooks.AutomaticMutations(ctx)
				if err != nil {
					return err
				}
				changedAuto = changedAuto || extra
			}
		}
		hooks := defaultP6Hooks(opts.Hooks)
		if hooks.IntentReconciliation != nil {
			var err error
			changedIntent, err = hooks.IntentReconciliation(ctx)
			if err != nil {
				return err
			}
		}
		if hooks.EvidenceReconciliation != nil {
			var err error
			outstanding, err = hooks.EvidenceReconciliation(ctx)
			if err != nil {
				return err
			}
		}
		if !changedAuto && !changedIntent && !outstanding {
			return nil
		}
	}
}

// RunEvidencePass runs one evidence reconciliation E pass through the P6 hook.
// It is used by offline release and retirement after P1-P5. A nil hook reports
// no outstanding work.
func RunEvidencePass(opts Options, ctx *P6Context) (bool, error) {
	if ctx == nil {
		ctx = &P6Context{DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey}
	}
	hooks := defaultP6Hooks(opts.Hooks)
	if hooks.EvidenceReconciliation == nil {
		return false, nil
	}
	outstanding, err := hooks.EvidenceReconciliation(ctx)
	if err != nil {
		if errors.Is(err, ErrIntentUnresolved) {
			return true, err
		}
		return true, err
	}
	return outstanding, nil
}

// CheckOutstanding refuses when the later-slice intent/evidence hooks report
// outstanding work. Any refusal wraps ErrIntentUnresolved so callers get the
// intent_unresolved code used by release and retirement. Evidence
// reconciliation E runs to completion first because it can move an intent to
// conflict; the final intent-state gate therefore reflects the post-E state.
func CheckOutstanding(opts Options, ctx *P6Context) error {
	if ctx == nil {
		ctx = &P6Context{DataDir: opts.DataDir, NodeID: opts.NodeID, NodeKey: opts.NodeKey}
	}
	outstanding, err := RunEvidencePass(opts, ctx)
	if err != nil {
		if errors.Is(err, ErrIntentUnresolved) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrIntentUnresolved, err)
	}
	if outstanding {
		return fmt.Errorf("%w: evidence reconciliation reports outstanding work", ErrIntentUnresolved)
	}
	hooks := defaultP6Hooks(opts.Hooks)
	if hooks.IntentOutstanding != nil {
		out, err := hooks.IntentOutstanding(ctx)
		if err != nil {
			if errors.Is(err, ErrIntentUnresolved) {
				return err
			}
			return fmt.Errorf("%w: %v", ErrIntentUnresolved, err)
		}
		if out {
			return fmt.Errorf("%w: non-final or conflicting intents remain", ErrIntentUnresolved)
		}
	}
	return nil
}

// Run executes P1-P6 and is used by daemon startup.
func Run(opts Options) (*Result, error) {
	st, err := p1(&opts)
	if err != nil {
		return nil, err
	}
	if st.mode == delegationprovisioning.ModeUnprovisioned {
		return st.result, nil
	}
	// Mutating recovery runs under the caller's operation lock
	// (run/daemon.lock). P1 inspection above is read-only; cleanup of
	// abandoned pending temporaries is this explicit caller-owned step.
	if err := delegationwriteahead.CleanupAbandonedTemps(opts.DataDir); err != nil {
		return nil, err
	}
	if err := p2(&opts, st); err != nil {
		return nil, err
	}
	if err := p3(&opts, st); err != nil {
		return nil, err
	}
	if err := p4(&opts, st); err != nil {
		return nil, err
	}
	if err := p5(&opts, st); err != nil {
		return nil, err
	}
	if err := p6(&opts, st); err != nil {
		return nil, err
	}
	return st.result, nil
}

// Recover executes P1-P5 only and is used by offline `protected recover --admin`.
func RecoverAdmin(opts Options) (*Result, error) {
	st, err := p1(&opts)
	if err != nil {
		return nil, err
	}
	if st.mode == delegationprovisioning.ModeUnprovisioned {
		return st.result, nil
	}
	// Mutating recovery runs under the caller's operation lock
	// (run/daemon.lock). P1 inspection above is read-only; cleanup of
	// abandoned pending temporaries is this explicit caller-owned step.
	if err := delegationwriteahead.CleanupAbandonedTemps(opts.DataDir); err != nil {
		return nil, err
	}
	if err := p2(&opts, st); err != nil {
		return nil, err
	}
	if err := p3(&opts, st); err != nil {
		return nil, err
	}
	if err := p4(&opts, st); err != nil {
		return nil, err
	}
	if err := p5(&opts, st); err != nil {
		return nil, err
	}
	return st.result, nil
}

// Recover is an alias for Run.
func Recover(opts Options) (*Result, error) { return Run(opts) }

func joinLabels(l []string) string { return strings.Join(l, ",") }
