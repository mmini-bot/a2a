package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var protectionDigestRE = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

type protectionRulesDoc struct {
	DefaultState delegationprotection.State  `json:"default_state"`
	Rules        []delegationprotection.Rule `json:"rules"`
}

func runProtectedProtection(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected protection apply --in rules.json --expect-prev DIGEST --reason CODE [--confirm <diff digest>] [--data-dir D] [--json]")
	}
	sub, rest := args[0], args[1:]
	if sub != "apply" {
		return usageErr("unknown protected protection subcommand %q (only: apply)", sub)
	}
	return runProtectedProtectionApply(rest, stdout, stderr)
}

func parseProtectionRules(raw []byte) (delegationprotection.State, []delegationprotection.Rule, error) {
	invalid := func(format string, a ...any) (delegationprotection.State, []delegationprotection.Rule, error) {
		return "", nil, fmt.Errorf("%w: %s", delegationprovisioning.ErrInvalid, fmt.Sprintf(format, a...))
	}
	value, err := jcs.Decode(raw)
	if err != nil {
		return invalid("invalid protection rules document: %v", err)
	}
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != 2 || obj["default_state"] == nil || obj["rules"] == nil {
		return invalid("protection rules document must contain exactly default_state and rules")
	}
	var doc protectionRulesDoc
	if err := jcs.Unmarshal(raw, &doc); err != nil {
		return invalid("invalid protection rules document: %v", err)
	}
	if doc.Rules == nil {
		return invalid("protection rules document must contain a rules list")
	}
	return doc.DefaultState, doc.Rules, nil
}

// protectedInspectInstalledPolicy reads the installed policy chain through the
// read-only inspectors. It never opens a policy store handle, publishes a
// checkpoint or modifies a document. The boolean reports whether the policy
// documents are ahead of the signed checkpoint (ordered recovery pending).
func protectedInspectInstalledPolicy(dataDir string, cfg *config.Config, keys *identity.Keys) (*delegationpolicy.Policy, bool, error) {
	pub, err := cfg.PolicyPublicKey()
	if err != nil {
		return nil, false, fmt.Errorf("%w: configured delegation_policy_key is unusable: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
	}
	dir := filepath.Join(dataDir, "state", "delegation-policy")
	cp := filepath.Join(dataDir, "protected", "delegation-policy.head")
	insp, err := delegationpolicy.InspectRecovery(dir, cp, keys.Sign, pub)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w: policy store: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	head, herr := delegationpolicy.InspectOutstanding(dir, cp, keys.Sign, pub)
	if herr != nil || head == nil {
		if herr == nil {
			herr = fmt.Errorf("missing delegation policy head")
		}
		return nil, false, fmt.Errorf("%w: %w: policy store head: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, herr)
	}
	return head, insp.Ahead, nil
}

type protectionDiffTransition struct {
	Default          bool   `json:"default"`
	Operation        string `json:"operation"`
	MessageKind      string `json:"message_kind"`
	RepresentedAgent string `json:"represented_agent"`
	DestinationAgent string `json:"destination_agent"`
	From             string `json:"from"`
	To               string `json:"to"`
	FromUnavailable  bool   `json:"from_unavailable"`
	ToUnavailable    bool   `json:"to_unavailable"`
	Downgrade        bool   `json:"downgrade"`
}

type protectionDiffBody struct {
	PrevDigest  string                     `json:"prev_digest"`
	Revision    uint64                     `json:"revision"`
	Transitions []protectionDiffTransition `json:"transitions"`
}

func protectionDiff(prevDigest string, revision uint64, transitions []delegationprotection.Transition) (string, []protectionDiffTransition) {
	body := protectionDiffBody{
		PrevDigest:  prevDigest,
		Revision:    revision,
		Transitions: make([]protectionDiffTransition, 0, len(transitions)),
	}
	for _, tr := range transitions {
		body.Transitions = append(body.Transitions, protectionDiffTransition{
			Default:          tr.Default,
			Operation:        tr.Tuple.Operation,
			MessageKind:      tr.Tuple.MessageKind,
			RepresentedAgent: tr.Tuple.RepresentedAgent,
			DestinationAgent: tr.Tuple.DestinationAgent,
			From:             string(tr.From),
			To:               string(tr.To),
			FromUnavailable:  tr.FromUnavailable,
			ToUnavailable:    tr.ToUnavailable,
			Downgrade:        tr.Downgrade,
		})
	}
	raw, err := jcs.Marshal(body)
	if err != nil {
		// jcs.Marshal of plain strings and booleans cannot fail.
		panic(err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), body.Transitions
}

func formatProtectionDiff(tr protectionDiffTransition) string {
	target := "default"
	if !tr.Default {
		target = fmt.Sprintf("%s/%s %s -> %s", tr.Operation, tr.MessageKind, tr.RepresentedAgent, tr.DestinationAgent)
	}
	from, to := tr.From, tr.To
	if tr.FromUnavailable {
		from += " (unavailable)"
	}
	if tr.ToUnavailable {
		to += " (unavailable)"
	}
	effect := "state_change"
	switch {
	case tr.Downgrade:
		effect = "downgrade"
	case tr.ToUnavailable:
		effect = "fail_closed"
	case tr.From != tr.To || tr.FromUnavailable != tr.ToUnavailable:
		effect = "upgrade"
	}
	return fmt.Sprintf("%s: %s -> %s (%s)", target, from, to, effect)
}

func mapProtectionApplyError(err error) error {
	switch {
	case errors.Is(err, delegationadminaudit.ErrConflict):
		return fmt.Errorf("integrity_failure: %w", err)
	case errors.Is(err, delegationprotection.ErrStaleRevision):
		return fmt.Errorf("stale_predecessor: %w", err)
	case errors.Is(err, delegationprotection.ErrConflict):
		return fmt.Errorf("revision_conflict: %w", err)
	case errors.Is(err, delegationprotection.ErrSuccessor),
		errors.Is(err, delegationprotection.ErrNoTransition):
		return fmt.Errorf("invalid_successor: %w", err)
	default:
		return err
	}
}

func applyProtectionCLI(dataDir string, cfg *config.Config, keys *identity.Keys, raw []byte, reason, expectPrev string) (*delegationprotection.AuditedApplyResult, error) {
	audit, err := delegationadminaudit.OpenNoRecovery(
		filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		return nil, err
	}
	store, err := delegationprotection.OpenStoreNoRecovery(
		filepath.Join(dataDir, "state", "protection"),
		filepath.Join(dataDir, "protected", "protection.head"), keys.Sign)
	if err != nil {
		return nil, errors.Join(err, audit.Close())
	}
	current, _, err := store.Current()
	if err != nil {
		return nil, errors.Join(err, store.Close(), audit.Close())
	}
	curDigest, err := current.Digest()
	if err != nil {
		return nil, errors.Join(err, store.Close(), audit.Close())
	}
	if curDigest != expectPrev {
		return nil, errors.Join(fmt.Errorf("%w: stale_predecessor: --expect-prev %s does not equal current head digest %s",
			delegationprotection.ErrStaleRevision, expectPrev, curDigest), store.Close(), audit.Close())
	}
	res, err := store.ApplyAudited(audit, raw, reason)
	closeErr := errors.Join(store.Close(), audit.Close())
	if err != nil {
		return res, errors.Join(err, closeErr)
	}
	return res, closeErr
}

func containedRuleFromEntries(entries []delegationprovisioning.Entry) string {
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == delegationprovisioning.KindContainment {
			return entries[i].RuleID
		}
	}
	return ""
}

func lstatExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func runProtectedProtectionApply(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("protection apply", stderr)
	in := fs.String("in", "", "protection rules JSON (default_state and rules)")
	expectPrev := fs.String("expect-prev", "", "expected current protection head digest")
	reason := fs.String("reason", "", "administrative reason code")
	confirm := fs.String("confirm", "", "diff digest to confirm")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" || *expectPrev == "" || *reason == "" {
		return usageErr("--in, --expect-prev and --reason are required")
	}
	if !protectionDigestRE.MatchString(*expectPrev) {
		return usageErr("--expect-prev must be a sha256:<64 hex> digest")
	}
	if !delegationadminaudit.ValidReason(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	rulesRaw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	defaultState, rules, err := parseProtectionRules(rulesRaw)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	release, err := protectedAcquireDaemonLock(*dd, "protected protection apply")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer release()
	cfg, err := config.Load(*dd)
	if err != nil {
		return err
	}
	keys, err := identity.Load(*dd)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("keys: %w", err))
	}

	// Preview: every input is read through read-only inspection. No store
	// handle is opened, no checkpoint is published, no audit stream is opened
	// and no pending record is reconciled or removed.
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mi, err := delegationprovisioning.InspectManifest(*dd, cfg.NodeID, keys.Sign, switches)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	for _, w := range mi.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	mode := mi.EffectiveMode
	if mode == "" {
		mode = mi.Mode
	}
	if mode == "" || mode == delegationprovisioning.ModeUnprovisioned || (!mi.Present && mi.NextAction != "promote_lone") {
		return withCode(ExitRejected, fmt.Errorf("%w: protection apply refused in unprovisioned mode: node is not provisioned", delegationprovisioning.ErrInvalid))
	}
	switch mode {
	case delegationprovisioning.ModeProvisioning, delegationprovisioning.ModeReleased, delegationprovisioning.ModeRetired:
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	case delegationprovisioning.ModeNormal, delegationprovisioning.ModeContained:
	default:
		return withCode(ExitRejected, fmt.Errorf("%w: unknown lifecycle mode %q", delegationprovisioning.ErrInvalid, mode))
	}
	recoveryPending := mi.NextPresent
	entries := mi.Entries
	if mi.NextPresent && (mi.NextAction == "promote_existing" || mi.NextAction == "promote_lone") {
		entries = mi.NextEntries
	}
	roles := mi.Roles
	containedRule := ""
	if mode == delegationprovisioning.ModeContained {
		containedRule = containedRuleFromEntries(entries)
	}

	protDir := filepath.Join(*dd, "state", "protection")
	protCP := filepath.Join(*dd, "protected", "protection.head")
	if !lstatExists(protDir) && !lstatExists(protCP) {
		return withCode(ExitRejected, fmt.Errorf("%w: protection store is missing", delegationprotection.ErrMissing))
	}
	protInsp, err := delegationprotection.InspectRecovery(protDir, protCP, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: protection store: %w", delegationprovisioning.ErrStorageIntegrityFailure, err))
	}
	if protInsp.Head == nil {
		return withCode(ExitRejected, fmt.Errorf("%w: protection store is missing", delegationprotection.ErrMissing))
	}
	head, previous := protInsp.Head, protInsp.Previous
	curDigest := protInsp.HeadDigest
	if protInsp.Ahead {
		recoveryPending = true
	}

	pendingRecords, err := delegationwriteahead.Inspect(*dd, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: %w: pending records: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err))
	}
	if len(pendingRecords) > 0 {
		recoveryPending = true
	}
	adminDir := filepath.Join(*dd, "state", "delegation-admin-audit")
	adminCP := filepath.Join(*dd, "protected", "delegation-admin-audit.head")
	adminInsp, aerr := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign)
	if aerr != nil {
		if head.Revision > 1 || !errors.Is(aerr, delegationadminaudit.ErrMissing) {
			return withCode(ExitRejected, fmt.Errorf("%w: protection head audit: %w", delegationprovisioning.ErrStorageIntegrityFailure, aerr))
		}
	} else {
		if adminInsp.Ahead {
			recoveryPending = true
		}
		if head.Revision > 1 {
			records := append([]delegationadminaudit.Record(nil), adminInsp.Records...)
			for i := range pendingRecords {
				p := &pendingRecords[i]
				loc := p.Record.Locator
				if loc.Type != delegationwriteahead.LocatorProtection ||
					loc.ProtectionRevision != head.Revision || loc.ProtectionDigest != curDigest {
					continue
				}
				for j := range p.Events {
					if p.Events[j].Event == nil {
						continue
					}
					records = append(records, delegationadminaudit.Record{Event: *p.Events[j].Event})
				}
			}
			if verr := delegationprotection.VerifyHeadAuditRecords(previous, head, curDigest, records); verr != nil {
				return withCode(ExitRejected, fmt.Errorf("%w: protection head audit: %w", delegationprovisioning.ErrStorageIntegrityFailure, verr))
			}
		}
	}
	if *expectPrev != curDigest {
		return withCode(ExitRejected, fmt.Errorf("%w: stale_predecessor: --expect-prev %s does not equal current head digest %s",
			delegationprotection.ErrStaleRevision, *expectPrev, curDigest))
	}
	candidate := &delegationprotection.Change{
		V:            1,
		Type:         delegationprotection.ChangeType,
		Domain:       cfg.DelegationDomain,
		ReceiverNode: cfg.NodeID,
		Revision:     head.Revision + 1,
		PrevDigest:   *expectPrev,
		DefaultState: defaultState,
		Rules:        rules,
		IssuedAt:     ids.Now(),
		KeyID:        keys.KeyID(),
	}
	raw, err := delegationprotection.Sign(candidate, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: invalid protection rules document: %v", delegationprotection.ErrInvalid, err))
	}
	if err := delegationprotection.CheckSuccessor(head, candidate); err != nil {
		return withCode(ExitRejected, mapProtectionApplyError(err))
	}
	transitions := delegationprotection.Transitions(head, candidate)
	if len(transitions) == 0 {
		return withCode(ExitRejected, mapProtectionApplyError(delegationprotection.ErrNoTransition))
	}
	if mode == delegationprovisioning.ModeContained && !delegationprotection.IsDowngradeOnly(head, candidate) {
		return withCode(ExitRejected, fmt.Errorf("%w: contained mode accepts only protection downgrades", delegationprovisioning.ErrProfileViolation))
	}
	policy, policyAhead, err := protectedInspectInstalledPolicy(*dd, cfg, keys)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if policyAhead {
		recoveryPending = true
	}
	r, rosterRaw, err := protectedLoadNodeRosterReadOnly(*dd, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign,
		Policy: policy, Roster: r, RosterRaw: rosterRaw, Mode: mode, Roles: roles,
		Protection: candidate, Switches: switches,
		ContainedRuleID: containedRule,
		StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Warn: func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	}); err != nil {
		return withCode(ExitRejected, err)
	}
	if !cfg.ProtectionEnabled {
		return withCode(ExitRejected, fmt.Errorf("%w: protection_enabled is false; protection apply requires protection_enabled", delegationprovisioning.ErrInvalid))
	}
	diffDigest, diffTransitions := protectionDiff(curDigest, candidate.Revision, transitions)
	confirmErr := func() error {
		if *confirm == "" {
			return fmt.Errorf("--confirm is required; diff digest is %s", diffDigest)
		}
		if *confirm != diffDigest {
			return fmt.Errorf("--confirm %q does not equal diff digest %s", *confirm, diffDigest)
		}
		return nil
	}()
	if recoveryPending {
		fmt.Fprintln(stderr, "warning: recovery is pending; run `a2a protected recover --admin` before applying or confirm this apply to run ordered recovery")
	}
	apply := func() (*delegationprotection.AuditedApplyResult, error) {
		// A confirmed apply is an explicit authorized mutation: run the ordered
		// P1-P5 recovery first so any lagging checkpoint is recorded through a
		// storage_recovery event and any pending protection record is resolved
		// idempotently before the new change is written.
		policyPub, perr := cfg.PolicyPublicKey()
		if perr != nil {
			return nil, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, perr)
		}
		if _, rerr := delegationrecovery.RecoverAdmin(delegationrecovery.Options{
			DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
			StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
			Switches: switches,
			Warn:     func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
		}); rerr != nil {
			return nil, rerr
		}
		return applyProtectionCLI(*dd, cfg, keys, raw, *reason, *expectPrev)
	}
	if *js {
		type diffOut struct {
			PrevRevision uint64                     `json:"prev_revision"`
			PrevDigest   string                     `json:"prev_digest"`
			Revision     uint64                     `json:"revision"`
			DiffDigest   string                     `json:"diff_digest"`
			Transitions  []protectionDiffTransition `json:"transitions"`
			Confirmed    bool                       `json:"confirmed"`
			Error        string                     `json:"error,omitempty"`
			Applied      bool                       `json:"applied,omitempty"`
			Digest       string                     `json:"digest,omitempty"`
			Reason       string                     `json:"reason,omitempty"`
			Downgrade    bool                       `json:"downgrade,omitempty"`
			AuditEvents  int                        `json:"audit_events,omitempty"`
		}
		out := diffOut{
			PrevRevision: head.Revision, PrevDigest: curDigest, Revision: candidate.Revision,
			DiffDigest: diffDigest, Transitions: diffTransitions, Confirmed: confirmErr == nil,
		}
		if confirmErr != nil {
			out.Error = confirmErr.Error()
			if err := printJSON(stdout, out); err != nil {
				return err
			}
			return withCode(ExitRejected, confirmErr)
		}
		res, err := apply()
		if err != nil {
			return withCode(ExitRejected, mapProtectionApplyError(err))
		}
		if res == nil || res.Notice == nil {
			return withCode(ExitRejected, errors.New("missing protection apply result"))
		}
		out.Confirmed = true
		out.Applied = res.Notice.Applied
		out.Digest = res.Notice.Digest
		out.Reason = *reason
		out.Downgrade = res.Notice.Downgrade != nil
		out.AuditEvents = len(res.AuditRecords)
		return printJSON(stdout, out)
	}
	fmt.Fprintf(stdout, "prev_revision: %d\n", head.Revision)
	fmt.Fprintf(stdout, "prev_digest: %s\n", curDigest)
	fmt.Fprintf(stdout, "revision: %d\n", candidate.Revision)
	if len(diffTransitions) == 0 {
		fmt.Fprintln(stdout, "diff: none")
	} else {
		for _, tr := range diffTransitions {
			fmt.Fprintf(stdout, "diff: %s\n", formatProtectionDiff(tr))
		}
	}
	fmt.Fprintf(stdout, "diff_digest: %s\n", diffDigest)
	if confirmErr != nil {
		return withCode(ExitRejected, confirmErr)
	}
	res, err := apply()
	if err != nil {
		return withCode(ExitRejected, mapProtectionApplyError(err))
	}
	if res == nil || res.Notice == nil {
		return withCode(ExitRejected, errors.New("missing protection apply result"))
	}
	fmt.Fprintf(stdout, "applied: %t\n", res.Notice.Applied)
	fmt.Fprintf(stdout, "digest: %s\n", res.Notice.Digest)
	fmt.Fprintf(stdout, "reason: %s\n", *reason)
	if res.Notice.Downgrade != nil {
		fmt.Fprintln(stdout, "downgrade: true")
	} else {
		fmt.Fprintln(stdout, "downgrade: false")
	}
	fmt.Fprintf(stdout, "audit_events: %d\n", len(res.AuditRecords))
	return nil
}
