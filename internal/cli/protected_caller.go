package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func runProtectedCaller(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected caller request|approve|activate ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "request":
		return runProtectedCallerRequest(rest, stdout, stderr)
	case "approve":
		return runProtectedCallerApprove(rest, stdout, stderr)
	case "activate":
		return runProtectedCallerActivate(rest, stdout, stderr)
	default:
		return usageErr("unknown protected caller subcommand %q (only: request, approve, activate)", sub)
	}
}

func protectedAcquireDaemonLock(dataDir, command string) (func(), error) {
	runDir := filepath.Join(dataDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	lock, err := config.AcquireLock(filepath.Join(runDir, "daemon.lock"))
	if err != nil {
		if errors.Is(err, config.ErrLocked) {
			return nil, fmt.Errorf("another a2a daemon holds the data-directory lock; stop it before %s", command)
		}
		return nil, err
	}
	return func() { lock.Release() }, nil
}

func protectedLoadNodeRoster(dataDir string, cfg *config.Config, nodeID string, nodeKey ed25519.PrivateKey) (*roster.Roster, []byte, error) {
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
		return nil, nil, fmt.Errorf("%w: no roster installed (a2a roster install <file>)", delegationprovisioning.ErrInvalid)
	}
	node, ok := r.Lookup(nodeID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: node %q is not in roster seq %d", delegationprovisioning.ErrInvalid, nodeID, r.Seq)
	}
	nodePub := nodeKey.Public().(ed25519.PublicKey)
	if node.SignKey != identity.SignKeyString(nodePub) {
		return nil, nil, fmt.Errorf("%w: loaded node signing key does not match roster seq %d", delegationprovisioning.ErrInvalid, r.Seq)
	}
	return r, raw, nil
}

// protectedLoadNodeRosterReadOnly is protectedLoadNodeRoster without creating
// roster directories or otherwise modifying the node; previews use it to keep
// inspection read-only.
func protectedLoadNodeRosterReadOnly(dataDir string, cfg *config.Config, nodeID string, nodeKey ed25519.PrivateKey) (*roster.Roster, []byte, error) {
	kr, err := cfg.Keyring()
	if err != nil {
		return nil, nil, fmt.Errorf("pinned roster keys: %w", err)
	}
	if err := kr.SuccessorWindowProblem(); err != nil {
		return nil, nil, err
	}
	rs, err := roster.OpenStoreReadOnly(dataDir, kr)
	if err != nil {
		return nil, nil, fmt.Errorf("roster store: %w", err)
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		return nil, nil, fmt.Errorf("%w: no roster installed (a2a roster install <file>)", delegationprovisioning.ErrInvalid)
	}
	node, ok := r.Lookup(nodeID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: node %q is not in roster seq %d", delegationprovisioning.ErrInvalid, nodeID, r.Seq)
	}
	nodePub := nodeKey.Public().(ed25519.PublicKey)
	if node.SignKey != identity.SignKeyString(nodePub) {
		return nil, nil, fmt.Errorf("%w: loaded node signing key does not match roster seq %d", delegationprovisioning.ErrInvalid, r.Seq)
	}
	return r, raw, nil
}

func runProtectedCallerRequest(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("caller request", stderr)
	agent := fs.String("agent", "", "agent name")
	rule := fs.String("rule", "", "intended policy rule id")
	reason := fs.String("reason", "", "administrative reason code")
	discard := fs.Bool("discard-staged", false, "retire an unused staged .next caller key")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *agent == "" {
		return usageErr("--agent is required")
	}
	if !*discard && *rule == "" {
		return usageErr("--rule is required")
	}
	if *reason == "" {
		return usageErr("--reason is required")
	}
	release, err := protectedAcquireDaemonLock(*dd, "protected caller request")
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
	r, _, err := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationrecovery.PreflightAdminAudit(*dd, keys.Sign); err != nil {
		return withCode(ExitRejected, err)
	}
	m, err := delegationprovisioning.Open(*dd, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	mode, err := delegationprovisioning.DeriveMode(m, *dd, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return withCode(ExitRejected, err)
	}
	switch mode {
	case delegationprovisioning.ModeUnprovisioned:
	case delegationprovisioning.ModeProvisioning:
		// After begin is committed the signed manifest lists the staged
		// requests. Refuse every staging mutation, including re-emission,
		// renewal after expiry and --discard-staged, so the committed begin
		// digests stay valid until `protected init` resumes.
		return withCode(ExitRejected, fmt.Errorf("%w: protected provisioning is incomplete; run `a2a protected init` to resume before changing caller staging", delegationprovisioning.ErrProvisioningIncomplete))
	case delegationprovisioning.ModeNormal:
	default:
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	}
	res, err := delegationcaller.RunRequest(delegationcaller.RequestOptions{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, Roster: r,
		Agent: *agent, RuleID: *rule, Reason: *reason, Domain: cfg.DelegationDomain,
		AfterInit: mode == delegationprovisioning.ModeNormal, DiscardStaged: *discard,
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		if res.Discarded {
			return printJSON(stdout, struct {
				Agent             string `json:"agent"`
				CallerFingerprint string `json:"caller_fingerprint"`
				Discarded         bool   `json:"discarded"`
				RetiredPath       string `json:"retired_path"`
			}{*agent, res.CallerFingerprint, true, res.RetiredPath})
		}
		return printJSON(stdout, struct {
			Agent             string `json:"agent"`
			RuleID            string `json:"rule_id"`
			ChallengeID       string `json:"challenge_id"`
			Challenge         string `json:"challenge"`
			CallerKey         string `json:"caller_key"`
			CallerFingerprint string `json:"caller_fingerprint"`
			SubjectNode       string `json:"subject_node"`
			ExpiresAt         string `json:"expires_at"`
			RequestDigest     string `json:"request_digest"`
			RequestPath       string `json:"request_path"`
			Reused            bool   `json:"reused"`
		}{res.Request.Agent, res.Request.RuleID, res.Request.ChallengeID, res.Request.Challenge,
			res.Request.CallerKey, res.CallerFingerprint, res.Request.SubjectNode, res.Request.ExpiresAt,
			res.Digest, res.RequestPath, res.Reused})
	}
	if res.Discarded {
		if res.CallerFingerprint == "" && res.RetiredPath == "" {
			fmt.Fprintln(stdout, "nothing staged")
			return nil
		}
		fmt.Fprintf(stdout, "discarded staged caller key: %s\n", res.CallerFingerprint)
		fmt.Fprintf(stdout, "retired_path: %s\n", res.RetiredPath)
		return nil
	}
	fmt.Fprintf(stdout, "challenge_id: %s\n", res.Request.ChallengeID)
	fmt.Fprintf(stdout, "request_digest: %s\n", res.Digest)
	fmt.Fprintf(stdout, "caller_key: %s\n", res.Request.CallerKey)
	fmt.Fprintf(stdout, "caller_fingerprint: %s\n", res.CallerFingerprint)
	fmt.Fprintf(stdout, "expires_at: %s\n", res.Request.ExpiresAt)
	fmt.Fprintf(stdout, "request_path: %s\n", res.RequestPath)
	if res.Reused {
		fmt.Fprintln(stdout, "reused: true")
	}
	return nil
}

func runProtectedCallerApprove(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("caller approve", stderr)
	requestPath := fs.String("request", "", "caller request JSON from S")
	candidatePath := fs.String("candidate", "", "unsigned candidate policy JSON")
	rosterPath := fs.String("roster", "", "signed roster JSON")
	trustPath := fs.String("roster-trust", "", "roster trust JSON")
	policyKeyPath := fs.String("policy-key", "", "policy private key file (PKCS8 PEM)")
	confirm := fs.String("confirm", "", "approval digest to confirm")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *requestPath == "" || *candidatePath == "" || *rosterPath == "" || *trustPath == "" || *policyKeyPath == "" {
		return usageErr("--request, --candidate, --roster, --roster-trust and --policy-key are required")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	requestRaw, err := os.ReadFile(*requestPath)
	if err != nil {
		return err
	}
	candidateRaw, err := os.ReadFile(*candidatePath)
	if err != nil {
		return err
	}
	priv, err := identity.LoadEd25519(*policyKeyPath)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("policy key: %w", err))
	}
	r, rosterRaw, err := protectedAuthenticateRoster(*rosterPath, *trustPath)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	var prepared *delegationcaller.PreparedApproval
	display := func(p *delegationcaller.PreparedApproval) {
		prepared = p
		if *js {
			return
		}
		fmt.Fprintf(stdout, "rule: %s\n", p.Rule.RuleID)
		fmt.Fprintf(stdout, "rule_id: %s\n", p.Rule.RuleID)
		fmt.Fprintf(stdout, "subject_node: %s\n", p.Rule.SubjectNode)
		fmt.Fprintf(stdout, "subject_agent: %s\n", p.Rule.SubjectAgent)
		fmt.Fprintf(stdout, "represented_agent: %s\n", p.Rule.RepresentedAgent)
		fmt.Fprintf(stdout, "caller_key: %s\n", p.Rule.CallerKey)
		fmt.Fprintf(stdout, "destination_agent: %s\n", p.Rule.DestinationAgent)
		fmt.Fprintf(stdout, "operation: %s\n", p.Rule.Operation)
		fmt.Fprintf(stdout, "message_kind: %s\n", p.Rule.MessageKind)
		fmt.Fprintf(stdout, "freshness: %s\n", p.Rule.Freshness)
		fmt.Fprintf(stdout, "max_depth: %d\n", p.Rule.MaxDepth)
		fmt.Fprintf(stdout, "max_lifetime_seconds: %d\n", p.Rule.MaxLifetimeSeconds)
		fmt.Fprintf(stdout, "issuer: %s\n", p.Rule.Issuer)
		fmt.Fprintf(stdout, "audience_node: %s\n", p.Rule.AudienceNode)
		fmt.Fprintf(stdout, "scope_digest: %s\n", p.ScopeDigest)
		fmt.Fprintf(stdout, "candidate_digest: %s\n", p.CandidateDigest)
		fmt.Fprintf(stdout, "approval_digest: %s\n", p.Digest)
	}
	res, err := delegationcaller.Approve(delegationcaller.ApproveOptions{
		DataDir: *dd, RequestRaw: requestRaw, CandidateRaw: candidateRaw,
		Roster: r, RosterRaw: rosterRaw, PolicyPriv: priv, Confirm: *confirm, Display: display,
	})
	if err != nil {
		if errors.Is(err, delegationcaller.ErrConfirm) && *js && prepared != nil {
			_ = printJSON(stdout, struct {
				RuleID             string `json:"rule_id"`
				SubjectNode        string `json:"subject_node"`
				SubjectAgent       string `json:"subject_agent"`
				RepresentedAgent   string `json:"represented_agent"`
				CallerKey          string `json:"caller_key"`
				DestinationAgent   string `json:"destination_agent"`
				Operation          string `json:"operation"`
				MessageKind        string `json:"message_kind"`
				Freshness          string `json:"freshness"`
				MaxDepth           int64  `json:"max_depth"`
				MaxLifetimeSeconds int64  `json:"max_lifetime_seconds"`
				Issuer             string `json:"issuer"`
				AudienceNode       string `json:"audience_node"`
				ScopeDigest        string `json:"scope_digest"`
				CandidateDigest    string `json:"candidate_digest"`
				ApprovalDigest     string `json:"approval_digest"`
				Confirmed          bool   `json:"confirmed"`
				Error              string `json:"error"`
			}{prepared.Rule.RuleID, prepared.Rule.SubjectNode, prepared.Rule.SubjectAgent,
				prepared.Rule.RepresentedAgent, prepared.Rule.CallerKey, prepared.Rule.DestinationAgent,
				prepared.Rule.Operation, prepared.Rule.MessageKind, prepared.Rule.Freshness,
				prepared.Rule.MaxDepth, prepared.Rule.MaxLifetimeSeconds, prepared.Rule.Issuer,
				prepared.Rule.AudienceNode, prepared.ScopeDigest, prepared.CandidateDigest,
				prepared.Digest, false, err.Error()})
		}
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, struct {
			ApprovalDigest     string `json:"approval_digest"`
			ChallengeID        string `json:"challenge_id"`
			RequestDigest      string `json:"request_digest"`
			Agent              string `json:"agent"`
			CallerKey          string `json:"caller_key"`
			RuleID             string `json:"rule_id"`
			SubjectNode        string `json:"subject_node"`
			SubjectAgent       string `json:"subject_agent"`
			RepresentedAgent   string `json:"represented_agent"`
			DestinationAgent   string `json:"destination_agent"`
			Operation          string `json:"operation"`
			MessageKind        string `json:"message_kind"`
			Freshness          string `json:"freshness"`
			MaxDepth           int64  `json:"max_depth"`
			MaxLifetimeSeconds int64  `json:"max_lifetime_seconds"`
			Issuer             string `json:"issuer"`
			AudienceNode       string `json:"audience_node"`
			ScopeDigest        string `json:"scope_digest"`
			CandidateDigest    string `json:"candidate_digest"`
			RosterSeq          int64  `json:"roster_seq"`
			RosterDigest       string `json:"roster_digest"`
			LedgerPath         string `json:"ledger_path"`
			ApprovalPath       string `json:"approval_path"`
			Reused             bool   `json:"reused"`
			ApprovalBytes      string `json:"approval_bytes"`
		}{res.ApprovalDigest, res.Approval.ChallengeID, res.Approval.RequestDigest, res.Approval.Agent,
			res.Approval.CallerKey, res.Approval.RuleID, prepared.Rule.SubjectNode, prepared.Rule.SubjectAgent,
			prepared.Rule.RepresentedAgent, prepared.Rule.DestinationAgent, prepared.Rule.Operation,
			prepared.Rule.MessageKind, prepared.Rule.Freshness, prepared.Rule.MaxDepth,
			prepared.Rule.MaxLifetimeSeconds, prepared.Rule.Issuer, prepared.Rule.AudienceNode,
			res.Approval.ScopeDigest, res.Approval.CandidateDigest,
			res.Approval.RosterSeq, res.Approval.RosterDigest, res.LedgerPath,
			firstString(res.ApprovalPaths), res.Reused, string(res.ApprovalRaw)})
	}
	fmt.Fprintf(stdout, "approval_digest: %s\n", res.ApprovalDigest)
	fmt.Fprintf(stdout, "ledger_path: %s\n", res.LedgerPath)
	for _, p := range res.ApprovalPaths {
		fmt.Fprintf(stdout, "approval_path: %s\n", p)
	}
	if res.Reused {
		fmt.Fprintln(stdout, "reused: true")
	}
	return nil
}

func firstString(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func runProtectedCallerActivate(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("caller activate", stderr)
	approvalPath := fs.String("approval", "", "caller approval JSON")
	reason := fs.String("reason", "", "administrative reason code")
	repair := fs.Bool("repair", false, "rebuild a lost activation record from its audit event")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *approvalPath == "" || *reason == "" {
		return usageErr("--approval and --reason are required")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	release, err := protectedAcquireDaemonLock(*dd, "protected caller activate")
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
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, err))
	}
	if err := delegationrecovery.PreflightAdminAudit(*dd, keys.Sign); err != nil {
		return withCode(ExitRejected, err)
	}
	m, err := delegationprovisioning.Open(*dd, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if m == nil {
		return withCode(ExitRejected, fmt.Errorf("%w: node is not provisioned", delegationprovisioning.ErrInvalid))
	}
	mode, err := delegationprovisioning.DeriveMode(m, *dd, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if mode != delegationprovisioning.ModeNormal {
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	}
	approvalRaw, err := os.ReadFile(*approvalPath)
	if err != nil {
		return err
	}
	var r *roster.Roster
	if rr, _, rerr := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign); rerr == nil {
		r = rr
	} else {
		return withCode(ExitRejected, rerr)
	}
	res, err := delegationcaller.Activate(delegationcaller.ActivationOptions{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		Roster: r, ApprovalRaw: approvalRaw, Reason: *reason, Repair: *repair,
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, struct {
			Agent             string `json:"agent"`
			CallerFingerprint string `json:"caller_fingerprint"`
			RuleID            string `json:"rule_id"`
			ScopeDigest       string `json:"scope_digest"`
			ApprovalDigest    string `json:"approval_digest"`
			RequestDigest     string `json:"request_digest"`
			PolicySeq         int64  `json:"policy_seq"`
			EventID           string `json:"event_id"`
			EventDigest       string `json:"event_digest"`
			RecordPath        string `json:"record_path"`
			KeyPath           string `json:"key_path"`
			RetiredOldPath    string `json:"retired_old_path,omitempty"`
			Resumed           bool   `json:"resumed"`
			Repaired          bool   `json:"repaired"`
		}{res.Record.Agent, res.CallerFingerprint, res.Record.RuleID, res.Record.ScopeDigest,
			res.ApprovalDigest, res.RequestDigest, res.Record.PolicySeq, res.EventID, res.EventDigest,
			res.RecordPath, res.KeyPath, res.RetiredOldPath, res.Resumed, res.Repaired})
	}
	fmt.Fprintf(stdout, "agent: %s\n", res.Record.Agent)
	fmt.Fprintf(stdout, "caller_fingerprint: %s\n", res.CallerFingerprint)
	fmt.Fprintf(stdout, "rule_id: %s\n", res.Record.RuleID)
	fmt.Fprintf(stdout, "approval_digest: %s\n", res.ApprovalDigest)
	fmt.Fprintf(stdout, "policy_seq: %d\n", res.Record.PolicySeq)
	fmt.Fprintf(stdout, "event_id: %s\n", res.EventID)
	fmt.Fprintf(stdout, "event_digest: %s\n", res.EventDigest)
	fmt.Fprintf(stdout, "record_path: %s\n", res.RecordPath)
	fmt.Fprintf(stdout, "key_path: %s\n", res.KeyPath)
	if res.RetiredOldPath != "" {
		fmt.Fprintf(stdout, "retired_old_path: %s\n", res.RetiredOldPath)
	}
	if res.Resumed {
		fmt.Fprintln(stdout, "resumed: true")
	}
	if res.Repaired {
		fmt.Fprintln(stdout, "repaired: true")
	}
	return nil
}
