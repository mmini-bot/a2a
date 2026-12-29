package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

func cliIntentResponse(i *delegationintents.Intent, fallback string) localapi.ProtectedSendResponse {
	if i == nil {
		return localapi.ProtectedSendResponse{State: fallback}
	}
	return localapi.ProtectedSendResponse{
		RequestID: i.RequestID, MsgID: i.MsgID, RuleID: i.RuleID, State: i.State,
		Attempt: i.Attempt, ActionDigest: i.ActionDigest, LogicalDigest: i.LogicalDigest,
		CredentialID: i.CredentialID, CredentialDigest: i.CredentialDigest,
		ReceiptDigest: i.ReceiptDigest, AttestationDigest: i.AttestationDigest,
		AttestationRequestDigest: i.AttestationRequestDigest, Deadline: i.Deadline,
		Reason: i.Reason,
	}
}

// runProtectedSendAction executes the offline sender resolution commands of
// `a2a send`: --attest-request, --abandon, --resolve and --close-conflict.
func runProtectedSendAction(dataDir, action, requestID, reason, attestationPath, outPath string,
	stdout, stderr io.Writer, js bool) error {
	releaseLock, err := protectedAcquireDaemonLock(dataDir, "send --"+action)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer releaseLock()
	cfg, err := config.Load(dataDir)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("keys: %w", err))
	}
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: config delegation_policy_key: %v",
			delegationprovisioning.ErrPolicyKeyChanged, err))
	}
	if _, err := delegationrecovery.RecoverAdmin(delegationrecovery.Options{
		DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(cfg),
		Warn:     func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	}); err != nil {
		if errors.Is(err, delegationprovisioning.ErrProvisioningIncomplete) {
			return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: delegationprovisioning.ModeProvisioning})
		}
		return withCode(ExitRejected, err)
	}
	if err := delegationrecovery.RunSenderRecovery(dataDir, cfg.NodeID, keys.Sign); err != nil {
		// close-conflict owns the publication gate. A pending conflict event
		// publication must reach CloseConflict so it returns the documented
		// conflict_publication_pending refusal; conflicting event bytes remain
		// integrity failures and abort here.
		if action != "close-conflict" ||
			!errors.Is(err, delegationintents.ErrConflictPublication) ||
			errors.Is(err, delegationintents.ErrConflict) {
			return withCode(ExitRejected, err)
		}
	}
	r, _, err := protectedLoadNodeRosterReadOnly(dataDir, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(dataDir, "state", "delegation-policy"),
		filepath.Join(dataDir, "protected", "delegation-policy.head"), keys.Sign, policyPub)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	ps.SetNodeID(cfg.NodeID)
	policy, err := ps.VerifiedHead()
	if err != nil || policy == nil {
		_ = ps.Close()
		if err == nil {
			err = errors.New("installed policy head is missing")
		}
		return withCode(ExitRejected, err)
	}
	defer ps.Close()
	policyAt := func(seq uint64) (string, bool) {
		if seq >= 1<<53 {
			return "", false
		}
		p, err := ps.PolicyAt(int64(seq))
		if err != nil || p == nil {
			return "", false
		}
		d, err := p.Digest()
		if err != nil {
			return "", false
		}
		return d, true
	}
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
		Roster: r, Policy: policy, PolicyAt: policyAt,
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer mgr.Close()
	var intent *delegationintents.Intent
	var raw []byte
	var digest string
	switch action {
	case "attest-request":
		raw, digest, err = mgr.AttestRequest(requestID)
		if err != nil {
			return withCode(ExitRejected, err)
		}
		path := outPath
		if path == "" {
			path = filepath.Join(dataDir, "protected", "attestation-request.json")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return withCode(ExitRejected, err)
		}
		if _, err := secretfile.Write(path, raw, 0o600, secretfile.Key); err != nil {
			return withCode(ExitRejected, fmt.Errorf("attestation request file: %w", err))
		}
		cur, _ := mgr.LookupByRequestID(requestID)
		if js {
			out := struct {
				RequestID     string `json:"request_id"`
				MsgID         string `json:"msg_id"`
				RequestDigest string `json:"request_digest"`
				RequestPath   string `json:"request_path"`
			}{requestID, "", digest, path}
			if cur != nil {
				out.MsgID = cur.MsgID
			}
			return printJSON(stdout, out)
		}
		if cur != nil {
			fmt.Fprintf(stdout, "request_id: %s\nmsg_id: %s\n", cur.RequestID, cur.MsgID)
		}
		fmt.Fprintf(stdout, "request_digest: %s\nrequest_path: %s\n", digest, path)
		return nil
	case "abandon":
		if reason == "" {
			reason = "abandoned"
		}
		intent, err = mgr.Abandon(requestID, reason)
	case "resolve":
		if attestationPath == "" {
			return usageErr("--resolve requires --attestation FILE (or --resolve-attestation FILE)")
		}
		if !isReasonCode(reason) {
			return usageErr("--resolve requires --reason CODE matching [a-z0-9_]{1,64}")
		}
		raw, err = readAttestationFile(attestationPath)
		if err == nil {
			intent, err = mgr.ResolveAttestation(requestID, raw, reason)
		}
	case "close-conflict":
		if !isReasonCode(reason) {
			return usageErr("--close-conflict requires --reason CODE matching [a-z0-9_]{1,64}")
		}
		intent, err = mgr.CloseConflict(requestID, reason)
	default:
		return usageErr("unknown send action %q", action)
	}
	if err != nil {
		return withCode(ExitRejected, err)
	}
	resp := cliIntentResponse(intent, "refused")
	if js {
		return printJSON(stdout, resp)
	}
	if resp.MsgID != "" {
		fmt.Fprintf(stdout, "msg_id: %s\n", resp.MsgID)
	}
	fmt.Fprintf(stdout, "request_id: %s\nstate: %s\nattempt: %d\n", resp.RequestID, resp.State, resp.Attempt)
	if resp.Reason != "" {
		fmt.Fprintf(stdout, "reason: %s\n", resp.Reason)
	}
	return nil
}

func readAttestationFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("attestation file must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, delegationattestation.MaxAttestationBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > delegationattestation.MaxAttestationBytes {
		return nil, errors.New("attestation file is too large")
	}
	return raw, nil
}
