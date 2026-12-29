package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// Check the complete wrapper before typed decoding. Keep the signed bytes
// intact for Verify, including its independent size and canonical form checks.
func decodeProtectionRequest(r *http.Request, req *localapi.DelegationProtectionRequest) error {
	const limit = dp.MaxChangeBytes + 128 // Wrapper and a reason of up to 64 bytes.
	bad := apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection request")
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit {
		return bad
	}
	value, err := jcs.Decode(raw)
	obj, ok := value.(map[string]any)
	if err != nil || !ok || len(obj) != 2 || obj["change"] == nil || obj["reason"] == nil {
		return bad
	}
	canonical, err := jcs.Encode(value)
	if err != nil || !bytes.Equal(raw, canonical) || json.Unmarshal(raw, req) != nil {
		return bad
	}
	return nil
}

// inspectProtectionHeadForValidation reads and audit-verifies the current
// protection head through read-only inspection. It never opens a store handle
// or advances a checkpoint.
func inspectProtectionHeadForValidation(dataDir string, nodeKey ed25519.PrivateKey) (*dp.Change, *dp.Change, string, error) {
	dir := filepath.Join(dataDir, "state", "protection")
	cp := filepath.Join(dataDir, "protected", "protection.head")
	insp, err := dp.InspectRecovery(dir, cp, nodeKey)
	if err != nil {
		return nil, nil, "", err
	}
	if insp.Head == nil {
		return nil, nil, "", dp.ErrMissing
	}
	if insp.Head.Revision > 1 {
		adminInsp, aerr := delegationadminaudit.InspectAllowAhead(
			filepath.Join(dataDir, "state", "delegation-admin-audit"),
			filepath.Join(dataDir, "protected", "delegation-admin-audit.head"), nodeKey)
		if aerr != nil {
			return nil, nil, "", aerr
		}
		if verr := dp.VerifyHeadAuditRecords(insp.Previous, insp.Head, insp.HeadDigest, adminInsp.Records); verr != nil {
			return nil, nil, "", verr
		}
	}
	return insp.Head, insp.Previous, insp.HeadDigest, nil
}

func (n *Node) apiDelegationProtection(r *http.Request) (any, error) {
	if err := operatorOnly(r, "change delegation protection"); err != nil {
		return nil, err
	}
	p := n.protection
	if n.cfg == nil || !n.cfg.ProtectionEnabled || p == nil {
		return nil, apiErr(localapi.CodeNotFound, "delegation protection not enabled")
	}
	var req localapi.DelegationProtectionRequest
	if err := decodeProtectionRequest(r, &req); err != nil {
		return nil, err
	}
	// Local bearers can also fit the reason-code alphabet and length.
	if _, credential := n.agents.Scope(req.Reason); credential {
		return nil, apiErr(localapi.CodeBadRequest, "invalid delegation protection reason")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	mode, containedRule, merr := n.currentDelegationMode()
	if merr != nil {
		return nil, apiErr(localapi.CodeInternal, "delegation mode unavailable: %v", merr)
	}
	if mode != "" && mode != delegationprovisioning.ModeUnprovisioned {
		if mode == delegationprovisioning.ModeReleased || mode == delegationprovisioning.ModeRetired ||
			mode == delegationprovisioning.ModeProvisioning {
			return nil, apiErr(localapi.CodeConflict, "protected delegation refused in %s mode", mode)
		}
		// Resolve any interrupted protection audit publication while holding
		// p.mu so concurrent requests never observe the journal-committed,
		// audit-incomplete window.
		if _, rerr := dp.ResolvePendingProtectionAudit(n.dataDir, n.keys.Sign, nil); rerr != nil {
			if errors.Is(rerr, delegationadminaudit.ErrConflict) {
				return nil, apiErr(localapi.CodeIntegrityFailure, "delegation protection audit integrity failure")
			}
			return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
		}
		candidate, verr := dp.Verify(req.Change, n.keys.Sign.Public().(ed25519.PublicKey))
		if verr != nil || !delegationadminaudit.ValidReason(req.Reason) || candidate.Revision < 2 {
			return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection change")
		}
		head, previous, curDigest, herr := inspectProtectionHeadForValidation(n.dataDir, n.keys.Sign)
		if herr != nil {
			return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
		}
		if err := dp.CheckExpectedPredecessor(head, candidate); err != nil {
			switch {
			case errors.Is(err, dp.ErrStaleRevision):
				return nil, apiErr(localapi.CodeStalePredecessor, "stale delegation protection predecessor")
			case errors.Is(err, dp.ErrConflict):
				return nil, apiErr(localapi.CodeRevisionConflict, "conflicting delegation protection revision")
			default:
				return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection successor")
			}
		}
		candDigest, derr := candidate.Digest()
		if derr != nil {
			return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection change")
		}
		exactRetry := candidate.Revision == head.Revision && candDigest == curDigest
		if exactRetry {
			if len(dp.Transitions(previous, head)) == 0 {
				return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection successor")
			}
		} else {
			if cerr := dp.CheckSuccessor(head, candidate); cerr != nil {
				return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection successor")
			}
			if len(dp.Transitions(head, candidate)) == 0 {
				return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection successor")
			}
		}
		if mode == delegationprovisioning.ModeContained && !exactRetry && !dp.IsDowngradeOnly(head, candidate) {
			return nil, apiErr(localapi.CodeConflict, "contained mode accepts only protection downgrades")
		}
		policy := n.delegationPolicy
		if policy == nil {
			var lerr error
			policy, _, lerr = loadStartupPolicy(n.dataDir, n.keys, n.cfg)
			if lerr != nil {
				return nil, apiErr(localapi.CodeInternal, "delegation policy unavailable: %v", lerr)
			}
		}
		if n.rs == nil {
			return nil, apiErr(localapi.CodeInternal, "roster unavailable")
		}
		r, raw := n.rs.Current()
		if r == nil || len(raw) == 0 {
			return nil, apiErr(localapi.CodeInternal, "roster unavailable")
		}
		roles := n.delegationRoles
		if len(roles) == 0 {
			if m, oerr := delegationprovisioning.Open(n.dataDir, n.cfg.NodeID, n.keys.Sign); oerr == nil && m != nil {
				roles, _ = delegationprovisioning.RolesOf(m)
			}
		}
		pinnedRaw := authenticatedPinnedRosterRaw(n.rs, policy)
		if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
			DataDir: n.dataDir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
			Policy: policy, Roster: r, RosterRaw: raw, PinnedRosterRaw: pinnedRaw,
			Mode: mode, Roles: roles,
			Protection: candidate, Switches: delegationprovisioning.SwitchesFromConfig(n.cfg),
			ContainedRuleID: containedRule,
			StatusRuleID:    n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
		}); err != nil {
			return nil, apiErr(localapi.CodeConflict, "delegation protection change violates %s profile: %v", mode, err)
		}
	}
	result, err := applyProtectionChange(n.dataDir, n.cfg, n.keys, req.Change, req.Reason, p.digest)
	switch {
	case errors.Is(err, delegationadminaudit.ErrConflict):
		return nil, apiErr(localapi.CodeIntegrityFailure, "delegation protection audit integrity failure")
	case errors.Is(err, dp.ErrStaleRevision):
		return nil, apiErr(localapi.CodeStalePredecessor, "stale delegation protection predecessor")
	case errors.Is(err, dp.ErrConflict):
		return nil, apiErr(localapi.CodeRevisionConflict, "conflicting delegation protection revision")
	case errors.Is(err, dp.ErrSuccessor), errors.Is(err, dp.ErrNoTransition),
		errors.Is(err, errProtectionInput):
		return nil, apiErr(localapi.CodeInvalidSuccessor, "invalid delegation protection successor")
	case errors.Is(err, delegationprovisioning.ErrProfileViolation):
		return nil, apiErr(localapi.CodeConflict, "delegation protection change violates the profile: %v", err)
	case err != nil || result == nil || result.selector == nil:
		return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
	}
	// A retry may be the first successful publication after a durable append.
	notice := result.Notice
	p.digest = notice.Digest
	p.selector.Store(result.selector)
	return localapi.DelegationProtectionResponse{
		Revision: notice.Revision, Digest: notice.Digest, Downgrade: notice.Downgrade != nil,
	}, nil
}
