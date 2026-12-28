package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"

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
	bad := apiErr(localapi.CodeBadRequest, "invalid delegation protection request")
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
	mode, containedRule, merr := n.currentDelegationMode()
	if merr != nil {
		return nil, apiErr(localapi.CodeInternal, "delegation mode unavailable: %v", merr)
	}
	if mode != "" && mode != delegationprovisioning.ModeUnprovisioned {
		if mode == delegationprovisioning.ModeReleased || mode == delegationprovisioning.ModeRetired ||
			mode == delegationprovisioning.ModeProvisioning {
			return nil, apiErr(localapi.CodeConflict, "protected delegation refused in %s mode", mode)
		}
		candidate, verr := dp.Verify(req.Change, n.keys.Sign.Public().(ed25519.PublicKey))
		if verr != nil {
			return nil, apiErr(localapi.CodeBadRequest, "invalid delegation protection change")
		}
		prev, perr := delegationprovisioning.LoadProtectionHead(n.dataDir, n.keys.Sign)
		if perr != nil {
			return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
		}
		if mode == delegationprovisioning.ModeContained {
			if prev == nil {
				return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
			}
			pd, derr1 := prev.Digest()
			cd, derr2 := candidate.Digest()
			if derr1 != nil || derr2 != nil {
				return nil, apiErr(localapi.CodeInternal, "delegation protection digest unavailable")
			}
			if pd != cd && dp.Downgrade(prev, candidate) == nil {
				return nil, apiErr(localapi.CodeConflict, "contained mode accepts only protection downgrades")
			}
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
		if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
			DataDir: n.dataDir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
			Policy: policy, Roster: r, RosterRaw: raw, Mode: mode, Roles: roles,
			Protection: candidate, Switches: delegationprovisioning.SwitchesFromConfig(n.cfg),
			ContainedRuleID: containedRule,
			StatusRuleID:    n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
		}); err != nil {
			return nil, apiErr(localapi.CodeConflict, "delegation protection change violates %s profile: %v", mode, err)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	result, err := applyProtectionChange(n.dataDir, n.cfg, n.keys, req.Change, req.Reason, p.digest)
	switch {
	case errors.Is(err, errProtectionInput), errors.Is(err, dp.ErrNoTransition):
		return nil, apiErr(localapi.CodeBadRequest, "invalid delegation protection change")
	case errors.Is(err, dp.ErrStaleRevision), errors.Is(err, dp.ErrConflict), errors.Is(err, dp.ErrSuccessor), errors.Is(err, delegationadminaudit.ErrConflict):
		return nil, apiErr(localapi.CodeConflict, "conflicting delegation protection change")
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
