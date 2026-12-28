package daemon

import (
	"bytes"
	"errors"
	"io"
	"net/http"

	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func (n *Node) statusOperator(action string, handle func(*http.Request, *ds.Store) (any, error)) apiFunc {
	return func(r *http.Request) (any, error) {
		if err := operatorOnly(r, action); err != nil {
			return nil, err
		}
		if mode, _, merr := n.currentDelegationMode(); merr == nil && mode != "" &&
			mode != "unprovisioned" && mode != "normal" {
			return nil, apiErr(localapi.CodeNotFound, "delegation status authority is unavailable in %s mode", mode)
		}
		s, _ := n.delegationStatus.(*ds.Store)
		if s == nil {
			return nil, apiErr(localapi.CodeNotFound, "delegation status authority not enabled")
		}
		return handle(r, s)
	}
}

// Validate the complete body and exact field set before typed decoding.
// In particular, null and omission must never turn into enabled=false.
func decodeStatusRequest(r *http.Request, req any, fields ...string) error {
	const limit = 1 << 16
	bad := apiErr(localapi.CodeBadRequest, "invalid delegation status request")
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit {
		return bad
	}
	value, err := jcs.Decode(raw)
	obj, ok := value.(map[string]any)
	if err != nil || !ok || len(obj) != len(fields) {
		return bad
	}
	for _, field := range fields {
		if obj[field] == nil {
			return bad
		}
	}
	copyReq := r.WithContext(r.Context())
	copyReq.Body = io.NopCloser(bytes.NewReader(raw))
	return decodeLimit(copyReq, req, limit)
}

func statusStoreError(err error) error {
	switch {
	case errors.Is(err, ds.ErrStorage):
	// Storage failures can wrap validation errors.
	case errors.Is(err, ds.ErrInvalid):
		return apiErr(localapi.CodeBadRequest, "invalid delegation status input")
	case errors.Is(err, ds.ErrConflict):
		return apiErr(localapi.CodeConflict, "conflicting delegation status state")
	}
	return apiErr(localapi.CodeInternal, "delegation status storage unavailable")
}

func (n *Node) apiStatusCredential(r *http.Request, s *ds.Store) (any, error) {
	if n.currentDelegationProfile() == "first" {
		return nil, &localapi.Error{Code: localapi.CodeDisabledByProfile,
			Message: "direct status credential registration is disabled by profile first; issuance registers credentials internally"}
	}
	var req localapi.DelegationStatusCredentialRequest
	if err := decodeStatusRequest(r, &req, "credential"); err != nil {
		return nil, err
	}
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	rec, err := s.RegisterCredential(req.Credential)
	if err != nil {
		return nil, statusStoreError(err)
	}
	n.audit(map[string]any{"side": "status_authority", "event": "delegation_credential_registered", "id": rec.ID, "credential_digest": rec.CredentialDigest})
	seq, err := s.RevocationSequence()
	if err != nil {
		return nil, statusStoreError(err)
	}
	return localapi.DelegationStatusCredentialResponse{ID: rec.ID, CredentialDigest: rec.CredentialDigest, RevocationSequence: seq}, nil
}

func (n *Node) apiStatusRevoke(r *http.Request, s *ds.Store) (any, error) {
	var req localapi.DelegationStatusRevokeRequest
	if err := decodeStatusRequest(r, &req, "kind", "value"); err != nil {
		return nil, err
	}
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	var err error
	switch req.Kind {
	case "id":
		err = s.RevokeID(req.Value)
	case "kid":
		err = s.RevokeKID(req.Value)
	case "agent":
		err = s.DisableAgent(req.Value)
	default:
		return nil, apiErr(localapi.CodeBadRequest, "invalid revocation kind")
	}
	if err != nil {
		return nil, statusStoreError(err)
	}
	seq, err := s.RevocationSequence()
	if err != nil {
		return nil, statusStoreError(err)
	}
	n.audit(map[string]any{"side": "status_authority", "event": "delegation_revoked", "kind": req.Kind, "value": req.Value, "revocation_sequence": seq})
	return localapi.DelegationStatusRevokeResponse{RevocationSequence: seq}, nil
}

func (n *Node) apiStatusRule(r *http.Request, s *ds.Store) (any, error) {
	var req localapi.DelegationStatusRuleRequest
	if err := decodeStatusRequest(r, &req, "enabled"); err != nil {
		return nil, err
	}
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	if req.Enabled && !n.statusRulePolicyAllowed {
		return nil, apiErr(localapi.CodeConflict, "policy rule is disabled")
	}
	if err := s.SetRuleEnabled(req.Enabled); err != nil {
		return nil, statusStoreError(err)
	}
	seq, err := s.RevocationSequence()
	if err != nil {
		return nil, statusStoreError(err)
	}
	n.audit(map[string]any{"side": "status_authority", "event": "delegation_rule_changed", "enabled": req.Enabled, "revocation_sequence": seq})
	return localapi.DelegationStatusRuleResponse{Enabled: req.Enabled, RevocationSequence: seq}, nil
}

func (n *Node) apiStatusSummary(_ *http.Request, s *ds.Store) (any, error) {
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	enabled, err := s.RuleEnabled()
	if err != nil {
		return nil, statusStoreError(err)
	}
	h, err := s.CopyHeads()
	if err != nil {
		return nil, statusStoreError(err)
	}
	seq, err := s.RevocationSequence()
	if err != nil {
		return nil, statusStoreError(err)
	}
	count, err := s.RecordCount()
	if err != nil {
		return nil, statusStoreError(err)
	}
	return localapi.DelegationStatusSummary{Enabled: true, RuleEnabled: enabled, RevocationSequence: seq, RecordCount: count,
		RosterSeq: h.RosterSeq, RosterDigest: h.RosterDigest, PolicySeq: h.PolicySeq, PolicyDigest: h.PolicyDigest}, nil
}
