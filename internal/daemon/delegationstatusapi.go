package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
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
	required, rerr := n.signedStatusAuditRequired()
	if rerr != nil {
		return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, rerr))
	}
	var rec *ds.Record
	var err error
	if required {
		if err := n.checkStatusAuditReader(); err != nil {
			return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, err))
		}
		if err := n.resolvePresentStatusPending(s); err != nil {
			return nil, statusStoreError(err)
		}
		c, digest, canonical, err := canonicalCredential(req.Credential)
		if err != nil {
			return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrInvalid, err))
		}
		existing, ok, err := s.CredentialRecordByID(c.ID)
		if err != nil {
			return nil, statusStoreError(err)
		}
		if ok {
			if existing.CredentialDigest != digest {
				return nil, statusStoreError(ds.ErrConflict)
			}
			rec = existing
		} else {
			cfg := s.Config()
			eventTime := ids.Now()
			subjectNode, subjectAgent := c.SubjectNode, c.SubjectAgent
			err = n.executeStatusMutation(s, "register", canonical, func(entryDigest string) (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error) {
				ev, err := delegationadminaudit.NewCredentialIssuanceEvent(n.cfg.NodeID, n.statusAuditActor(), cfg.Domain,
					subjectNode, subjectAgent, c.ID, digest, eventTime, "credential_registration")
				if err != nil {
					return nil, delegationwriteahead.Locator{}, nil, err
				}
				loc := delegationwriteahead.Locator{
					Type: delegationwriteahead.LocatorStatus, Kind: ev.Kind, EntryDigest: entryDigest,
				}
				return ev, loc, func() error {
					r, e := s.RegisterCredential(req.Credential)
					if e == nil {
						rec = r
					}
					return e
				}, nil
			})
			if err != nil {
				return nil, statusStoreError(err)
			}
		}
	} else {
		rec, err = s.RegisterCredential(req.Credential)
		if err != nil {
			return nil, statusStoreError(err)
		}
		n.audit(map[string]any{"side": "status_authority", "event": "delegation_credential_registered", "id": rec.ID, "credential_digest": rec.CredentialDigest})
	}
	seq, err := s.RevocationSequence()
	if err != nil {
		return nil, statusStoreError(err)
	}
	if rec == nil {
		return nil, statusStoreError(ds.ErrStorage)
	}
	return localapi.DelegationStatusCredentialResponse{ID: rec.ID, CredentialDigest: rec.CredentialDigest, RevocationSequence: seq}, nil
}

var statusKIDRE = regexp.MustCompile(`^sha256:[0-9a-f]{32}$`)

func validStatusRevokeInput(kind, value string) bool {
	switch kind {
	case "id":
		return ids.ValidateUUIDv7(value) == nil && strings.ToLower(value) == value
	case "kid":
		return statusKIDRE.MatchString(value)
	case "agent":
		return identity.ValidAgentName(value)
	}
	return false
}

func (n *Node) apiStatusRevoke(r *http.Request, s *ds.Store) (any, error) {
	var req localapi.DelegationStatusRevokeRequest
	if err := decodeStatusRequest(r, &req, "kind", "value"); err != nil {
		return nil, err
	}
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	if req.Kind != "id" && req.Kind != "kid" && req.Kind != "agent" {
		return nil, apiErr(localapi.CodeBadRequest, "invalid revocation kind")
	}
	if !validStatusRevokeInput(req.Kind, req.Value) {
		return nil, statusStoreError(ds.ErrInvalid)
	}
	required, rerr := n.signedStatusAuditRequired()
	if rerr != nil {
		return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, rerr))
	}
	if required {
		if err := n.checkStatusAuditReader(); err != nil {
			return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, err))
		}
		if err := n.resolvePresentStatusPending(s); err != nil {
			return nil, statusStoreError(err)
		}
		var already bool
		var err error
		switch req.Kind {
		case "id":
			already, err = s.IsRevokedID(req.Value)
		case "kid":
			already, err = s.IsRevokedKID(req.Value)
		case "agent":
			already, err = s.IsAgentDisabled(req.Value)
		}
		if err != nil {
			return nil, statusStoreError(err)
		}
		if !already {
			cfg := s.Config()
			heads, herr := n.statusAuditHeads(s)
			if herr != nil {
				return nil, statusStoreError(herr)
			}
			eventTime := ids.Now()
			subjectNode, subjectAgent := n.statusAuditSubject(s, req.Value)
			if req.Kind == "agent" {
				// The disablement subject is the requested target agent; the
				// policy fallback describes a rule's configured subject and can
				// name a different agent.
				subjectNode, subjectAgent = "", req.Value
			}
			storeID, siderr := statusAuditStoreIdentity(cfg)
			if siderr != nil {
				return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, siderr))
			}
			var previewKind string
			var previewPayload any
			var apply func() error
			var eventKind, reason string
			switch req.Kind {
			case "id":
				previewKind, previewPayload, eventKind, reason = "revoke_id", req.Value, "credential_revocation", "credential_revocation"
				apply = func() error { return s.RevokeID(req.Value) }
			case "kid":
				previewKind, previewPayload, eventKind, reason = "revoke_kid", req.Value, "status_change", "revoke_kid"
				apply = func() error { return s.RevokeKID(req.Value) }
			case "agent":
				previewKind, previewPayload, eventKind, reason = "disable_agent", req.Value, "status_change", "disable_agent"
				apply = func() error { return s.DisableAgent(req.Value) }
			}
			err = n.executeStatusMutation(s, previewKind, previewPayload, func(entryDigest string) (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error) {
				var ev *delegationadminaudit.Event
				var e error
				switch req.Kind {
				case "id":
					ev, e = delegationadminaudit.NewCredentialRevocationEvent(n.cfg.NodeID, n.statusAuditActor(), cfg.Domain,
						subjectNode, subjectAgent, req.Value, entryDigest, eventTime, reason)
				default:
					ev, e = delegationadminaudit.NewStatusChangeEvent(n.cfg.NodeID, n.statusAuditActor(), cfg.Domain,
						subjectNode, subjectAgent, storeID, reason, uint64(heads.PolicySeq), entryDigest, eventTime)
				}
				if e != nil {
					return nil, delegationwriteahead.Locator{}, nil, e
				}
				loc := delegationwriteahead.Locator{
					Type: delegationwriteahead.LocatorStatus, Kind: eventKind,
					PolicySeq: ev.PolicySeq, EntryDigest: entryDigest,
				}
				return ev, loc, apply, nil
			})
			if err != nil {
				return nil, statusStoreError(err)
			}
		}
		seq, err := s.RevocationSequence()
		if err != nil {
			return nil, statusStoreError(err)
		}
		return localapi.DelegationStatusRevokeResponse{RevocationSequence: seq}, nil
	}
	var err error
	switch req.Kind {
	case "id":
		err = s.RevokeID(req.Value)
	case "kid":
		err = s.RevokeKID(req.Value)
	case "agent":
		err = s.DisableAgent(req.Value)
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
	required, rerr := n.signedStatusAuditRequired()
	if rerr != nil {
		return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, rerr))
	}
	if required {
		if err := n.checkStatusAuditReader(); err != nil {
			return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, err))
		}
		if err := n.resolvePresentStatusPending(s); err != nil {
			return nil, statusStoreError(err)
		}
		current, err := s.RuleEnabled()
		if err != nil {
			return nil, statusStoreError(err)
		}
		if current != req.Enabled {
			cfg := s.Config()
			heads, herr := n.statusAuditHeads(s)
			if herr != nil {
				return nil, statusStoreError(herr)
			}
			eventTime := ids.Now()
			subjectNode, subjectAgent := n.statusAuditSubject(s, "")
			storeID, siderr := statusAuditStoreIdentity(cfg)
			if siderr != nil {
				return nil, statusStoreError(fmt.Errorf("%w: %v", ds.ErrStorage, siderr))
			}
			err = n.executeStatusMutation(s, "set_rule", req.Enabled, func(entryDigest string) (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error) {
				ev, e := delegationadminaudit.NewStatusChangeEvent(n.cfg.NodeID, n.statusAuditActor(), cfg.Domain,
					subjectNode, subjectAgent, storeID, "set_rule", uint64(heads.PolicySeq), entryDigest, eventTime)
				if e != nil {
					return nil, delegationwriteahead.Locator{}, nil, e
				}
				loc := delegationwriteahead.Locator{
					Type: delegationwriteahead.LocatorStatus, Kind: ev.Kind,
					PolicySeq: ev.PolicySeq, EntryDigest: entryDigest,
				}
				return ev, loc, func() error { return s.SetRuleEnabled(req.Enabled) }, nil
			})
			if err != nil {
				return nil, statusStoreError(err)
			}
		}
		seq, err := s.RevocationSequence()
		if err != nil {
			return nil, statusStoreError(err)
		}
		return localapi.DelegationStatusRuleResponse{Enabled: req.Enabled, RevocationSequence: seq}, nil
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
