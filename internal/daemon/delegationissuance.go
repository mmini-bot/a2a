package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

const delegationIssuePath = "/v1/delegation/issue"
const delegationIssueChallengePath = delegationIssuePath + "/challenge"

func (n *Node) loadDelegationIssuance() (*delegationissuance.Store, *delegationpolicy.Rule, error) {
	if !n.cfg.DelegationIssuerEnabled {
		return nil, nil, nil
	}
	p := n.delegationPolicy
	if p == nil || n.protection == nil {
		return nil, nil, errors.New("protection and delegation policy required")
	}
	var found *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		matches := n.cfg.DelegationIssuerRuleID != "" && r.RuleID == n.cfg.DelegationIssuerRuleID
		if n.cfg.DelegationIssuerRuleID == "" && r.Enabled && r.Issuer == n.cfg.NodeID {
			matches = true
		}
		if matches {
			if found != nil {
				return nil, nil, errors.New("duplicate issuance rule")
			}
			found = r
		}
	}
	if found == nil {
		return nil, nil, errors.New("missing issuance rule")
	}
	rule := *found
	if !rule.Enabled {
		return nil, nil, errors.New("issuance rule is disabled")
	}
	// A local issuer is co-located with the transport role, so it signs with a
	// dedicated issuer key rather than the node signing key. The node key still
	// authenticates transport and the local storage checkpoint.
	key, err := identity.LoadEd25519(filepath.Join(n.dataDir, "keys", "delegation-issuer.ed25519"))
	if err != nil {
		return nil, nil, fmt.Errorf("load delegation issuer key: %w", err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if rule.Issuer != n.cfg.NodeID || rule.IssuerKey != identity.SignKeyString(pub) {
		return nil, nil, errors.New("issuance rule does not authorize local node and key")
	}
	if pub.Equal(n.keys.Sign.Public().(ed25519.PublicKey)) {
		return nil, nil, errors.New("issuer key must differ from node signing key")
	}
	if p.Seq < 1 || p.Seq > 1<<53-1 || !n.policyRosterCurrent() {
		return nil, nil, errors.New("invalid or stale delegation heads")
	}
	if _, err := p.Digest(); err != nil {
		return nil, nil, err
	}
	store, err := delegationissuance.OpenStore(filepath.Join(n.dataDir, "state", "delegation-issuance"),
		filepath.Join(n.dataDir, "protected", "delegation-issuance.head"), n.keys.Sign)
	if err != nil {
		return nil, nil, err
	}
	n.issuerSigningKey = key
	return store, &rule, nil
}

func (n *Node) issuanceReady() bool {
	r, p := n.issuanceRule, n.delegationPolicy
	return n.protection != nil && n.delegationIssuance != nil && n.issuerSigningKey != nil && p != nil && r != nil && r.Enabled && r.MaxLifetimeSeconds > 0 && slices.Contains(p.Rules, *r)
}

func (n *Node) issuanceKeyID() string {
	return identity.Fingerprint(n.issuerSigningKey.Public().(ed25519.PublicKey))
}

func (n *Node) validateIssueQuery(w http.ResponseWriter, peerID string, q *delegationexchange.IssueQuery, now time.Time, selector *dp.Selector) (time.Time, bool) {
	unavailable := func() (time.Time, bool) {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return time.Time{}, false
	}
	bad := func() (time.Time, bool) { http.Error(w, "bad_query", http.StatusBadRequest); return time.Time{}, false }
	p, rule := n.delegationPolicy, *n.issuanceRule
	start, err := ids.Parse(p.IssuedAt)
	if err != nil || ids.Format(start) != p.IssuedAt || start.After(now.Add(2*time.Second)) || !n.policyRosterCurrent() {
		return unavailable()
	}
	end, err := ids.Parse(p.NotAfter)
	if err != nil || ids.Format(end) != p.NotAfter || !now.Before(end) {
		return unavailable()
	}
	pd, err := p.Digest()
	if err != nil {
		return unavailable()
	}
	caller, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil || q.CallerKID != identity.Fingerprint(caller) {
		return bad()
	}
	a := q.Action
	if q.Issuer != n.cfg.NodeID || q.Domain != p.Domain || q.RuleID != rule.RuleID ||
		q.RosterSeq != p.RosterSeq || q.RosterDigest != p.RosterDigest ||
		q.PolicySeq != p.Seq || q.PolicyDigest != pd ||
		peerID != a.SubjectNode || a.SubjectNode != rule.SubjectNode || a.SubjectAgent != rule.SubjectAgent ||
		a.RepresentedAgent != rule.RepresentedAgent || a.AudienceNode != rule.AudienceNode ||
		a.DestinationNode != rule.AudienceNode || a.DestinationAgent != rule.DestinationAgent ||
		a.Operation != rule.Operation || a.MessageKind != rule.MessageKind || a.RequestID != a.IdempotencyKey {
		return bad()
	}

	created, err := ids.Parse(q.CreatedAt)
	if err != nil || ids.Format(created) != q.CreatedAt || now.Sub(created).Abs() > 5*time.Second {
		return bad()
	}
	state, err := selector.Resolve(a.Operation, a.MessageKind, a.RepresentedAgent, a.DestinationAgent)
	if err != nil || !dp.IsEnforced(state) {
		return unavailable()
	}
	return end, true
}

func (n *Node) handleDelegationIssueChallenge(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.delegationAllowsNormalEndpoint() || !n.issuanceReady() {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	bad := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	unavailable := func() { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable) }
	selector := n.protection.selector.Load()
	q, err := delegationexchange.ParseIssueQuery(body)
	if err != nil {
		bad()
		return
	}
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		unavailable()
		return
	}
	now := trusted.Now.UTC()
	policyEnd, ok := n.validateIssueQuery(w, peerID, q, now, selector)
	if !ok {
		return
	}
	a := q.Action
	qd, err := q.Digest()
	if err != nil {
		bad()
		return
	}
	issued, err := ids.Parse(ids.Format(now))
	if err != nil {
		unavailable()
		return
	}
	notAfter := issued.Add(delegationexchange.MaxChallengeLifetime)
	if policyEnd.Before(notAfter) {
		notAfter = policyEnd
	}
	if !notAfter.After(issued) {
		unavailable()
		return
	}
	actionDigest, err := a.Digest()
	if err != nil {
		bad()
		return
	}
	var rawChallenge [32]byte
	if _, err := rand.Read(rawChallenge[:]); err != nil {
		unavailable()
		return
	}
	ch := &delegationexchange.IssueChallenge{
		V: delegationexchange.Version, Type: delegationexchange.IssueChallengeType,
		Domain: q.Domain, Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(),
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent, CallerKID: q.CallerKID, RuleID: q.RuleID,
		RequestDigest: qd, RequestID: a.RequestID, ActionDigest: actionDigest,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		ClientNonce: q.ClientNonce, Challenge: hex.EncodeToString(rawChallenge[:]),
		IssuedAt: ids.Format(issued), NotAfter: ids.Format(notAfter),
	}
	signed, err := delegationexchange.SignIssueChallenge(ch, n.issuerSigningKey)
	if err != nil {
		unavailable()
		return
	}
	if err := n.delegationIssuance.RecordChallenge(ch); err != nil {
		unavailable()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, signed)
}

func (n *Node) handleDelegationIssue(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	status, _ := n.delegationStatus.(*delegationstatus.Store)
	if !n.delegationAllowsNormalEndpoint() || status == nil || !n.issuanceReady() {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	selector := n.protection.selector.Load()
	caller, err := identity.ParseSignKey(n.issuanceRule.CallerKey)
	if err != nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	req, err := delegationexchange.VerifyIssueRequest(body, caller, n.issuerSigningKey.Public().(ed25519.PublicKey))
	if err != nil {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	// Verification already checked both nested documents and their mutual bindings.
	q, _ := delegationexchange.ParseIssueQuery(req.Query)
	ch, _ := delegationexchange.ParseIssueChallenge(req.Challenge)
	raw := n.commitIssue(w, status, peerID, req, q, ch, selector)
	if raw != nil {
		n.writeSigned(w, r, peerID, f.Nonce, raw)
	}
}

func (n *Node) commitIssue(w http.ResponseWriter, status *delegationstatus.Store, peerID string, req *delegationexchange.IssueRequest, q *delegationexchange.IssueQuery, ch *delegationexchange.IssueChallenge, selector *dp.Selector) []byte {
	n.delegationAuthMu.Lock()
	defer n.delegationAuthMu.Unlock()
	n.statusAPIMu.Lock()
	defer n.statusAPIMu.Unlock()
	unavailable := func() []byte { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable); return nil }
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		return unavailable()
	}
	now := trusted.Now.UTC()
	end, ok := n.validateIssueQuery(w, peerID, q, now, selector)
	if !ok {
		return nil
	}
	start, _ := ids.Parse(ch.IssuedAt)
	deadline, _ := ids.Parse(ch.NotAfter)
	if now.Before(start) || !now.Before(deadline) {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return nil
	}
	reqTime, err := ids.Parse(req.CreatedAt)
	if err != nil || ids.Format(reqTime) != req.CreatedAt || now.Sub(reqTime).Abs() > 5*time.Second ||
		reqTime.Before(start.Add(-5*time.Second)) || reqTime.After(deadline.Add(5*time.Second)) {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return nil
	}

	existing, err := n.delegationIssuance.LookupIssuance(ch.RequestID)
	if err != nil {
		return unavailable()
	}
	var signed []byte
	if existing == nil {
		if _, _, err := status.CredentialByRequestID(ch.RequestID); !errors.Is(err, delegationstatus.ErrUnknown) {
			return unavailable()
		}
		c := n.issueCredential(q, ch, now, end)
		signed, err = credential.SignV2(c, n.issuerSigningKey)
		if err != nil || status.CheckIssuance(c, now) != nil {
			return unavailable()
		}
	}
	// Commit issuance first so status never advertises an uncommitted credential.
	// A crash before registration leaves a permanent gap. Never mint on retry.
	rec, created, err := delegationissuance.Issue(n.delegationIssuance, req, now)
	switch {
	case errors.Is(err, delegationissuance.ErrConflict):
		http.Error(w, localapi.CodeConflict, http.StatusConflict)
		return nil
	case errors.Is(err, delegationissuance.ErrUnknown), errors.Is(err, delegationissuance.ErrMismatch),
		errors.Is(err, delegationissuance.ErrConsumed), errors.Is(err, delegationissuance.ErrExpired),
		errors.Is(err, delegationissuance.ErrNotYetValid):
		http.Error(w, "bad_query", http.StatusBadRequest)
		return nil
	case err != nil:
		return unavailable()
	}
	if created {
		registered, err := status.RegisterCredential(signed)
		if err != nil {
			return unavailable()
		}
		n.audit(map[string]any{"side": "issuer", "event": "delegation_credential_issued", "id": registered.ID, "credential_digest": registered.CredentialDigest})
	} else {
		signed, _, err = status.CredentialByRequestID(ch.RequestID)
		if err != nil {
			return unavailable()
		}
		c, err := credential.VerifyV2(signed, n.issuerSigningKey.Public().(ed25519.PublicKey))
		if err != nil || status.CheckIssuance(c, now) != nil {
			return unavailable()
		}
	}
	resp := &delegationexchange.IssueResponse{
		V: delegationexchange.Version, Type: delegationexchange.IssueResponseType, Domain: q.Domain, Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(),
		RequestDigest: rec.RequestDigest, Challenge: ch.Challenge, Credential: signed, IssuedAt: ids.Format(now),
	}
	if resp.CheckBindings(req) != nil {
		return unavailable()
	}
	raw, err := delegationexchange.SignIssueResponse(resp, n.issuerSigningKey)
	if err != nil {
		return unavailable()
	}
	return raw
}

func (n *Node) issueCredential(q *delegationexchange.IssueQuery, ch *delegationexchange.IssueChallenge, now, end time.Time) *credential.CredentialV2 {
	issued, _ := ids.Parse(ids.Format(now))
	limit := issued.Add(time.Duration(n.issuanceRule.MaxLifetimeSeconds) * time.Second)
	if limit.Before(end) {
		end = limit
	}
	a := q.Action
	return &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: q.Issuer, IssuerKID: n.issuanceKeyID(), Domain: q.Domain, RuleID: q.RuleID,
		RosterSeq: uint64(q.RosterSeq), RosterDigest: q.RosterDigest, PolicySeq: uint64(q.PolicySeq), PolicyDigest: q.PolicyDigest,
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent, CallerKID: q.CallerKID, RepresentedAgent: a.RepresentedAgent,
		AudienceNode: a.AudienceNode, DestinationNode: a.DestinationNode, DestinationAgent: a.DestinationAgent,
		Scope: []string{a.Operation}, Operation: a.Operation, MessageKind: a.MessageKind, RequestID: a.RequestID, ActionDigest: ch.ActionDigest,
		SingleUse: true, IssuedAt: ids.Format(issued), NotBefore: ids.Format(issued), NotAfter: ids.Format(end),
	}
}
