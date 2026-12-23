package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

const delegationIssueChallengePath = "/v1/delegation/issue/challenge"

func (n *Node) loadDelegationIssuance() (*delegationissuance.Store, *delegationpolicy.Rule, error) {
	if !n.cfg.DelegationIssuerEnabled {
		return nil, nil, nil
	}
	p := n.delegationPolicy
	if p == nil {
		return nil, nil, errors.New("delegation policy required")
	}
	var found *delegationpolicy.Rule
	for i := range p.Rules {
		if p.Rules[i].RuleID == n.cfg.DelegationIssuerRuleID {
			if found != nil {
				return nil, nil, errors.New("duplicate issuance rule")
			}
			found = &p.Rules[i]
		}
	}
	if found == nil {
		return nil, nil, errors.New("missing issuance rule")
	}
	rule := *found
	if !rule.Enabled {
		return nil, nil, errors.New("issuance rule is disabled")
	}
	pub := n.keys.Sign.Public().(ed25519.PublicKey)
	if rule.Issuer != n.cfg.NodeID || rule.IssuerKey != identity.SignKeyString(pub) {
		return nil, nil, errors.New("issuance rule does not authorize local node and key")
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
	return store, &rule, nil
}

func (n *Node) handleDelegationIssueChallenge(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if n.protection == nil || n.delegationIssuance == nil || n.delegationPolicy == nil || n.issuanceRule == nil || !n.issuanceRule.Enabled {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	q, err := delegationexchange.ParseIssueQuery(body)
	if err != nil {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	p, rule := n.delegationPolicy, *n.issuanceRule
	bad := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	unavailable := func() { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable) }
	if !n.policyRosterCurrent() {
		unavailable()
		return
	}
	pd, err := p.Digest()
	if err != nil {
		unavailable()
		return
	}
	qd, err := q.Digest()
	if err != nil {
		bad()
		return
	}
	callerPub, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil || q.CallerKID != identity.Fingerprint(callerPub) {
		bad()
		return
	}
	a := q.Action
	if q.Issuer != n.cfg.NodeID || q.Domain != p.Domain || q.RuleID != rule.RuleID ||
		q.RosterSeq != p.RosterSeq || q.RosterDigest != p.RosterDigest ||
		q.PolicySeq != p.Seq || q.PolicyDigest != pd ||
		peerID != a.SubjectNode || a.SubjectNode != rule.SubjectNode || a.SubjectAgent != rule.SubjectAgent ||
		a.RepresentedAgent != rule.RepresentedAgent || a.AudienceNode != rule.AudienceNode ||
		a.DestinationNode != rule.AudienceNode || a.DestinationAgent != rule.DestinationAgent ||
		a.Operation != rule.Operation || a.MessageKind != rule.MessageKind || a.RequestID != a.IdempotencyKey {
		bad()
		return
	}
	now := time.Now().UTC()
	created, err := ids.Parse(q.CreatedAt)
	if err != nil || ids.Format(created) != q.CreatedAt || now.Sub(created).Abs() > 5*time.Second {
		bad()
		return
	}
	policyEnd, err := ids.Parse(p.NotAfter)
	if err != nil || ids.Format(policyEnd) != p.NotAfter || !now.Before(policyEnd) {
		unavailable()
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
		Domain: q.Domain, Issuer: q.Issuer, IssuerKID: n.keys.KeyID(),
		SubjectNode: a.SubjectNode, SubjectAgent: a.SubjectAgent, CallerKID: q.CallerKID, RuleID: q.RuleID,
		RequestDigest: qd, RequestID: a.RequestID, ActionDigest: actionDigest,
		RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
		ClientNonce: q.ClientNonce, Challenge: hex.EncodeToString(rawChallenge[:]),
		IssuedAt: ids.Format(issued), NotAfter: ids.Format(notAfter),
	}
	signed, err := delegationexchange.SignIssueChallenge(ch, n.keys.Sign)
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
