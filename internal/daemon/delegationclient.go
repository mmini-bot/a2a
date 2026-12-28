package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	client "github.com/mmini-bot/a2a/internal/delegationissuanceclient"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func (n *Node) issuerRule(peerID, domain, issuer, ruleID string) (delegationpolicy.Rule, error) {
	if p := n.delegationPolicy; p != nil && p.Domain == domain && issuer == peerID {
		for _, r := range p.Rules {
			if r.Enabled && r.RuleID == ruleID && r.Issuer == issuer {
				return r, nil
			}
		}
	}
	return delegationpolicy.Rule{}, errors.New("issuer not authorized by policy")
}

// The peer transport authenticates the node. Policy may pin a separate
// issuance signing key even when the current server uses its node key.
func (n *Node) issuerVerificationKey(peerID, domain, issuer, ruleID string) (ed25519.PublicKey, error) {
	r, err := n.issuerRule(peerID, domain, issuer, ruleID)
	if err != nil {
		return nil, err
	}
	return identity.ParseSignKey(r.IssuerKey)
}

func (n *Node) issueTransport(peerID string) client.Call {
	return func(ctx context.Context, path string, body []byte) ([]byte, error) {
		markNotSent := func(err error) error {
			return fmt.Errorf("%w: %w", client.ErrNotSent, err)
		}
		if path != delegationIssueChallengePath && path != delegationIssuePath {
			return nil, markNotSent(errors.New("invalid issuance path"))
		}
		peer, ok := n.peer(peerID)
		if !ok {
			return nil, markNotSent(fmt.Errorf("unknown peer %q", peerID))
		}
		raw, err := n.call(ctx, peer, http.MethodPost, path, body)
		if err != nil {
			var notSent interface{ NotSent() bool }
			if errors.As(err, &notSent) && notSent.NotSent() {
				return nil, markNotSent(err)
			}
			var sr *signedRefusalError
			if errors.As(err, &sr) {
				if de, perr := dx.ParseDelegationError(sr.body); perr == nil {
					return nil, de
				}
			}
			return nil, err
		}
		return raw, nil
	}
}

func validateIssuePolicyQuery(p *delegationpolicy.Policy, r delegationpolicy.Rule, nodeID string, q *dx.IssueQuery, now time.Time) (time.Time, error) {
	var zero time.Time
	if p == nil || q == nil || now.IsZero() || !r.Enabled || !slices.Contains(p.Rules, r) ||
		r.Issuer == r.SubjectNode || r.MaxLifetimeSeconds < 1 || r.MaxLifetimeSeconds > 120 || r.MaxDepth != 0 {
		return zero, fmt.Errorf("%w: policy or rule", client.ErrInvalid)
	}
	callerPub, err := identity.ParseSignKey(r.CallerKey)
	if err != nil || q.CallerKID != identity.Fingerprint(callerPub) {
		return zero, fmt.Errorf("%w: caller key", client.ErrInvalid)
	}
	start, e1 := ids.Parse(p.IssuedAt)
	end, e2 := ids.Parse(p.NotAfter)
	if e1 != nil || e2 != nil || ids.Format(start) != p.IssuedAt || ids.Format(end) != p.NotAfter ||
		!start.Before(end) || start.After(now.Add(2*time.Second)) || !now.Before(end) {
		return zero, fmt.Errorf("%w: policy validity", client.ErrInvalid)
	}
	pd, err := p.Digest()
	if err != nil || q.Domain != p.Domain || q.RuleID != r.RuleID || q.Issuer != r.Issuer ||
		q.PolicySeq != p.Seq || q.PolicyDigest != pd || q.RosterSeq != p.RosterSeq || q.RosterDigest != p.RosterDigest {
		return zero, fmt.Errorf("%w: query policy bindings", client.ErrInvalid)
	}
	a := q.Action
	if a.SubjectNode != nodeID || a.SubjectNode != r.SubjectNode || a.SubjectAgent != r.SubjectAgent ||
		a.RepresentedAgent != r.RepresentedAgent || a.AudienceNode != r.AudienceNode ||
		a.DestinationNode != r.AudienceNode || a.DestinationAgent != r.DestinationAgent ||
		a.Operation != r.Operation || a.MessageKind != r.MessageKind {
		return zero, fmt.Errorf("%w: action outside rule", client.ErrInvalid)
	}
	return end, nil
}

func verifyFetchedIssueChallenge(raw []byte, q *dx.IssueQuery, key ed25519.PublicKey, now time.Time) (*dx.IssueChallenge, error) {
	ch, err := dx.VerifyIssueChallenge(raw, key)
	if err == nil {
		err = ch.CheckQueryBindings(q)
	}
	if err != nil {
		return nil, err
	}
	issued, e1 := ids.Parse(ch.IssuedAt)
	expires, e2 := ids.Parse(ch.NotAfter)
	if e1 != nil || e2 != nil || issued.After(now.Add(5*time.Second)) || !now.Before(expires) {
		return nil, fmt.Errorf("%w: challenge validity", client.ErrInvalid)
	}
	return ch, nil
}

func verifyFetchedIssueResponse(raw []byte, req *dx.IssueRequest, key ed25519.PublicKey, r delegationpolicy.Rule, policyEnd, now time.Time) (*dx.IssueResponse, error) {
	resp, err := dx.VerifyIssueResponse(raw, key)
	if err == nil {
		err = resp.CheckBindings(req)
	}
	if err != nil {
		return nil, err
	}
	stamp, err := ids.Parse(resp.IssuedAt)
	if err != nil || now.Sub(stamp).Abs() > 5*time.Second {
		return nil, fmt.Errorf("%w: response time", client.ErrInvalid)
	}
	// The exchange decoder canonicalizes nested JSON. Recover the original signed value.
	var wire struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: response: %w", client.ErrInvalid, err)
	}
	resp.Credential = wire.Credential
	c, err := credential.ParseV2(resp.Credential)
	if err != nil {
		return nil, fmt.Errorf("%w: credential: %w", client.ErrInvalid, err)
	}
	issued, e1 := ids.Parse(c.IssuedAt)
	start, e2 := ids.Parse(c.NotBefore)
	expires, e3 := ids.Parse(c.NotAfter)
	limit := time.Duration(r.MaxLifetimeSeconds) * time.Second
	if e1 != nil || e2 != nil || e3 != nil || now.Before(start) || !now.Before(expires) || expires.After(policyEnd) || expires.Sub(issued) > limit {
		return nil, fmt.Errorf("%w: credential validity", client.ErrInvalid)
	}
	return resp, nil
}

func (n *Node) fetchDelegationIssueChallenge(ctx context.Context, peerID string, q *dx.IssueQuery) ([]byte, *dx.IssueChallenge, error) {
	trusted, err := n.admissionQueryTime()
	if err != nil {
		return nil, nil, err
	}
	return n.fetchDelegationIssueChallengeAt(ctx, peerID, q, trusted.Now.UTC())
}

func (n *Node) fetchDelegationIssueChallengeAt(ctx context.Context, peerID string, q *dx.IssueQuery, now time.Time) ([]byte, *dx.IssueChallenge, error) {
	if _, err := q.Digest(); err != nil {
		return nil, nil, err
	}
	if n.delegationPolicy == nil || !n.policyRosterCurrent() {
		return nil, nil, fmt.Errorf("%w: stale policy or roster", client.ErrInvalid)
	}
	r, err := n.issuerRule(peerID, q.Domain, q.Issuer, q.RuleID)
	if err != nil {
		return nil, nil, err
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		return nil, nil, err
	}
	if _, err := validateIssuePolicyQuery(n.delegationPolicy, r, n.cfg.NodeID, q, now); err != nil {
		return nil, nil, err
	}
	body, err := jcs.Marshal(q)
	if err != nil {
		return nil, nil, err
	}
	raw, err := n.issueTransport(peerID)(ctx, delegationIssueChallengePath, body)
	if err != nil {
		return nil, nil, err
	}
	ch, err := verifyFetchedIssueChallenge(raw, q, key, now)
	if err != nil {
		return nil, nil, err
	}
	return raw, ch, nil
}

func (n *Node) fetchDelegationIssue(ctx context.Context, peerID string, req *dx.IssueRequest) ([]byte, *dx.IssueResponse, error) {
	trusted, err := n.admissionQueryTime()
	if err != nil {
		return nil, nil, err
	}
	return n.fetchDelegationIssueAt(ctx, peerID, req, trusted.Now.UTC())
}

func (n *Node) fetchDelegationIssueAt(ctx context.Context, peerID string, req *dx.IssueRequest, now time.Time) ([]byte, *dx.IssueResponse, error) {
	if _, err := req.Digest(); err != nil {
		return nil, nil, err
	}
	if n.delegationPolicy == nil || !n.policyRosterCurrent() {
		return nil, nil, fmt.Errorf("%w: stale policy or roster", client.ErrInvalid)
	}
	q, err := dx.ParseIssueQuery(req.Query)
	if err != nil {
		return nil, nil, err
	}
	r, err := n.issuerRule(peerID, req.Domain, req.Issuer, req.RuleID)
	if err != nil {
		return nil, nil, err
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		return nil, nil, err
	}
	policyEnd, err := validateIssuePolicyQuery(n.delegationPolicy, r, n.cfg.NodeID, q, now)
	if err != nil {
		return nil, nil, err
	}
	body, err := jcs.Marshal(req)
	if err != nil {
		return nil, nil, err
	}
	raw, err := n.issueTransport(peerID)(ctx, delegationIssuePath, body)
	if err != nil {
		return nil, nil, err
	}
	resp, err := verifyFetchedIssueResponse(raw, req, key, r, policyEnd, now)
	if err != nil {
		return nil, nil, err
	}
	return raw, resp, nil
}

func (n *Node) issueDelegationCredential(ctx context.Context, peerID string, q *dx.IssueQuery, caller ed25519.PrivateKey, now time.Time) (*client.Result, error) {
	return n.issueDelegationCredentialClock(ctx, peerID, q, caller, func() time.Time { return now })
}

func (n *Node) issueDelegationCredentialClock(ctx context.Context, peerID string, q *dx.IssueQuery, caller ed25519.PrivateKey, clock func() time.Time) (*client.Result, error) {
	if q == nil || n.delegationPolicy == nil || !n.policyRosterCurrent() || q.Action.SubjectNode != n.cfg.NodeID {
		return nil, fmt.Errorf("%w: %w: local subject or policy", client.ErrNotSent, client.ErrInvalid)
	}
	r, err := n.issuerRule(peerID, q.Domain, q.Issuer, q.RuleID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", client.ErrNotSent, client.ErrInvalid, err)
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", client.ErrNotSent, client.ErrInvalid, err)
	}
	return client.Issue(ctx, q, n.delegationPolicy, &r, caller, key, clock, n.issueTransport(peerID))
}

// acquireDelegationFreshness can advance the availability high-water mark.
// Admission and its final authorization checks remain the caller's responsibility.
func (n *Node) acquireDelegationFreshness(ctx context.Context, req receiver.ExchangeRequest) (*receiver.FreshnessResult, error) {
	p, local := req.Prepared, n.delegationPolicy
	if p == nil || p.Policy == nil || p.Rule == nil || local == nil || !n.policyRosterCurrent() {
		return nil, fmt.Errorf("%w: missing preparation or stale roster", receiver.ErrFreshness)
	}
	r := *p.Rule
	digest, err := local.Digest()
	prepared, preErr := p.Policy.Digest()
	if err != nil || preErr != nil || digest != prepared || digest != p.PolicyDigest || !r.Enabled || !slices.Contains(local.Rules, r) || r.Freshness != p.RequiredFreshness {
		return nil, fmt.Errorf("%w: stale policy or rule", receiver.ErrFreshness)
	}
	policyEnd, err := ids.Parse(local.NotAfter)
	if err != nil || ids.Format(policyEnd) != local.NotAfter {
		return nil, fmt.Errorf("%w: invalid policy expiry", receiver.ErrFreshness)
	}
	if err := req.Trusted.CheckPolicy(policyEnd); err != nil {
		return nil, fmt.Errorf("%w: %w", receiver.ErrFreshness, err)
	}
	key, err := n.statusVerificationKey(r.StatusNode, local.Domain, r.Issuer, r.RuleID)
	if err != nil || !key.Equal(req.StatusKey) {
		return nil, fmt.Errorf("%w: %w", receiver.ErrFreshness, receiver.ErrKey)
	}
	if _, ok := n.peer(r.StatusNode); !ok {
		return nil, fmt.Errorf("%w: unknown status peer", receiver.ErrFreshness)
	}
	check := func(node, status, domain, issuer, rule string) error {
		if node != n.cfg.NodeID || status != r.StatusNode || domain != local.Domain || issuer != r.Issuer || rule != r.RuleID {
			return errors.New("status query outside local authorization")
		}
		return nil
	}
	switch p.RequiredFreshness {
	case "fresh":
		return receiver.AcquireFresh(ctx, req, func(ctx context.Context, q *dx.StatusQuery) ([]byte, *dx.StatusResponse, error) {
			if err := check(q.ReceiverNode, q.StatusNode, q.Domain, q.Issuer, q.RuleID); err != nil {
				return nil, nil, err
			}
			return n.fetchDelegationStatus(ctx, q.StatusNode, q)
		})
	case "bounded":
		return receiver.AcquireBounded(ctx, req, func(ctx context.Context, q *dx.SnapshotQuery) ([]byte, *dx.SnapshotResponse, error) {
			if err := check(q.ReceiverNode, q.StatusNode, q.Domain, q.Issuer, q.RuleID); err != nil {
				return nil, nil, err
			}
			return n.fetchDelegationSnapshot(ctx, q.StatusNode, q)
		})
	default:
		return nil, fmt.Errorf("%w: unsupported freshness", receiver.ErrFreshness)
	}
}
