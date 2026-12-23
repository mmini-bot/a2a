package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	client "github.com/mmini-bot/a2a/internal/delegationissuanceclient"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	receiver "github.com/mmini-bot/a2a/internal/delegationreceiver"
	"github.com/mmini-bot/a2a/internal/identity"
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
		if path != delegationIssueChallengePath && path != delegationIssuePath {
			return nil, errors.New("invalid issuance path")
		}
		peer, ok := n.peer(peerID)
		if !ok {
			return nil, fmt.Errorf("unknown peer %q", peerID)
		}
		return n.call(ctx, peer, http.MethodPost, path, body)
	}
}

func (n *Node) fetchDelegationIssueChallenge(ctx context.Context, peerID string, q *dx.IssueQuery) ([]byte, *dx.IssueChallenge, error) {
	if _, err := q.Digest(); err != nil {
		return nil, nil, err
	}
	key, err := n.issuerVerificationKey(peerID, q.Domain, q.Issuer, q.RuleID)
	if err != nil {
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
	ch, err := dx.VerifyIssueChallenge(raw, key)
	if err == nil {
		err = ch.CheckQueryBindings(q)
	}
	if err != nil {
		return nil, nil, err
	}
	return raw, ch, nil
}

func (n *Node) fetchDelegationIssue(ctx context.Context, peerID string, req *dx.IssueRequest) ([]byte, *dx.IssueResponse, error) {
	if _, err := req.Digest(); err != nil {
		return nil, nil, err
	}
	key, err := n.issuerVerificationKey(peerID, req.Domain, req.Issuer, req.RuleID)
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
	resp, err := dx.VerifyIssueResponse(raw, key)
	if err == nil {
		err = resp.CheckBindings(req)
	}
	if err != nil {
		return nil, nil, err
	}
	return raw, resp, nil
}

func (n *Node) issueDelegationCredential(ctx context.Context, peerID string, q *dx.IssueQuery, caller ed25519.PrivateKey, now time.Time) (*client.Result, error) {
	if q == nil || n.delegationPolicy == nil || !n.policyRosterCurrent() || q.Action.SubjectNode != n.cfg.NodeID {
		return nil, fmt.Errorf("%w: local subject or policy", client.ErrInvalid)
	}
	r, err := n.issuerRule(peerID, q.Domain, q.Issuer, q.RuleID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", client.ErrInvalid, err)
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", client.ErrInvalid, err)
	}
	return client.Issue(ctx, q, n.delegationPolicy, &r, caller, key, now, n.issueTransport(peerID))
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
