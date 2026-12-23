package delegationreceiver

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationchallenge"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	ex "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Fetchers authenticate the transport. Verification uses the original signed bytes.
type StatusFetcher func(context.Context, *ex.StatusQuery) ([]byte, *ex.StatusResponse, error)
type SnapshotFetcher func(context.Context, *ex.SnapshotQuery) ([]byte, *ex.SnapshotResponse, error)

type ExchangeRequest struct {
	Prepared                    *Prepared
	Challenges                  *delegationchallenge.Manager
	Availability                *delegationavailability.Store
	Trusted                     delegationclock.TrustedTime
	StatusKey                   ed25519.PublicKey
	Online                      bool
	LocalRevoked                bool
	RevokedKIDs, DisabledAgents []string
	MonotonicNow                func() time.Time // Defaults to time.Now for exchange timing only.
}

// AcquireFresh obtains one status response for this admission attempt.
func AcquireFresh(ctx context.Context, req ExchangeRequest, fetch StatusFetcher) (*FreshnessResult, error) {
	return acquire(ctx, req, fetch, nil)
}

// AcquireBounded obtains a complete snapshot for bounded authorization.
func AcquireBounded(ctx context.Context, req ExchangeRequest, fetch SnapshotFetcher) (*FreshnessResult, error) {
	return acquire(ctx, req, nil, fetch)
}

func acquire(ctx context.Context, req ExchangeRequest, status StatusFetcher, snapshot SnapshotFetcher) (*FreshnessResult, error) {
	p := req.Prepared
	if ctx == nil || p == nil || !p.enforcing() || req.Challenges == nil || req.Availability == nil || req.Trusted.Now.IsZero() ||
		(p.RequiredFreshness == "fresh" && status == nil) || (p.RequiredFreshness == "bounded" && snapshot == nil) {
		return nil, fmt.Errorf("%w: invalid exchange request", ErrFreshness)
	}
	key, err := identity.ParseSignKey(p.Rule.StatusKey)
	if err != nil || !key.Equal(req.StatusKey) {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, ErrKey)
	}
	r := FreshnessRequest{Availability: req.Availability, Trusted: req.Trusted, Online: req.Online, StatusKey: req.StatusKey,
		LocalRevoked: req.LocalRevoked, RevokedKIDs: req.RevokedKIDs, DisabledAgents: req.DisabledAgents}
	c := p.Protected.Credential
	created := ids.Format(req.Trusted.Now.UTC())
	placeholder := strings.Repeat("0", 64)
	var intent any
	var challenge *string
	var digest func() (string, error)
	if status != nil {
		q := ex.StatusQuery{V: 1, Type: ex.StatusQueryType, Domain: c.Domain, ReceiverNode: c.AudienceNode,
			StatusNode: p.Rule.StatusNode, Issuer: c.Issuer, RuleID: c.RuleID, ID: c.ID, CredentialDigest: p.CredentialDigest,
			RequestID: c.RequestID, ActionDigest: p.ActionDigest, RosterSeq: p.Policy.RosterSeq, RosterDigest: p.Policy.RosterDigest,
			PolicySeq: p.Policy.Seq, PolicyDigest: p.PolicyDigest}
		intent = q // Bind a copy without per-exchange fields.
		q.Challenge, q.CreatedAt = placeholder, created
		r.StatusQuery, challenge, digest = &q, &q.Challenge, q.Digest
	} else {
		q := ex.SnapshotQuery{V: 1, Type: ex.SnapshotQueryType, Domain: c.Domain, ReceiverNode: c.AudienceNode,
			StatusNode: p.Rule.StatusNode, Issuer: c.Issuer, RuleID: c.RuleID, RosterSeq: p.Policy.RosterSeq,
			RosterDigest: p.Policy.RosterDigest, PolicySeq: p.Policy.Seq, PolicyDigest: p.PolicyDigest}
		intent = q
		q.Challenge, q.CreatedAt = placeholder, created
		r.SnapshotQuery, challenge, digest = &q, &q.Challenge, q.Digest
	}
	if _, err = digest(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}
	body, err := jcs.Marshal(intent)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}
	binding := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	mono := req.MonotonicNow
	if mono == nil {
		mono = time.Now
	}
	if err = ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}
	start := mono()
	*challenge, err = req.Challenges.Issue(start, binding)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}

	// Give the transport a copy so it cannot change the query used for verification.
	var present bool
	if _, err = digest(); err == nil && ctx.Err() == nil {
		if status != nil {
			q := *r.StatusQuery
			var response *ex.StatusResponse
			r.StatusResponse, response, err = status(ctx, &q)
			present = response != nil && len(r.StatusResponse) > 0
		} else {
			q := *r.SnapshotQuery
			var response *ex.SnapshotResponse
			r.SnapshotResponse, response, err = snapshot(ctx, &q)
			present = response != nil && len(r.SnapshotResponse) > 0
		}
	}
	after := mono()
	claimErr := req.Challenges.Claim(*challenge, after, binding)
	if err = errors.Join(err, claimErr, ctx.Err()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}
	r.Elapsed = after.Sub(start)
	if !present || r.Elapsed < 0 {
		return nil, fmt.Errorf("%w: invalid exchange response or elapsed time", ErrFreshness)
	}
	return VerifyFreshness(p, r)
}
