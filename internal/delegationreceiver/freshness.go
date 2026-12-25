package delegationreceiver

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"time"

	av "github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

var ErrFreshness = errors.New("receiver freshness verification failed")

type FreshnessRequest struct {
	Availability     *av.Store
	Trusted          delegationclock.TrustedTime
	Online           bool
	Elapsed          time.Duration
	StatusQuery      *delegationexchange.StatusQuery
	StatusResponse   []byte
	StatusKey        ed25519.PublicKey
	SnapshotQuery    *delegationexchange.SnapshotQuery
	SnapshotResponse []byte
	LocalRevoked     bool
	// Supply all dependent key IDs and agents for snapshot revocation checks.
	RevokedKIDs, DisabledAgents []string
}

type FreshnessResult struct {
	FreshnessClass                 string
	RevocationSequence             uint64
	IssuedAt, NotAfter, ValidUntil time.Time
	Snapshot                       *av.SnapshotAcceptance
}

func (p *Prepared) enforcing() bool {
	if p == nil || p.Protected == nil || p.Protected.Credential == nil || p.Protected.Action == nil ||
		p.Protected.Proof == nil || p.Policy == nil || p.Rule == nil || !p.Decision.ClaimsEnforcement() {
		return false
	}
	return p.Decision.State == delegationprotection.RequiredFresh && p.RequiredFreshness == "fresh" ||
		p.Decision.State == delegationprotection.RequiredBounded && p.RequiredFreshness == "bounded"
}

func canonicalTime(s string) (time.Time, error) {
	t, err := ids.Parse(s)
	if err != nil || t.IsZero() || ids.Format(t) != s {
		return time.Time{}, delegationclock.ErrInvalid
	}
	return t, nil
}

// VerifyFreshness advances the authority high-water mark on acceptance.
// The caller authenticates transport, owns and retires each challenge, and
// must recheck deadlines and local authorization at commit.
func VerifyFreshness(p *Prepared, req FreshnessRequest) (*FreshnessResult, error) {
	result, err := verifyFreshness(p, req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFreshness, err)
	}
	return result, nil
}

func verifyFreshness(p *Prepared, req FreshnessRequest) (*FreshnessResult, error) {
	if !p.enforcing() {
		return nil, ErrNotProtected
	}
	if req.Availability == nil {
		return nil, av.ErrInvalid
	}
	c, policy := p.Protected.Credential, p.Policy
	if policy.RosterSeq <= 0 || policy.RosterSeq >= 1<<53 || policy.Seq <= 0 || policy.Seq >= 1<<53 ||
		uint64(policy.RosterSeq) != c.RosterSeq || uint64(policy.Seq) != c.PolicySeq ||
		policy.RosterDigest != c.RosterDigest || p.PolicyDigest != c.PolicyDigest {
		return nil, av.ErrConflict
	}
	heads := av.Heads{
		RosterSeq: policy.RosterSeq, RosterDigest: policy.RosterDigest,
		PolicySeq: policy.Seq, PolicyDigest: p.PolicyDigest,
	}
	credentialEnd, err := canonicalTime(c.NotAfter)
	if err != nil {
		return nil, err
	}
	policyEnd, err := canonicalTime(policy.NotAfter)
	if err != nil {
		return nil, err
	}
	operation := p.Protected.Action.Operation
	fresh := p.Decision.State == delegationprotection.RequiredFresh
	if err := av.Allow(av.Profile(p.RequiredFreshness), req.Online, fresh, !fresh, operation); err != nil {
		return nil, err
	}
	if len(req.StatusKey) != ed25519.PublicKeySize || identity.SignKeyString(req.StatusKey) != p.Rule.StatusKey {
		return nil, ErrKey
	}
	if err := req.Trusted.CheckPolicy(policyEnd); err != nil {
		return nil, err
	}
	// The exchange checks response-to-query bindings. Bind the query to Prepare
	// before allowing either acceptance path to update durable state.
	if fresh {
		q := req.StatusQuery
		if q != nil && (q.Domain != c.Domain || q.ReceiverNode != c.AudienceNode || q.StatusNode != p.Rule.StatusNode ||
			q.Issuer != c.Issuer || q.RuleID != c.RuleID || q.ID != c.ID || q.CredentialDigest != p.CredentialDigest ||
			q.RequestID != c.RequestID || q.ActionDigest != p.ActionDigest) {
			return nil, av.ErrConflict
		}
		a, err := req.Availability.AcceptFresh(av.FreshRequest{
			Trusted: req.Trusted, Query: q, ResponseRaw: req.StatusResponse,
			StatusKey: req.StatusKey, ExchangeElapsed: req.Elapsed, Heads: heads, LocalRevoked: req.LocalRevoked,
		})
		if err != nil {
			return nil, err
		}
		return &FreshnessResult{
			FreshnessClass: "fresh", RevocationSequence: a.RevocationSequence,
			IssuedAt: a.IssuedAt, NotAfter: a.NotAfter, ValidUntil: a.NotAfter,
		}, nil
	}
	q := req.SnapshotQuery
	if q != nil && (q.Domain != c.Domain || q.ReceiverNode != c.AudienceNode || q.StatusNode != p.Rule.StatusNode ||
		q.Issuer != c.Issuer || q.RuleID != c.RuleID) {
		return nil, av.ErrConflict
	}
	// Snapshot revocation checks must not depend on optional caller lists:
	// derive every key and agent established by the verified request.
	kids := append([]string{c.CallerKID, c.IssuerKID, identity.Fingerprint(req.StatusKey)}, req.RevokedKIDs...)
	agents := append([]string{c.SubjectAgent, c.RepresentedAgent, c.DestinationAgent}, req.DisabledAgents...)
	a, err := req.Availability.AcceptBounded(av.SnapshotRequest{
		Trusted: req.Trusted, Query: q, ResponseRaw: req.SnapshotResponse, StatusKey: req.StatusKey, Heads: heads,
		Operation: operation, CredentialID: c.ID, CredentialDigest: p.CredentialDigest,
		RequestID: c.RequestID, ActionDigest: p.ActionDigest,
		CredentialNotAfter: credentialEnd, PolicyNotAfter: policyEnd, RevokedKIDs: uniqueSorted(kids),
		DisabledAgents: uniqueSorted(agents), LocalRevoked: req.LocalRevoked,
	})
	if err != nil {
		return nil, err
	}
	return &FreshnessResult{
		FreshnessClass: "bounded", RevocationSequence: a.Revision,
		IssuedAt: a.IssuedAt, NotAfter: a.NotAfter, ValidUntil: a.ValidUntil, Snapshot: a,
	}, nil
}

func uniqueSorted(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
