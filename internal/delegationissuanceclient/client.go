// Package delegationissuanceclient performs one caller-side issuance exchange
// against an already authenticated policy. Call must authenticate the transport.
package delegationissuanceclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var (
	ErrInvalid   = errors.New("invalid delegation issuance")
	ErrTransport = errors.New("delegation issuance transport")

	randRead = rand.Read
)

type Call func(ctx context.Context, path string, body []byte) ([]byte, error)

type Result struct {
	Query         *dx.IssueQuery
	ChallengeRaw  []byte
	Challenge     *dx.IssueChallenge
	RequestRaw    []byte
	Request       *dx.IssueRequest
	ResponseRaw   []byte
	Response      *dx.IssueResponse
	CredentialRaw []byte
	Credential    *credential.CredentialV2
}

// NewQuery uses the action request ID. A nonempty requestID asserts that
// same ID. An empty nonce requests a new random value.
func NewQuery(p *delegationpolicy.Policy, r *delegationpolicy.Rule, caller ed25519.PrivateKey, a dx.Action, requestID, nonce string, now time.Time) (*dx.IssueQuery, error) {
	if p == nil || r == nil || len(caller) != ed25519.PrivateKeySize || requestID != "" && requestID != a.RequestID {
		return nil, fmt.Errorf("%w: policy, rule, caller or request ID", ErrInvalid)
	}
	if nonce == "" {
		var b [32]byte
		n, err := randRead(b[:])
		if err != nil {
			return nil, fmt.Errorf("%w: nonce: %w", ErrInvalid, err)
		}
		if n != len(b) {
			return nil, fmt.Errorf("%w: nonce: short random read", ErrInvalid)
		}
		nonce = hex.EncodeToString(b[:])
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: policy: %w", ErrInvalid, err)
	}
	q := &dx.IssueQuery{V: 1, Type: dx.IssueQueryType, Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID,
		CallerKID: identity.Fingerprint(caller.Public().(ed25519.PublicKey)), Action: a,
		RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: digest,
		ClientNonce: nonce, CreatedAt: ids.Format(now)}
	if _, err := validate(q, p, r, caller, now); err != nil {
		return nil, err
	}
	return q, nil
}

func validate(q *dx.IssueQuery, p *delegationpolicy.Policy, r *delegationpolicy.Rule, caller ed25519.PrivateKey, now time.Time) (time.Time, error) {
	var zero time.Time
	if p == nil || r == nil || q == nil || now.IsZero() || !r.Enabled || !slices.Contains(p.Rules, *r) ||
		r.Issuer == r.SubjectNode || r.MaxLifetimeSeconds < 1 || r.MaxLifetimeSeconds > 120 || r.MaxDepth != 0 {
		return zero, fmt.Errorf("%w: policy or rule", ErrInvalid)
	}
	pub, err := identity.ParseSignKey(r.CallerKey)
	if err != nil || len(caller) != ed25519.PrivateKeySize || !pub.Equal(caller.Public()) ||
		!caller.Equal(ed25519.NewKeyFromSeed(caller.Seed())) || q.CallerKID != identity.Fingerprint(pub) {
		return zero, fmt.Errorf("%w: caller key", ErrInvalid)
	}
	start, e1 := ids.Parse(p.IssuedAt)
	end, e2 := ids.Parse(p.NotAfter)
	if e1 != nil || e2 != nil || ids.Format(start) != p.IssuedAt || ids.Format(end) != p.NotAfter ||
		!start.Before(end) || start.After(now.Add(2*time.Second)) || !now.Before(end) {
		return zero, fmt.Errorf("%w: policy validity", ErrInvalid)
	}
	// Digest validates the action schema, request IDs, nonce and canonical time.
	if _, err := q.Digest(); err != nil {
		return zero, fmt.Errorf("%w: query: %w", ErrInvalid, err)
	}
	created, _ := ids.Parse(q.CreatedAt)
	pd, err := p.Digest()
	if err != nil || now.Sub(created).Abs() > 5*time.Second || q.Domain != p.Domain || q.RuleID != r.RuleID ||
		q.Issuer != r.Issuer || q.PolicySeq != p.Seq || q.PolicyDigest != pd || q.RosterSeq != p.RosterSeq || q.RosterDigest != p.RosterDigest {
		return zero, fmt.Errorf("%w: query time or policy bindings", ErrInvalid)
	}
	a := q.Action
	if a.SubjectNode != r.SubjectNode || a.SubjectAgent != r.SubjectAgent || a.RepresentedAgent != r.RepresentedAgent ||
		a.AudienceNode != r.AudienceNode || a.DestinationNode != r.AudienceNode || a.DestinationAgent != r.DestinationAgent ||
		a.Operation != r.Operation || a.MessageKind != r.MessageKind {
		return zero, fmt.Errorf("%w: action outside rule", ErrInvalid)
	}
	return end, nil
}

// Issue makes one attempt. A retry starts with a new challenge.
// now is the verification instant for both replies.
func Issue(ctx context.Context, q *dx.IssueQuery, p *delegationpolicy.Policy, r *delegationpolicy.Rule, caller ed25519.PrivateKey, issuerKey ed25519.PublicKey, now time.Time, call Call) (*Result, error) {
	if ctx == nil || call == nil {
		return nil, fmt.Errorf("%w: missing context or transport", ErrInvalid)
	}
	end, err := validate(q, p, r, caller, now)
	if err != nil {
		return nil, err
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil || !key.Equal(issuerKey) {
		return nil, fmt.Errorf("%w: issuer key", ErrInvalid)
	}
	limit := time.Duration(r.MaxLifetimeSeconds) * time.Second
	raw, err := jcs.Marshal(q)
	if err != nil {
		return nil, fmt.Errorf("%w: query: %w", ErrInvalid, err)
	}
	// Keep verification independent of buffers owned by the transport.
	post := func(path string, body []byte) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrTransport, path, err)
		}
		data, err := call(ctx, path, bytes.Clone(body))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrTransport, path, err)
		}
		return bytes.Clone(data), nil
	}
	chRaw, err := post("/v1/delegation/issue/challenge", raw)
	if err != nil {
		return nil, err
	}
	ch, err := dx.VerifyIssueChallenge(chRaw, key)
	if err == nil {
		err = ch.CheckQueryBindings(q)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: challenge: %w", ErrInvalid, err)
	}
	// Verification already enforces canonical timestamps and MaxChallengeLifetime.
	issued, _ := ids.Parse(ch.IssuedAt)
	expires, _ := ids.Parse(ch.NotAfter)
	if issued.After(now.Add(5*time.Second)) || !now.Before(expires) {
		return nil, fmt.Errorf("%w: challenge validity", ErrInvalid)
	}
	req := &dx.IssueRequest{V: 1, Type: dx.IssueRequestType, Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID, CallerKID: q.CallerKID, Query: raw, Challenge: chRaw, CreatedAt: ids.Format(now)}
	reqRaw, err := dx.SignIssueRequest(req, caller)
	if err != nil {
		return nil, fmt.Errorf("%w: request: %w", ErrInvalid, err)
	}
	respRaw, err := post("/v1/delegation/issue", reqRaw)
	if err != nil {
		return nil, err
	}
	// VerifyIssueResponse authenticates both signatures, including v2 scope
	// and single-use constraints. CheckBindings covers the action and heads.
	resp, err := dx.VerifyIssueResponse(respRaw, key)
	if err == nil {
		err = resp.CheckBindings(req)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: response: %w", ErrInvalid, err)
	}
	stamp, _ := ids.Parse(resp.IssuedAt)
	if now.Sub(stamp).Abs() > 5*time.Second {
		return nil, fmt.Errorf("%w: response time", ErrInvalid)
	}
	// The exchange decoder canonicalizes nested JSON. Recover the original signed value.
	var wire struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(respRaw, &wire); err != nil {
		return nil, fmt.Errorf("%w: response: %w", ErrInvalid, err)
	}
	resp.Credential = wire.Credential
	c, err := credential.ParseV2(resp.Credential)
	if err != nil {
		return nil, fmt.Errorf("%w: credential: %w", ErrInvalid, err)
	}
	issued, _ = ids.Parse(c.IssuedAt)
	start, _ := ids.Parse(c.NotBefore)
	expires, _ = ids.Parse(c.NotAfter)
	if now.Before(start) || !now.Before(expires) || expires.After(end) || expires.Sub(issued) > limit {
		return nil, fmt.Errorf("%w: credential validity", ErrInvalid)
	}
	return &Result{Query: q, ChallengeRaw: chRaw, Challenge: ch, RequestRaw: reqRaw, Request: req, ResponseRaw: respRaw, Response: resp, CredentialRaw: bytes.Clone(resp.Credential), Credential: c}, nil
}
