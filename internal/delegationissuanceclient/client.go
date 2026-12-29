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

	// Sender classification of an issuance outcome (operator enablement 8.3).
	// A signed revoked refusal bound to the request is refused. Any other
	// failure is not_sent before the issue request is sent and
	// issuance_outcome_unknown after it may have been sent.
	ErrNotSent        = errors.New("not_sent")
	ErrRefused        = errors.New("refused")
	ErrOutcomeUnknown = errors.New("issuance_outcome_unknown")

	// Aliases using the intent-state spelling.
	ErrIssuanceNotSent        = ErrNotSent
	ErrIssuanceRefused        = ErrRefused
	ErrIssuanceOutcomeUnknown = ErrOutcomeUnknown

	randRead = rand.Read
)

type Call func(ctx context.Context, path string, body []byte) ([]byte, error)

// errNotDispatched marks a transport failure proven to precede any possible
// dispatch of the issue request. Transports may also mark such an error by
// wrapping ErrNotSent or by implementing interface{ NotSent() bool }.
var errNotDispatched = errors.New("delegation issuance request not dispatched")

// Hooks let the caller record the requested intent entry between the
// challenge and the issue request (design 8.2 step 6).
type Hooks struct {
	// BeforeIssue runs after the challenge is verified and the issue request
	// is signed, immediately before the issue request is sent. A non-nil
	// error aborts the exchange without sending the issue request.
	BeforeIssue func(ch *dx.IssueChallenge, chRaw []byte, req *dx.IssueRequest, reqRaw []byte, reqDigest string) error
}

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

// Classify reports the sender outcome class of a failed Issue call:
// "refused", "not_sent", "issuance_outcome_unknown", or "" for nil/unknown.
func Classify(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrRefused):
		return "refused"
	case errors.Is(err, ErrNotSent):
		return "not_sent"
	case errors.Is(err, ErrOutcomeUnknown):
		return "issuance_outcome_unknown"
	}
	return ""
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
	if p == nil || r == nil || q == nil || now.IsZero() || !r.Enabled || !slicesContains(*p, *r) ||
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

func slicesContains(p delegationpolicy.Policy, r delegationpolicy.Rule) bool {
	for _, v := range p.Rules {
		if v == r {
			return true
		}
	}
	return false
}

func signedRefusal(err error) *dx.DelegationError {
	if err == nil {
		return nil
	}
	var de *dx.DelegationError
	if errors.As(err, &de) {
		return de
	}
	var iface interface{ DelegationError() *dx.DelegationError }
	if errors.As(err, &iface) {
		return iface.DelegationError()
	}
	var sr interface{ SignedRefusal() *dx.DelegationError }
	if errors.As(err, &sr) {
		return sr.SignedRefusal()
	}
	return nil
}

func validSignedRevoked(e *dx.DelegationError, q *dx.IssueQuery, requestDigest string) bool {
	if e == nil || q == nil || e.V != dx.Version || e.Type != dx.DelegationErrorType ||
		e.Code != dx.ErrorCodeRevoked || e.Retryable || e.RequestDigest != requestDigest {
		return false
	}
	// An empty binding in a synthetic transport error is not trusted; the
	// issuer always populates domain, from and to.
	return e.Domain == q.Domain && e.From == q.Issuer && e.To == q.Action.SubjectNode
}

func transportNotSent(err error) bool {
	if errors.Is(err, errNotDispatched) || errors.Is(err, ErrNotSent) {
		return true
	}
	var marked interface{ NotSent() bool }
	return errors.As(err, &marked) && marked.NotSent()
}

func stageTransport(class error, path string, err error) error {
	if errors.Is(err, ErrTransport) {
		return fmt.Errorf("%w: %w", class, err)
	}
	return fmt.Errorf("%w: %w: %s: %w", class, ErrTransport, path, err)
}

func stageInvalid(class error, label string) error {
	return fmt.Errorf("%w: %w: %s", class, ErrInvalid, label)
}

func stageInvalidCause(class error, label string, cause error) error {
	return fmt.Errorf("%w: %w: %s: %w", class, ErrInvalid, label, cause)
}

func refusalError(err error) error {
	return fmt.Errorf("%w: %w", ErrRefused, err)
}

// Issue makes one attempt. A retry starts with a new challenge.
// clock supplies three trusted readings: t0 validates the query, t1 verifies
// the challenge and timestamps the issue request, and t2 verifies the reply
// and credential timestamp. The credential is accepted when NotBefore is at
// most 5 s after t2 and t2 precedes NotAfter; Issue then waits for NotBefore
// (within the context deadline) before returning so the caller can prepare.
func Issue(ctx context.Context, q *dx.IssueQuery, p *delegationpolicy.Policy, r *delegationpolicy.Rule, caller ed25519.PrivateKey, issuerKey ed25519.PublicKey, clock func() time.Time, call Call) (*Result, error) {
	return IssueWithHooks(ctx, q, p, r, caller, issuerKey, clock, call, nil)
}

// IssueWithHooks is Issue with a callback between the challenge and the issue
// request.
func IssueWithHooks(ctx context.Context, q *dx.IssueQuery, p *delegationpolicy.Policy, r *delegationpolicy.Rule, caller ed25519.PrivateKey, issuerKey ed25519.PublicKey, clock func() time.Time, call Call, hooks *Hooks) (*Result, error) {
	if ctx == nil || call == nil {
		return nil, fmt.Errorf("%w: %w: missing context or transport", ErrNotSent, ErrInvalid)
	}
	if clock == nil {
		return nil, fmt.Errorf("%w: %w: missing clock", ErrNotSent, ErrInvalid)
	}
	t0 := clock()
	end, err := validate(q, p, r, caller, t0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	key, err := identity.ParseSignKey(r.IssuerKey)
	if err != nil || !key.Equal(issuerKey) {
		return nil, fmt.Errorf("%w: %w: issuer key", ErrNotSent, ErrInvalid)
	}
	limit := time.Duration(r.MaxLifetimeSeconds) * time.Second
	raw, err := jcs.Marshal(q)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: query: %w", ErrNotSent, ErrInvalid, err)
	}
	qd, err := q.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %w: query: %w", ErrNotSent, ErrInvalid, err)
	}
	// Keep verification independent of buffers owned by the transport.
	post := func(path string, body []byte) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %s: %w: %w", ErrTransport, path, errNotDispatched, err)
		}
		data, err := call(ctx, path, bytes.Clone(body))
		if err != nil {
			return nil, err
		}
		return bytes.Clone(data), nil
	}
	chRaw, err := post("/v1/delegation/issue/challenge", raw)
	if err != nil {
		if e := signedRefusal(err); validSignedRevoked(e, q, qd) {
			return nil, refusalError(err)
		}
		if signedRefusal(err) != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotSent, err)
		}
		return nil, stageTransport(ErrNotSent, "/v1/delegation/issue/challenge", err)
	}
	ch, err := dx.VerifyIssueChallenge(chRaw, key)
	if err == nil {
		err = ch.CheckQueryBindings(q)
	}
	if err != nil {
		return nil, stageInvalidCause(ErrNotSent, "challenge", err)
	}
	t1 := clock()
	// Verification already enforces canonical timestamps and MaxChallengeLifetime.
	issued, _ := ids.Parse(ch.IssuedAt)
	expires, _ := ids.Parse(ch.NotAfter)
	if t1.IsZero() || issued.After(t1.Add(5*time.Second)) || !t1.Before(expires) {
		return nil, stageInvalid(ErrNotSent, "challenge validity")
	}
	req := &dx.IssueRequest{V: 1, Type: dx.IssueRequestType, Domain: q.Domain, Issuer: q.Issuer, RuleID: q.RuleID, CallerKID: q.CallerKID, Query: raw, Challenge: chRaw, CreatedAt: ids.Format(t1)}
	reqRaw, err := dx.SignIssueRequest(req, caller)
	if err != nil {
		return nil, stageInvalidCause(ErrNotSent, "request", err)
	}
	reqDigest, err := req.Digest()
	if err != nil {
		return nil, stageInvalidCause(ErrNotSent, "request", err)
	}
	if hooks != nil && hooks.BeforeIssue != nil {
		if herr := hooks.BeforeIssue(ch, bytes.Clone(chRaw), req, bytes.Clone(reqRaw), reqDigest); herr != nil {
			return nil, fmt.Errorf("%w: before issue: %w", ErrNotSent, herr)
		}
	}
	respRaw, err := post("/v1/delegation/issue", reqRaw)
	if err != nil {
		if e := signedRefusal(err); validSignedRevoked(e, q, reqDigest) {
			return nil, refusalError(err)
		}
		// A proven pre-dispatch failure is not_sent even if the error also
		// carries an unrelated signed-refusal document.
		if transportNotSent(err) {
			return nil, stageTransport(ErrNotSent, "/v1/delegation/issue", err)
		}
		if signedRefusal(err) != nil {
			return nil, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		}
		return nil, stageTransport(ErrOutcomeUnknown, "/v1/delegation/issue", err)
	}
	t2 := clock()
	// VerifyIssueResponse authenticates both signatures, including v2 scope
	// and single-use constraints. CheckBindings covers the action and heads.
	resp, err := dx.VerifyIssueResponse(respRaw, key)
	if err == nil {
		err = resp.CheckBindings(req)
	}
	if err != nil {
		return nil, stageInvalidCause(ErrOutcomeUnknown, "response", err)
	}
	stamp, _ := ids.Parse(resp.IssuedAt)
	if t2.IsZero() || t2.Sub(stamp).Abs() > 5*time.Second {
		return nil, stageInvalid(ErrOutcomeUnknown, "response time")
	}
	// The exchange decoder canonicalizes nested JSON. Recover the original signed value.
	var wire struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(respRaw, &wire); err != nil {
		return nil, stageInvalidCause(ErrOutcomeUnknown, "response", err)
	}
	resp.Credential = wire.Credential
	c, err := credential.ParseV2(resp.Credential)
	if err != nil {
		return nil, stageInvalidCause(ErrOutcomeUnknown, "credential", err)
	}
	issued, _ = ids.Parse(c.IssuedAt)
	start, _ := ids.Parse(c.NotBefore)
	expires, _ = ids.Parse(c.NotAfter)
	if start.After(t2.Add(5*time.Second)) || !t2.Before(expires) || expires.After(end) || expires.Sub(issued) > limit {
		return nil, stageInvalid(ErrOutcomeUnknown, "credential validity")
	}
	if start.After(t2) {
		wait := start.Sub(t2)
		if wait > 5*time.Second {
			return nil, stageInvalid(ErrOutcomeUnknown, "credential validity")
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w: credential validity: %w", ErrOutcomeUnknown, ErrTransport, ctx.Err())
		case <-timer.C:
		}
	}
	return &Result{Query: q, ChallengeRaw: chRaw, Challenge: ch, RequestRaw: reqRaw, Request: req, ResponseRaw: respRaw, Response: resp, CredentialRaw: bytes.Clone(resp.Credential), Credential: c}, nil
}
