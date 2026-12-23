// Package delegationreceiver verifies protected requests before admission.
// Prepare never admits or exposes work for execution. Steps 14-17 still require
// durable replay and idempotency checks, freshness and revocation checks,
// atomic revalidation, identifier consumption, audit and admission commit,
// then an authenticated receipt only after durable success.
package delegationreceiver

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

var (
	ErrNotProtected = errors.New("protected admission required")
	ErrPolicy       = errors.New("invalid or mismatched receiver policy")
	ErrRule         = errors.New("no matching enabled delegation rule")
	ErrKey          = errors.New("invalid or unauthorized delegation key")
)

// Request assumes authenticated envelope fields and decrypted, authenticated
// plaintext. The caller supplies the installed policy head and pinned key and
// remains responsible for chain continuity, roster trust and agent placement.
type Request struct {
	Gate                 delegationpath.Request
	Plaintext            []byte
	CallerKey, IssuerKey ed25519.PublicKey
	PolicyRaw            []byte
	PolicyKey            ed25519.PublicKey
	Trusted              delegationclock.TrustedTime
	Envelope             delegationpayload.EnvelopeBinding
}

// Prepared is an immutable verification snapshot, never an admission.
// Rule points into the newly parsed Policy. Treat both and Protected as read-only.
type Prepared struct {
	Decision          delegationpath.Decision
	Protected         *delegationpayload.Protected
	Policy            *delegationpolicy.Policy
	Rule              *delegationpolicy.Rule
	CredentialDigest  string
	ActionDigest      string
	PolicyDigest      string
	RequiredFreshness string
}

// Inbound carries the unverified wire fields needed to construct a Request
// without trusting the payload's rule or key claims.
type Inbound struct {
	NodeID    string
	Path      delegationpath.Path
	OuterKind string
	Selector  *delegationprotection.Selector
	Plaintext []byte
	PolicyRaw []byte
	PolicyKey ed25519.PublicKey
	Trusted   delegationclock.TrustedTime
	Envelope  delegationpayload.EnvelopeBinding
}

// PrepareInbound parses the protected document only to locate its named rule,
// derives caller and issuer keys from the signed policy, then runs Prepare.
// Parsed identity fields are not trusted until Prepare authenticates them.
func PrepareInbound(in Inbound) (*Prepared, error) {
	if !identity.ValidNodeID(in.NodeID) {
		return nil, errors.New("invalid local receiver node")
	}
	parsed, err := delegationpayload.ParseProtected(in.Plaintext)
	if err != nil {
		return nil, err
	}
	if in.Envelope.To != in.NodeID || parsed.Credential.AudienceNode != in.NodeID ||
		parsed.Credential.DestinationNode != in.NodeID || parsed.Action.DestinationNode != in.NodeID {
		return nil, errors.New("protected destination is not local node")
	}
	policyDoc, err := delegationpolicy.Verify(in.PolicyRaw, in.PolicyKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	var rule *delegationpolicy.Rule
	for i := range policyDoc.Rules {
		r := &policyDoc.Rules[i]
		if r.RuleID == parsed.Credential.RuleID && r.Issuer == parsed.Credential.Issuer {
			rule = r
			break
		}
	}
	if rule == nil {
		return nil, ErrRule
	}
	callerKey, err := identity.ParseSignKey(rule.CallerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: caller key", ErrKey)
	}
	issuerKey, err := identity.ParseSignKey(rule.IssuerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer key", ErrKey)
	}
	return Prepare(Request{
		Gate: delegationpath.Request{
			Path:                in.Path,
			ProtectedKind:       true,
			OuterKind:           in.OuterKind,
			Operation:           parsed.Action.Operation,
			MessageKind:         parsed.Action.MessageKind,
			RepresentedAgent:    parsed.Credential.RepresentedAgent,
			DestinationAgent:    parsed.Credential.DestinationAgent,
			WildcardDestination: parsed.Action.DestinationAgent == "*",
			Selector:            in.Selector,
		},
		Plaintext: in.Plaintext,
		CallerKey: callerKey,
		IssuerKey: issuerKey,
		PolicyRaw: in.PolicyRaw,
		PolicyKey: in.PolicyKey,
		Trusted:   in.Trusted,
		Envelope:  in.Envelope,
	})
}

// Prepare verifies one request without consulting or changing durable state.
func Prepare(req Request) (*Prepared, error) {
	d, err := delegationpath.Evaluate(req.Gate)
	if err != nil {
		return nil, err
	}
	if !d.ClaimsEnforcement() {
		return nil, ErrNotProtected
	}
	freshness := "fresh"
	if d.State == delegationprotection.RequiredBounded {
		freshness = "bounded"
	}
	if len(req.CallerKey) != ed25519.PublicKeySize || len(req.IssuerKey) != ed25519.PublicKeySize {
		return nil, ErrKey
	}
	p, err := verifyPolicy(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	payload, err := delegationpayload.VerifyProtected(req.Plaintext, req.CallerKey, req.IssuerKey)
	if err != nil {
		if errors.Is(err, delegationpayload.ErrSignature) {
			return nil, fmt.Errorf("%w: %w", ErrKey, err)
		}
		return nil, err
	}
	if err = delegationpayload.CheckEnvelope(payload, req.Envelope); err != nil {
		return nil, err
	}
	if err = delegationpayload.CheckTime(payload, req.Trusted); err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	c := payload.Credential
	if c.Domain != p.Domain ||
		c.PolicySeq != uint64(p.Seq) ||
		c.PolicyDigest != digest ||
		c.RosterSeq != uint64(p.RosterSeq) ||
		c.RosterDigest != p.RosterDigest {
		return nil, ErrPolicy
	}
	// Verify rejects duplicate rule IDs. Never combine permissions across rules.
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.RuleID != c.RuleID {
			continue
		}
		if err := match(req, payload, r, freshness); err != nil {
			return nil, err
		}
		// VerifyProtected recomputed both digests, including the credential signature.
		return &Prepared{
			Decision:          d,
			Protected:         payload,
			Policy:            p,
			Rule:              r,
			CredentialDigest:  payload.Proof.CredentialDigest,
			ActionDigest:      payload.Proof.ActionDigest,
			PolicyDigest:      digest,
			RequiredFreshness: freshness,
		}, nil
	}
	return nil, ErrRule
}

func verifyPolicy(req Request) (*delegationpolicy.Policy, error) {
	p, err := delegationpolicy.Verify(req.PolicyRaw, req.PolicyKey)
	if err != nil {
		return nil, err
	}
	const maxSafe = 1<<53 - 1
	// Verify checks positivity and canonical timestamp encodings.
	if p.Seq > maxSafe || p.RosterSeq > maxSafe {
		return nil, delegationpolicy.ErrInvalid
	}
	end, err := ids.Parse(p.NotAfter)
	if err != nil {
		return nil, err
	}
	if err = req.Trusted.CheckPolicy(end); err != nil {
		return nil, err
	}
	issued, err := ids.Parse(p.IssuedAt)
	if err != nil {
		return nil, err
	}
	if err = req.Trusted.CheckIssuancePlausible(issued); err != nil {
		return nil, err
	}
	return p, nil
}

func match(req Request, p *delegationpayload.Protected, r *delegationpolicy.Rule, freshness string) error {
	c, a, g := p.Credential, p.Action, req.Gate
	if !r.Enabled {
		return ErrRule
	}
	if r.IssuerKey != identity.SignKeyString(req.IssuerKey) || c.IssuerKID != identity.Fingerprint(req.IssuerKey) ||
		r.CallerKey != identity.SignKeyString(req.CallerKey) ||
		c.CallerKID != identity.Fingerprint(req.CallerKey) ||
		p.Proof.CallerKID != c.CallerKID {
		return ErrKey
	}
	// The gate must have resolved the same tuple as the authenticated action.
	if g.Operation != a.Operation ||
		g.MessageKind != a.MessageKind ||
		g.RepresentedAgent != c.RepresentedAgent ||
		g.DestinationAgent != a.DestinationAgent {
		return fmt.Errorf("%w: protection tuple", ErrRule)
	}
	// VerifyProtected already binds all overlapping action and credential fields.
	if r.Issuer != c.Issuer || r.SubjectNode != c.SubjectNode || r.SubjectAgent != c.SubjectAgent ||
		r.RepresentedAgent != c.RepresentedAgent || r.AudienceNode != c.AudienceNode || c.AudienceNode != a.DestinationNode ||
		r.DestinationAgent != a.DestinationAgent || r.Operation != a.Operation || r.MessageKind != a.MessageKind ||
		r.Freshness != freshness || freshness == "bounded" && a.Operation != "send.text" {
		return ErrRule
	}
	// Policy and credential validation enforce status keys, zero depth,
	// no parent, single use, exact scope and canonical validity timestamps.
	issued, err := ids.Parse(c.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRule, err)
	}
	end, err := ids.Parse(c.NotAfter)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRule, err)
	}
	if !validLifetime(end.Sub(issued), r.MaxLifetimeSeconds) {
		return fmt.Errorf("%w: credential lifetime", ErrRule)
	}
	return nil
}

func validLifetime(duration time.Duration, seconds int64) bool {
	return seconds >= 1 && seconds <= 120 && duration > 0 && duration <= time.Duration(seconds)*time.Second
}
