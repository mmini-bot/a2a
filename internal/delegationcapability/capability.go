// Package delegationcapability checks receiver compatibility only. Admission
// requires independent receiver verification. Every error or cache miss means
// withhold until qualified. Never retry as an ordinary message.
package delegationcapability

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	exchange "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

var (
	ErrInvalid            = errors.New("invalid capability or qualification input")
	ErrUnprotected        = errors.New("required protection not enforced")
	ErrProtectionMismatch = fmt.Errorf("%w: different enforcement mode", ErrUnprotected)
	ErrUnsupported        = errors.New("unsupported freshness or version")
	ErrHeadMismatch       = errors.New("authorization heads differ")
	ErrIdentity           = errors.New("unexpected capability endpoint")
	ErrExpired            = errors.New("capability expired")
	ErrFuture             = errors.New("capability issued in the future")
	ErrCacheFull          = errors.New("capability cache full")
	ErrNotEligible        = errors.New("operation ineligible for freshness class")
)

type Requirement struct {
	Protection, Freshness              string
	ProtocolVersion, CredentialVersion int64
}

func (r Requirement) valid() bool {
	return (r.Protection == exchange.ProtectionRequiredFresh || r.Protection == exchange.ProtectionRequiredBounded) &&
		(r.Freshness == "fresh" || r.Freshness == "bounded") && r.ProtocolVersion == 1 && r.CredentialVersion == 2
}

// validFor rejects requirement/protection contradictions and bounds bounded
// freshness to send.text as required by the operation table.
func (r Requirement) validFor(operation string) bool {
	if !r.valid() {
		return false
	}
	if (r.Protection == exchange.ProtectionRequiredFresh && r.Freshness != "fresh") ||
		(r.Protection == exchange.ProtectionRequiredBounded && r.Freshness != "bounded") {
		return false
	}
	switch operation {
	case "send.text":
		return true
	case "send.task", "send.reply":
		return r.Freshness == "fresh"
	default:
		return false
	}
}

type Heads struct {
	RosterSeq    int64
	RosterDigest string
	PolicySeq    int64
	PolicyDigest string
}

type QualifyRequest struct {
	Trusted                             delegationclock.TrustedTime
	Query                               *exchange.CapabilityQuery
	ResponseRaw                         []byte
	ReceiverKey                         ed25519.PublicKey
	ExpectedReceiver, ExpectedRequester string
	Requirement                         Requirement
	Heads                               Heads
}

type CacheKey struct {
	Domain, ReceiverNode, RequesterNode                                      string
	SubjectAgent, RepresentedAgent, Operation, MessageKind, DestinationAgent string
	Heads
}

func key(q *exchange.CapabilityQuery, h Heads) CacheKey {
	return CacheKey{q.Domain, q.To, q.From, q.SubjectAgent, q.RepresentedAgent, q.Operation, q.MessageKind, q.DestinationAgent, h}
}

// Acceptance records only the qualified requirement. The private snapshot
// lets Put reject fabricated or edited results without retaining wire data.
type Acceptance struct {
	CacheKey
	Requirement
	IssuedAt, NotAfter, ExpiresAt time.Time
	KeyID, RequestDigest          string
	original                      *Acceptance
}

func (a Acceptance) Key() CacheKey { return a.CacheKey }

func (a Acceptance) checkTime(t delegationclock.TrustedTime) error {
	if err := t.CheckIssuancePlausible(a.IssuedAt); err != nil {
		if errors.Is(err, delegationclock.ErrFuture) {
			return ErrFuture
		}
		return ErrInvalid
	}
	if !t.Now.UTC().Add(t.Uncertainty).Before(a.ExpiresAt) {
		return ErrExpired
	}
	return nil
}

func expiry(t, end time.Time) time.Time {
	if limit := t.UTC().Add(5 * time.Minute); limit.Before(end) {
		return limit
	}
	return end
}

// Qualify requires the authenticated roster key for ExpectedReceiver and
// the original outstanding query. Transport authentication is independent.
func Qualify(r QualifyRequest) (*Acceptance, error) {
	q, want := r.Query, r.Requirement
	if q == nil || !want.valid() {
		return nil, ErrInvalid
	}
	if !want.validFor(q.Operation) {
		if (want.Protection == exchange.ProtectionRequiredFresh && want.Freshness == "fresh") ||
			(want.Protection == exchange.ProtectionRequiredBounded && want.Freshness == "bounded") {
			return nil, ErrNotEligible
		}
		return nil, ErrInvalid
	}
	c, err := exchange.VerifyCapability(r.ResponseRaw, r.ReceiverKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if q.From != r.ExpectedRequester || q.To != r.ExpectedReceiver ||
		c.RequesterNode != r.ExpectedRequester || c.ReceiverNode != r.ExpectedReceiver {
		return nil, ErrIdentity
	}
	if err := c.CheckBindings(q); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if c.Protection == exchange.ProtectionDisabled || c.Protection == exchange.ProtectionObserve {
		return nil, ErrUnprotected
	}
	if c.Protection != want.Protection {
		return nil, ErrProtectionMismatch
	}
	if !slices.Contains(c.Freshness, want.Freshness) ||
		!slices.Contains(c.ProtocolVersions, want.ProtocolVersion) ||
		!slices.Contains(c.CredentialVersions, want.CredentialVersion) {
		return nil, ErrUnsupported
	}
	if (Heads{c.RosterSeq, c.RosterDigest, c.PolicySeq, c.PolicyDigest}) != r.Heads {
		return nil, ErrHeadMismatch
	}

	// VerifyCapability checks canonical timestamps and the positive 300s
	// lifetime bound. CheckBindings validates the query timestamp.
	created, _ := ids.Parse(q.CreatedAt)
	issued, _ := ids.Parse(c.IssuedAt)
	end, _ := ids.Parse(c.NotAfter)
	if created.IsZero() || issued.IsZero() || end.IsZero() || issued.Before(created) {
		return nil, ErrInvalid
	}
	a := Acceptance{
		CacheKey:      key(q, r.Heads),
		Requirement:   want,
		IssuedAt:      issued,
		NotAfter:      end,
		ExpiresAt:     expiry(r.Trusted.Now, end),
		KeyID:         c.KeyID,
		RequestDigest: c.RequestDigest,
	}
	if err := a.checkTime(r.Trusted); err != nil {
		return nil, err
	}
	original := a
	a.original = &original
	return &a, nil
}
