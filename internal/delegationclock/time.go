// Package delegationclock enforces conservative time bounds for delegated admission.
package delegationclock

import (
	"errors"
	"fmt"
	"time"
)

const (
	MaxUncertainty  = 2 * time.Second
	MaxLifetime     = 120 * time.Second
	MaxProofAge     = 30 * time.Second
	FutureAllowance = 2 * time.Second
)

var (
	ErrInvalid       = errors.New("invalid delegation clock")
	ErrNotYetValid   = invalid("not yet valid")
	ErrExpired       = invalid("expired")
	ErrFuture        = invalid("implausible future timestamp")
	ErrTooOld        = invalid("proof too old")
	ErrLifetime      = invalid("excessive lifetime")
	ErrDeadline      = invalid("invalid or expired deadline")
	ErrPolicyExpired = invalid("policy expired")
)

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalid, reason) }

// TrustedTime allows any instant for Now. Checks reject zero timestamps.
// Only future plausibility uses T + U + 2s. Expiration has no grace.
type TrustedTime struct {
	Now         time.Time
	Uncertainty time.Duration
}

func NewTrusted(now time.Time, uncertainty time.Duration) (TrustedTime, error) {
	if uncertainty < 0 || uncertainty > MaxUncertainty {
		return TrustedTime{}, ErrInvalid
	}
	return TrustedTime{now.UTC(), uncertainty}, nil
}

func (t TrustedTime) valid(times ...time.Time) bool {
	if t.Now.IsZero() || t.Uncertainty < 0 || t.Uncertainty > MaxUncertainty {
		return false
	}
	for _, v := range times {
		if v.IsZero() {
			return false
		}
	}
	return true
}
func (t TrustedTime) latest() time.Time { return t.Now.UTC().Add(t.Uncertainty) }

// CheckCredentialWindow enforces the protocol maximum. Callers must also
// enforce policy lifetime and expiry, or use CheckCredentialWindowWithPolicy.
func (t TrustedTime) CheckCredentialWindow(issuedAt, notBefore, notAfter time.Time) error {
	if !t.valid(issuedAt, notBefore, notAfter) || issuedAt.UTC().After(notBefore) || !notBefore.UTC().Before(notAfter) {
		return ErrInvalid
	}
	if notAfter.UTC().Sub(issuedAt) > MaxLifetime {
		return ErrLifetime
	}
	if t.Now.UTC().Add(-t.Uncertainty).Before(notBefore) {
		return ErrNotYetValid
	}
	if !t.latest().Before(notAfter) {
		return ErrExpired
	}
	return nil
}

// CheckCredentialWindowWithPolicy additionally checks the issuing policy.
func (t TrustedTime) CheckCredentialWindowWithPolicy(issuedAt, notBefore, notAfter, policyNotAfter time.Time, policyLimit time.Duration) error {
	if err := t.CheckCredentialWindow(issuedAt, notBefore, notAfter); err != nil {
		return err
	}
	if notAfter.UTC().Sub(issuedAt) > policyLimit {
		return ErrLifetime
	}
	return t.CheckPolicy(policyNotAfter)
}

func (t TrustedTime) CheckIssuancePlausible(issuedAt time.Time) error {
	if !t.valid(issuedAt) {
		return ErrInvalid
	}
	if issuedAt.After(t.latest().Add(FutureAllowance)) {
		return ErrFuture
	}
	return nil
}

func (t TrustedTime) CheckProof(createdAt, deadline, notBefore, notAfter time.Time) error {
	createdAt = createdAt.UTC()
	if !t.valid(createdAt, deadline, notBefore, notAfter) || createdAt.Before(notBefore) || !createdAt.Before(notAfter) {
		return ErrInvalid
	}
	if err := t.CheckIssuancePlausible(createdAt); err != nil {
		return err
	}
	if t.latest().Sub(createdAt) > MaxProofAge {
		return ErrTooOld
	}
	if !createdAt.Before(deadline) || deadline.UTC().After(notAfter) {
		return ErrDeadline
	}
	return t.CheckDelivery(deadline)
}
func (t TrustedTime) CheckPolicy(policyNotAfter time.Time) error {
	if !t.valid(policyNotAfter) {
		return ErrInvalid
	}
	if !t.latest().Before(policyNotAfter) {
		return ErrPolicyExpired
	}
	return nil
}
func (t TrustedTime) CheckDelivery(deadline time.Time) error {
	if !t.valid(deadline) {
		return ErrInvalid
	}
	if !t.latest().Before(deadline) {
		return ErrDeadline
	}
	return nil
}
