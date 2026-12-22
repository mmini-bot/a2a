package delegationclock

import (
	"errors"
	"testing"
	"time"
)

func check(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) || (want != nil && !errors.Is(got, ErrInvalid)) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRules(t *testing.T) {
	now := time.Unix(1000, 123456789).In(time.FixedZone("west", -3600))
	s := time.Second
	for _, u := range []time.Duration{-1, 0, 2*s - 1, 2 * s, 2*s + 1} {
		v, err := NewTrusted(now, u)
		if u < 0 || u > 2*s {
			check(t, err, ErrInvalid)
		} else if err != nil || !v.Now.Equal(now) || v.Now.Location() != time.UTC || v.Uncertainty != u {
			t.Fatal(v, err)
		}
	}
	v, _ := NewTrusted(now, 2*s)
	lo, hi := now.Add(-2*s), now.Add(2*s)
	end := now.Add(60 * s)
	start := now.Add(-60 * s)
	future := hi.Add(2 * s)
	old := hi.Add(-30 * s)
	for _, d := range []time.Duration{-time.Millisecond, -1, 0, 1, time.Millisecond} {
		t.Run(d.String(), func(t *testing.T) {
			want := func(b bool, e error) error {
				if b {
					return e
				}
				return nil
			}
			check(t, v.CheckCredentialWindow(lo.Add(d), lo, end), want(d > 0, ErrInvalid))
			check(t, v.CheckCredentialWindow(start, lo, lo.Add(d)), map[bool]error{true: ErrExpired, false: ErrInvalid}[d > 0])
			check(t, v.CheckCredentialWindow(start, lo, end.Add(d)), want(d > 0, ErrLifetime))
			check(t, v.CheckCredentialWindow(start, lo.Add(d), end), want(d > 0, ErrNotYetValid))
			check(t, v.CheckCredentialWindow(start, lo, hi.Add(d)), want(d <= 0, ErrExpired))
			check(t, v.CheckIssuancePlausible(future.Add(d)), want(d > 0, ErrFuture))
			check(t, v.CheckProof(lo.Add(d), end, lo, end), want(d < 0, ErrInvalid))
			check(t, v.CheckProof(hi.Add(d), hi, start, hi), map[bool]error{true: ErrDeadline, false: ErrInvalid}[d < 0])
			check(t, v.CheckProof(future.Add(d), end, start, end), want(d > 0, ErrFuture))
			check(t, v.CheckProof(old.Add(d), end, start, end), want(d < 0, ErrTooOld))
			check(t, v.CheckProof(future, future.Add(d), start, end), want(d <= 0, ErrDeadline))
			check(t, v.CheckProof(now, end.Add(d), start, end), want(d > 0, ErrDeadline))
			check(t, v.CheckProof(now, hi.Add(d), start, end), want(d <= 0, ErrDeadline))
			check(t, v.CheckDelivery(hi.Add(d)), want(d <= 0, ErrDeadline))
			check(t, v.CheckPolicy(hi.Add(d)), want(d <= 0, ErrPolicyExpired))
		})
	}
	var z time.Time
	for _, err := range []error{
		v.CheckCredentialWindow(z, lo, end), v.CheckCredentialWindow(start, z, end), v.CheckCredentialWindow(start, lo, z),
		v.CheckIssuancePlausible(z), v.CheckProof(z, end, start, end), v.CheckProof(now, z, start, end), v.CheckProof(now, end, z, end), v.CheckProof(now, end, start, z),
		v.CheckDelivery(z), v.CheckPolicy(z), TrustedTime{}.CheckIssuancePlausible(now),
		TrustedTime{now, -1}.CheckPolicy(end), TrustedTime{now, 2*s + 1}.CheckDelivery(end),
	} {
		check(t, err, ErrInvalid)
	}
}

func TestProofCreationBoundary(t *testing.T) {
	now := time.Unix(1000, 123)
	v, _ := NewTrusted(now, time.Second)
	proof := func(created time.Time) error {
		return v.CheckProof(created, now.Add(10*time.Second), now.Add(-time.Minute), now.Add(time.Minute))
	}
	check(t, proof(now), nil)
	limit := now.Add(v.Uncertainty + 2*time.Second)
	check(t, proof(limit), nil)
	check(t, proof(limit.Add(1)), ErrFuture)
}

func TestCredentialPolicy(t *testing.T) {
	now := time.Unix(1000, 0)
	v, _ := NewTrusted(now, time.Second)
	start := now.Add(-10 * time.Second)
	window := func(lifetime, limit, expiry time.Duration) error {
		return v.CheckCredentialWindowWithPolicy(start, start, start.Add(lifetime), now.Add(expiry), limit)
	}
	check(t, window(90*time.Second, time.Minute, time.Hour), ErrLifetime)
	check(t, window(time.Minute+1, time.Minute, time.Hour), ErrLifetime)
	check(t, window(time.Minute, time.Minute, time.Second+1), nil)
	check(t, window(time.Minute, time.Minute, time.Second), ErrPolicyExpired)
	check(t, window(MaxLifetime, time.Hour, time.Hour), nil)
	check(t, window(MaxLifetime+1, time.Hour, time.Hour), ErrLifetime)
}
