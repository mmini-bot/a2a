package delegationreceiver

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	av "github.com/mmini-bot/a2a/internal/delegationavailability"
	challenge "github.com/mmini-bot/a2a/internal/delegationchallenge"
	ex "github.com/mmini-bot/a2a/internal/delegationexchange"
	policy "github.com/mmini-bot/a2a/internal/delegationpolicy"
	p "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func exchangeFixture(t *testing.T, state p.State) (*Prepared, ExchangeRequest, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	expect(t, err, nil)
	input := fixtureWithSubject(t, "text", state, "caller", func(doc *policy.Policy, _ *credential.CredentialV2) {
		doc.Rules[0].StatusKey = identity.SignKeyString(pub)
	})
	prepared, err := Prepare(input)
	expect(t, err, nil)
	root, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	store, err := av.CreateStore(filepath.Join(root, "state"), filepath.Join(root, "protected", "head"), signer)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, store.Close(), nil) })
	req := ExchangeRequest{Prepared: prepared, Challenges: challenge.New(), Availability: store,
		Trusted: input.Trusted, StatusKey: pub, Online: true}
	return prepared, req, pub, key
}

func statusFetcher(t *testing.T, prepared *Prepared, pub ed25519.PublicKey, key ed25519.PrivateKey, seen *[]string) StatusFetcher {
	t.Helper()
	return func(ctx context.Context, q *ex.StatusQuery) ([]byte, *ex.StatusResponse, error) {
		*seen = append(*seen, q.Challenge)
		digest, err := q.Digest()
		if err != nil {
			return nil, nil, err
		}
		issued := ids.Format(now.UTC())
		resp := &ex.StatusResponse{V: 1, Type: ex.StatusType, Domain: q.Domain, StatusNode: q.StatusNode,
			StatusKID: identity.Fingerprint(pub), ReceiverNode: q.ReceiverNode, Issuer: q.Issuer, RuleID: q.RuleID,
			ID: q.ID, RequestID: q.RequestID, CredentialDigest: q.CredentialDigest, ActionDigest: q.ActionDigest,
			RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
			Challenge: q.Challenge, RequestDigest: digest, RevocationSequence: 5, Decision: ex.DecisionActive,
			IssuedAt: issued, NotAfter: ids.Format(now.UTC().Add(10 * time.Second))}
		raw, err := ex.SignStatusResponse(resp, key)
		if err != nil {
			return nil, nil, err
		}
		return raw, resp, nil
	}
}

func snapshotFetcher(t *testing.T, prepared *Prepared, pub ed25519.PublicKey, key ed25519.PrivateKey) SnapshotFetcher {
	t.Helper()
	c := prepared.Protected.Credential
	return func(ctx context.Context, q *ex.SnapshotQuery) ([]byte, *ex.SnapshotResponse, error) {
		digest, err := q.Digest()
		if err != nil {
			return nil, nil, err
		}
		issued := ids.Format(now.UTC())
		resp := &ex.SnapshotResponse{V: 1, Type: ex.SnapshotType, Domain: q.Domain, StatusNode: q.StatusNode,
			StatusKID: identity.Fingerprint(pub), ReceiverNode: q.ReceiverNode, Issuer: q.Issuer, RuleID: q.RuleID,
			RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest,
			Challenge: q.Challenge, RequestDigest: digest, RevocationSequence: 6, Complete: true, RuleEnabled: true,
			IssuedAt: issued, NotAfter: ids.Format(now.UTC().Add(30 * time.Second)),
			ActiveCredentials: []ex.ActiveCredential{{ID: c.ID, RequestID: c.RequestID,
				CredentialDigest: prepared.CredentialDigest, ActionDigest: prepared.ActionDigest, NotAfter: c.NotAfter}},
			RevokedIDs: []string{}, RevokedKIDs: []string{}, DisabledAgents: []string{}}
		raw, err := ex.SignSnapshotResponse(resp, key)
		if err != nil {
			return nil, nil, err
		}
		return raw, resp, nil
	}
}

func TestAcquireFreshSuccessAndOneUse(t *testing.T) {
	prepared, req, pub, key := exchangeFixture(t, p.RequiredFresh)
	seen := []string{}
	result, err := AcquireFresh(context.Background(), req, statusFetcher(t, prepared, pub, key, &seen))
	expect(t, err, nil)
	if result == nil || result.FreshnessClass != "fresh" || result.RevocationSequence != 5 {
		t.Fatalf("result: %+v", result)
	}
	if len(seen) != 1 || len(seen[0]) != 64 || strings.Trim(seen[0], "0123456789abcdef") != "" {
		t.Fatalf("challenge: %v", seen)
	}
	c := prepared.Protected.Credential
	water, err := req.Availability.HighWater(c.Domain, c.Issuer)
	expect(t, err, nil)
	if water != 5 {
		t.Fatalf("high-water: %d", water)
	}
	second, err := AcquireFresh(context.Background(), req, statusFetcher(t, prepared, pub, key, &seen))
	expect(t, err, nil)
	if second == nil || len(seen) != 2 || seen[0] == seen[1] {
		t.Fatalf("second exchange: %+v %v", second, seen)
	}
	if err := req.Challenges.Claim(seen[0], time.Now(), "sha256:"+strings.Repeat("0", 64)); !errors.Is(err, challenge.ErrUnknown) {
		t.Fatalf("old challenge reusable: %v", err)
	}
}

func TestAcquireFreshRetiresChallengeOnFailure(t *testing.T) {
	prepared, req, pub, key := exchangeFixture(t, p.RequiredFresh)
	seen := []string{}
	_, err := AcquireFresh(context.Background(), req, func(context.Context, *ex.StatusQuery) ([]byte, *ex.StatusResponse, error) {
		seen = append(seen, "called")
		return nil, nil, errors.New("fetch failed")
	})
	if err == nil {
		t.Fatal("fetch failure accepted")
	}
	if len(seen) != 1 {
		t.Fatal("fetcher not called")
	}
	_, err = AcquireFresh(context.Background(), req, func(ctx context.Context, q *ex.StatusQuery) ([]byte, *ex.StatusResponse, error) {
		seen = append(seen, q.Challenge)
		return []byte("not a status"), &ex.StatusResponse{}, nil
	})
	if err == nil {
		t.Fatal("invalid response accepted")
	}
	if len(seen) != 2 || seen[1] == "called" {
		t.Fatalf("fetch tracking: %v", seen)
	}
	if err := req.Challenges.Claim(seen[1], time.Now(), "sha256:"+strings.Repeat("0", 64)); !errors.Is(err, challenge.ErrUnknown) {
		t.Fatalf("failed exchange challenge reusable: %v", err)
	}
	_ = prepared
	_ = pub
	_ = key
}

func TestAcquireBoundedSuccess(t *testing.T) {
	prepared, req, pub, key := exchangeFixture(t, p.RequiredBounded)
	result, err := AcquireBounded(context.Background(), req, snapshotFetcher(t, prepared, pub, key))
	expect(t, err, nil)
	if result == nil || result.FreshnessClass != "bounded" || result.Snapshot == nil || result.RevocationSequence != 6 {
		t.Fatalf("result: %+v", result)
	}
}

func TestAcquireRejectsWrongStateAndInputs(t *testing.T) {
	_, bounded, _, _ := exchangeFixture(t, p.RequiredBounded)
	called := false
	_, err := AcquireFresh(context.Background(), bounded, func(context.Context, *ex.StatusQuery) ([]byte, *ex.StatusResponse, error) {
		called = true
		return nil, nil, nil
	})
	if err == nil || called {
		t.Fatalf("bounded state accepted for fresh: %v called=%v", err, called)
	}
	_, fresh, _, _ := exchangeFixture(t, p.RequiredFresh)
	if _, err := AcquireFresh(context.Background(), fresh, nil); err == nil {
		t.Fatal("nil fetcher accepted")
	}
	bad := fresh
	bad.StatusKey = ed25519.PublicKey(bytesRepeat(32, 9))
	if _, err := AcquireFresh(context.Background(), bad, statusFetcher(t, fresh.Prepared, bad.StatusKey, make([]byte, 64), &[]string{})); !errors.Is(err, ErrFreshness) {
		t.Fatalf("wrong key: %v", err)
	}
	zero := fresh
	zero.Trusted.Now = time.Time{}
	if _, err := AcquireFresh(context.Background(), zero, statusFetcher(t, fresh.Prepared, fresh.StatusKey, make([]byte, 64), &[]string{})); err == nil {
		t.Fatal("zero trusted time accepted")
	}
}

func bytesRepeat(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestAcquireClockRollbackRejected(t *testing.T) {
	prepared, req, pub, key := exchangeFixture(t, p.RequiredFresh)
	times := []time.Time{time.Now(), time.Now().Add(-time.Second)}
	i := 0
	req.MonotonicNow = func() time.Time {
		v := times[i]
		if i+1 < len(times) {
			i++
		}
		return v
	}
	seen := []string{}
	if _, err := AcquireFresh(context.Background(), req, statusFetcher(t, prepared, pub, key, &seen)); err == nil {
		t.Fatal("clock rollback accepted")
	}
	if len(seen) != 1 {
		t.Fatal("fetcher not called")
	}
	if err := req.Challenges.Claim(seen[0], time.Now(), "sha256:"+strings.Repeat("0", 64)); !errors.Is(err, challenge.ErrUnknown) {
		t.Fatalf("challenge left outstanding: %v", err)
	}
}
