package delegationavailability

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	ex "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

var statusKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
var pub = statusKey.Public().(ed25519.PublicKey)
var heads = Heads{7, "sha256:" + strings.Repeat("a", 64), 3, "sha256:" + strings.Repeat("b", 64)}

func trusted(offset time.Duration) delegationclock.TrustedTime {
	return delegationclock.TrustedTime{Now: instant.Add(offset), Uncertainty: 2 * time.Second}
}

func stamp(offset time.Duration) string { return ids.Format(instant.Add(offset)) }

// Sign even deliberately invalid documents to exercise semantic rejection.
func signed(t *testing.T, r any) []byte {
	t.Helper()
	body, err := jcs.Marshal(r)
	must(t, err)
	v, err := jcs.Decode(body)
	must(t, err)
	obj := v.(map[string]any)
	obj["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(statusKey, body))
	raw, err := jcs.Encode(obj)
	must(t, err)
	return raw
}

func status(t *testing.T) (FreshRequest, ex.StatusResponse) {
	q := &ex.StatusQuery{
		V:                1,
		Type:             ex.StatusQueryType,
		Domain:           "domain",
		ReceiverNode:     "receiver",
		StatusNode:       "status",
		Issuer:           "issuer",
		RuleID:           "text",
		ID:               ids.UUIDv7(),
		RequestID:        ids.UUIDv7(),
		CredentialDigest: heads.RosterDigest,
		ActionDigest:     heads.PolicyDigest,
		RosterSeq:        7,
		RosterDigest:     heads.RosterDigest,
		PolicySeq:        3,
		PolicyDigest:     heads.PolicyDigest,
		Challenge:        strings.Repeat("f", 64),
		CreatedAt:        stamp(0),
	}
	digest, err := q.Digest()
	must(t, err)
	r := ex.StatusResponse{
		V:                  1,
		Type:               ex.StatusType,
		Domain:             q.Domain,
		ReceiverNode:       q.ReceiverNode,
		StatusNode:         q.StatusNode,
		StatusKID:          identity.Fingerprint(pub),
		Issuer:             q.Issuer,
		RuleID:             q.RuleID,
		ID:                 q.ID,
		RequestID:          q.RequestID,
		CredentialDigest:   q.CredentialDigest,
		ActionDigest:       q.ActionDigest,
		RosterSeq:          7,
		RosterDigest:       q.RosterDigest,
		PolicySeq:          3,
		PolicyDigest:       q.PolicyDigest,
		Challenge:          q.Challenge,
		RequestDigest:      digest,
		RevocationSequence: 5,
		Decision:           "active",
		IssuedAt:           stamp(0),
		NotAfter:           stamp(10 * time.Second),
	}
	return FreshRequest{Trusted: trusted(0), Query: q, StatusKey: pub, Heads: heads, ExchangeElapsed: 5 * time.Second}, r
}

func snapshot(t *testing.T) (SnapshotRequest, ex.SnapshotResponse) {
	f, _ := status(t)
	v := f.Query
	q := &ex.SnapshotQuery{
		V:            1,
		Type:         ex.SnapshotQueryType,
		Domain:       v.Domain,
		ReceiverNode: v.ReceiverNode,
		StatusNode:   v.StatusNode,
		Issuer:       v.Issuer,
		RuleID:       v.RuleID,
		RosterSeq:    7,
		RosterDigest: v.RosterDigest,
		PolicySeq:    3,
		PolicyDigest: v.PolicyDigest,
		Challenge:    v.Challenge,
		CreatedAt:    v.CreatedAt,
	}
	digest, err := q.Digest()
	must(t, err)
	c := ex.ActiveCredential{
		ID:               v.ID,
		RequestID:        v.RequestID,
		CredentialDigest: v.CredentialDigest,
		ActionDigest:     v.ActionDigest,
		NotAfter:         stamp(time.Minute),
	}
	r := ex.SnapshotResponse{
		V:                  1,
		Type:               ex.SnapshotType,
		Domain:             q.Domain,
		ReceiverNode:       q.ReceiverNode,
		StatusNode:         q.StatusNode,
		StatusKID:          identity.Fingerprint(pub),
		Issuer:             q.Issuer,
		RuleID:             q.RuleID,
		RosterSeq:          7,
		RosterDigest:       q.RosterDigest,
		PolicySeq:          3,
		PolicyDigest:       q.PolicyDigest,
		Challenge:          q.Challenge,
		RequestDigest:      digest,
		RevocationSequence: 6,
		Complete:           true,
		RuleEnabled:        true,
		ActiveCredentials:  []ex.ActiveCredential{c},
		RevokedIDs:         []string{},
		RevokedKIDs:        []string{},
		DisabledAgents:     []string{},
		IssuedAt:           stamp(0),
		NotAfter:           stamp(30 * time.Second),
	}
	return SnapshotRequest{
		Trusted:            f.Trusted,
		Query:              q,
		StatusKey:          pub,
		Heads:              heads,
		Operation:          "send.text",
		CredentialID:       v.ID,
		CredentialDigest:   v.CredentialDigest,
		RequestID:          v.RequestID,
		ActionDigest:       v.ActionDigest,
		CredentialNotAfter: instant.Add(time.Minute),
		RevokedKIDs:        []string{r.StatusKID},
		DisabledAgents:     []string{"subject", "destination"},
	}, r
}

func TestFresh(t *testing.T) {
	s := freshStore(t)
	for _, tc := range []struct {
		name   string
		want   error
		change func(*FreshRequest, *ex.StatusResponse)
	}{
		{"elapsed", ErrExchangeExpired, func(q *FreshRequest, r *ex.StatusResponse) { q.ExchangeElapsed++ }},
		{"negative", ErrExchangeExpired, func(q *FreshRequest, r *ex.StatusResponse) { q.ExchangeElapsed = -1 }},
		{"expired", ErrExpired, func(q *FreshRequest, r *ex.StatusResponse) { q.Trusted = trusted(8 * time.Second) }},
		{"future", ErrFuture, func(q *FreshRequest, r *ex.StatusResponse) { q.Trusted = trusted(-4*time.Second - 1) }},
		{"early", ErrInvalid, func(q *FreshRequest, r *ex.StatusResponse) {
			r.IssuedAt = stamp(-time.Millisecond)
			r.NotAfter = stamp(9 * time.Second)
		}},
		{"lifetime", ErrInvalid, func(q *FreshRequest, r *ex.StatusResponse) { r.NotAfter = stamp(10*time.Second + time.Millisecond) }},
		{"revoked", ErrRevoked, func(q *FreshRequest, r *ex.StatusResponse) { r.Decision = "revoked" }},
		{"unknown", ErrUnknown, func(q *FreshRequest, r *ex.StatusResponse) { r.Decision = "unknown" }},
		{"decision", ErrInvalidDecision, func(q *FreshRequest, r *ex.StatusResponse) { r.Decision = "yes" }},
		{"binding", ErrInvalid, func(q *FreshRequest, r *ex.StatusResponse) { q.Query.ID = ids.UUIDv7() }},
		{"key", ErrInvalid, func(q *FreshRequest, r *ex.StatusResponse) { q.StatusKey = nil }},
		{"clock", ErrInvalid, func(q *FreshRequest, r *ex.StatusResponse) { q.Trusted.Uncertainty++ }},
		{"heads", ErrConflict, func(q *FreshRequest, r *ex.StatusResponse) { q.Heads.PolicySeq++ }},
		{"local", ErrRevoked, func(q *FreshRequest, r *ex.StatusResponse) { q.LocalRevoked = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, r := status(t)
			tc.change(&q, &r)
			q.ResponseRaw = signed(t, r)
			result, err := s.AcceptFresh(q)
			wantErr(t, err, tc.want)
			if result != nil {
				t.Fatal(result)
			}
		})
	}
	mark(t, s, 0)
	for _, offset := range []time.Duration{-4 * time.Second, 8*time.Second - 1} {
		q, r := status(t)
		q.ResponseRaw = signed(t, r)
		q.Trusted = trusted(offset)
		result, err := s.AcceptFresh(q)
		must(t, err)
		if result.Decision != "active" || result.RevocationSequence != 5 || s.seq != 1 {
			t.Fatal(result)
		}
	}
	mark(t, s, 5)
	q, r := status(t)
	r.RevocationSequence--
	q.ResponseRaw = signed(t, r)
	_, err := s.AcceptFresh(q)
	wantErr(t, err, ErrStaleSequence)
}

func TestBounded(t *testing.T) {
	s := freshStore(t)
	for _, tc := range []struct {
		name   string
		want   error
		change func(*SnapshotRequest, *ex.SnapshotResponse)
	}{
		{"operation", ErrNotEligible, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Operation = "send.file" }},
		{"key", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.StatusKey = nil }},
		{"binding", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Query.RuleID = "other" }},
		{"complete", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.Complete = false }},
		{"rule", ErrRuleDisabled, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.RuleEnabled = false }},
		{"heads", ErrConflict, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Heads.RosterDigest = "" }},
		{"missing", ErrUnknown, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.ActiveCredentials = []ex.ActiveCredential{} }},
		{"duplicate", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) {
			r.ActiveCredentials = append(r.ActiveCredentials, r.ActiveCredentials[0])
		}},
		{"id", ErrRevoked, func(q *SnapshotRequest, r *ex.SnapshotResponse) {
			r.ActiveCredentials = []ex.ActiveCredential{}
			r.RevokedIDs = []string{q.CredentialID}
		}},
		{"kid", ErrRevoked, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.RevokedKIDs = q.RevokedKIDs }},
		{"agent", ErrRevoked, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.DisabledAgents = []string{"destination"} }},
		{"local", ErrRevoked, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.LocalRevoked = true }},
		{"digest", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.CredentialDigest = "" }},
		{"request", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.RequestID = ids.UUIDv7() }},
		{"action", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.ActionDigest = "" }},
		{"expiry", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.CredentialNotAfter = q.CredentialNotAfter.Add(1) }},
		{"policy", ErrExpired, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.PolicyNotAfter = instant.Add(2 * time.Second) }},
		{"lifetime", ErrInvalid, func(q *SnapshotRequest, r *ex.SnapshotResponse) { r.NotAfter = stamp(31 * time.Second) }},
		{"future", ErrFuture, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Trusted = trusted(-4*time.Second - 1) }},
		{"old", ErrTooOld, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Trusted = trusted(26*time.Second + 1) }},
		{"expired", ErrExpired, func(q *SnapshotRequest, r *ex.SnapshotResponse) { q.Trusted = trusted(28 * time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, r := snapshot(t)
			tc.change(&q, &r)
			q.ResponseRaw = signed(t, r)
			a, err := s.AcceptBounded(q)
			wantErr(t, err, tc.want)
			if a != nil {
				t.Fatal(a)
			}
		})
	}
	mark(t, s, 0)
	q, r := snapshot(t)
	q.ResponseRaw = signed(t, r)
	for _, offset := range []time.Duration{-4 * time.Second, 26 * time.Second} {
		q.Trusted = trusted(offset)
		a, err := s.AcceptBounded(q)
		must(t, err)
		if a.Revision != 6 || a.ValidUntil != a.NotAfter || s.seq != 1 {
			t.Fatal(a)
		}
	}
	mark(t, s, 6)
	r.RevocationSequence--
	q.ResponseRaw = signed(t, r)
	_, err := s.AcceptBounded(q)
	wantErr(t, err, ErrStaleSequence)
}

func TestCached(t *testing.T) {
	s := freshStore(t)
	q, r := snapshot(t)
	q.PolicyNotAfter = instant.Add(10 * time.Second)
	q.ResponseRaw = signed(t, r)
	a, err := s.AcceptBounded(q)
	must(t, err)
	if a.ValidUntil != q.PolicyNotAfter {
		t.Fatal(a)
	}
	must(t, s.CheckCached(trusted(8*time.Second-1), a, 8*time.Second-1, false))
	wantErr(t, CheckCached(trusted(8*time.Second), a, 0, false), ErrExpired)
	wantErr(t, CheckCached(trusted(0), a, 8*time.Second, false), ErrExpired)
	wantErr(t, CheckCached(trusted(0), a, -1, false), ErrInvalid)
	wantErr(t, CheckCached(trusted(0), a, 30*time.Second, false), ErrExpired)
	wantErr(t, CheckCached(trusted(0), a, 30*time.Second+1, false), ErrExpired)
	wantErr(t, CheckCached(trusted(0), a, 0, true), ErrRevoked)
	wantErr(t, CheckCached(trusted(0), nil, 0, false), ErrInvalid)
	wantErr(t, CheckCached(delegationclock.TrustedTime{}, a, 0, false), ErrInvalid)
	must(t, s.Advance("domain", "issuer", 7, instant))
	wantErr(t, s.CheckCached(trusted(0), a, 0, false), ErrStaleSequence)
}

func TestEvidenceRetry(t *testing.T) {
	s := freshStore(t)
	failure := errors.New("checkpoint")
	f, r := status(t)
	f.ResponseRaw = signed(t, r)
	q, snap := snapshot(t)
	q.ResponseRaw = signed(t, snap)
	for i, accept := range []func() (bool, error){
		func() (bool, error) { v, e := s.AcceptFresh(f); return v != nil, e },
		func() (bool, error) { v, e := s.AcceptBounded(q); return v != nil, e },
	} {
		func() {
			defer fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)()
			ok, err := accept()
			wantErr(t, err, failure)
			if ok {
				t.Fatal("accepted without checkpoint")
			}
		}()
		before := read(t, s.file.Name())
		ok, err := accept()
		must(t, err)
		if !ok || s.seq != uint64(i+1) || s.pending || read(t, s.file.Name()) != before {
			t.Fatal("retry did not repair")
		}
	}
}

func TestAllow(t *testing.T) {
	for bits := range 8 {
		online, fresh, snapshot := bits&1 != 0, bits&2 != 0, bits&4 != 0
		for _, profile := range []Profile{ProfileFresh, ProfileBounded} {
			want := ErrAuthorityUnavailable
			if online && fresh || profile == ProfileBounded && snapshot {
				want = nil
			}
			wantErr(t, Allow(profile, online, fresh, snapshot, "send.text"), want)
		}
		wantErr(t, Allow(ProfileBounded, online, fresh, snapshot, "send.file"), ErrNotEligible)
	}
	for _, op := range []string{"send.text", "send.task", "send.reply"} {
		wantErr(t, Allow(ProfileFresh, true, true, false, op), nil)
	}
	for _, op := range []string{"", "send.file", "send.TEXT", "send.task ", "send.reply.v2"} {
		wantErr(t, Allow(ProfileFresh, true, true, true, op), ErrNotEligible)
	}
	wantErr(t, Allow("other", true, true, true, "send.text"), ErrInvalid)
}

func TestCredentialDeadlineAndCacheAge(t *testing.T) {
	s := freshStore(t)
	q, r := snapshot(t)
	q.CredentialNotAfter = instant.Add(6 * time.Second)
	r.ActiveCredentials[0].NotAfter = ids.Format(q.CredentialNotAfter)
	q.ResponseRaw = signed(t, r)
	a, err := s.AcceptBounded(q)
	must(t, err)
	if a.ValidUntil != q.CredentialNotAfter {
		t.Fatal(a.ValidUntil)
	}
	wantErr(t, CheckCached(trusted(0), a, 4*time.Second, false), ErrExpired)
	q.Trusted = trusted(4 * time.Second)
	_, err = s.AcceptBounded(q)
	wantErr(t, err, ErrExpired)

	q, r = snapshot(t)
	q.Trusted = trusted(25 * time.Second)
	q.ResponseRaw = signed(t, r)
	a, err = s.AcceptBounded(q)
	must(t, err)
	must(t, CheckCached(q.Trusted, a, time.Second, false))
	wantErr(t, CheckCached(q.Trusted, a, time.Second+1, false), ErrTooOld)
}

func TestBadSignatures(t *testing.T) {
	s := freshStore(t)
	f, r := status(t)
	f.ResponseRaw = []byte(strings.Replace(string(signed(t, r)), `"revocation_sequence":5`, `"revocation_sequence":7`, 1))
	_, err := s.AcceptFresh(f)
	wantErr(t, err, ErrInvalid)
	q, snap := snapshot(t)
	q.ResponseRaw = []byte(strings.Replace(string(signed(t, snap)), `"revocation_sequence":6`, `"revocation_sequence":7`, 1))
	_, err = s.AcceptBounded(q)
	wantErr(t, err, ErrInvalid)
	mark(t, s, 0)
}
