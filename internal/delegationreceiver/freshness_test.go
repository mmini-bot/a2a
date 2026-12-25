package delegationreceiver

import (
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	av "github.com/mmini-bot/a2a/internal/delegationavailability"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	ex "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	protection "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
)

func evidence(t *testing.T, state protection.State) (*Prepared, FreshnessRequest) {
	t.Helper()
	return subjectEvidence(t, state, "caller")
}

func subjectEvidence(t *testing.T, state protection.State, subject string) (*Prepared, FreshnessRequest) {
	t.Helper()
	return evidenceWithSnapshot(t, state, subject, nil)
}

func evidenceWithSnapshot(t *testing.T, state protection.State, subject string, edit func(*ex.SnapshotResponse)) (*Prepared, FreshnessRequest) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	expect(t, err, nil)
	input := fixtureWithSubject(t, "text", state, subject, func(doc *delegationpolicy.Policy, _ *credential.CredentialV2) {
		doc.Rules[0].StatusKey = identity.SignKeyString(pub)
	})
	p, err := Prepare(input)
	expect(t, err, nil)
	root, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	store, err := av.CreateStore(filepath.Join(root, "state"), filepath.Join(root, "protected", "head"), signer)
	expect(t, err, nil)
	t.Cleanup(func() { expect(t, store.Close(), nil) })
	c := p.Protected.Credential
	q := &ex.StatusQuery{V: 1, Type: ex.StatusQueryType, Domain: c.Domain, ReceiverNode: c.AudienceNode,
		StatusNode: p.Rule.StatusNode, Issuer: c.Issuer, RuleID: c.RuleID, ID: c.ID, RequestID: c.RequestID,
		CredentialDigest: p.CredentialDigest, ActionDigest: p.ActionDigest, RosterSeq: p.Policy.RosterSeq,
		RosterDigest: c.RosterDigest, PolicySeq: p.Policy.Seq, PolicyDigest: p.PolicyDigest,
		Challenge: strings.Repeat("a", 64), CreatedAt: at(0)}
	d, err := q.Digest()
	expect(t, err, nil)
	raw, err := ex.SignStatusResponse(&ex.StatusResponse{V: 1, Type: ex.StatusType, Domain: q.Domain,
		ReceiverNode: q.ReceiverNode, StatusNode: q.StatusNode, StatusKID: identity.Fingerprint(pub),
		Issuer: q.Issuer, RuleID: q.RuleID, ID: q.ID, RequestID: q.RequestID, CredentialDigest: q.CredentialDigest,
		ActionDigest: q.ActionDigest, RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest, PolicySeq: q.PolicySeq,
		PolicyDigest: q.PolicyDigest, Challenge: q.Challenge, RequestDigest: d, RevocationSequence: 5,
		Decision: "active", IssuedAt: at(0), NotAfter: at(10000)}, key)
	expect(t, err, nil)
	s := &ex.SnapshotQuery{V: 1, Type: ex.SnapshotQueryType, Domain: q.Domain, ReceiverNode: q.ReceiverNode,
		StatusNode: q.StatusNode, Issuer: q.Issuer, RuleID: q.RuleID, RosterSeq: q.RosterSeq, RosterDigest: q.RosterDigest,
		PolicySeq: q.PolicySeq, PolicyDigest: q.PolicyDigest, Challenge: strings.Repeat("b", 64), CreatedAt: at(0)}
	d, err = s.Digest()
	expect(t, err, nil)
	sr := &ex.SnapshotResponse{V: 1, Type: ex.SnapshotType, Domain: s.Domain,
		ReceiverNode: s.ReceiverNode, StatusNode: s.StatusNode, StatusKID: identity.Fingerprint(pub),
		Issuer: s.Issuer, RuleID: s.RuleID, RosterSeq: s.RosterSeq, RosterDigest: s.RosterDigest, PolicySeq: s.PolicySeq,
		PolicyDigest: s.PolicyDigest, Challenge: s.Challenge, RequestDigest: d, RevocationSequence: 6,
		Complete: true, RuleEnabled: true, IssuedAt: at(0), NotAfter: at(30000),
		ActiveCredentials: []ex.ActiveCredential{{ID: c.ID, RequestID: c.RequestID, CredentialDigest: p.CredentialDigest,
			ActionDigest: p.ActionDigest, NotAfter: c.NotAfter}}}
	if edit != nil {
		edit(sr)
	}
	snapshot, err := ex.SignSnapshotResponse(sr, key)
	expect(t, err, nil)
	return p, FreshnessRequest{Availability: store, Trusted: input.Trusted, Online: true, StatusKey: pub,
		StatusQuery: q, StatusResponse: raw, SnapshotQuery: s, SnapshotResponse: snapshot}
}

func TestFreshHighWaterSurvivesReopen(t *testing.T) {
	t.Parallel()
	p, r := evidence(t, protection.RequiredFresh)
	root, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	dir, head := filepath.Join(root, "state"), filepath.Join(root, "protected", "head")
	r.Availability, err = av.CreateStore(dir, head, signer)
	expect(t, err, nil)
	_, verifyErr := VerifyFreshness(p, r)
	expect(t, r.Availability.Close(), nil)
	expect(t, verifyErr, nil)
	reopened, err := av.OpenStore(dir, head, signer)
	expect(t, err, nil)
	defer reopened.Close()
	c := p.Protected.Credential
	seq, err := reopened.HighWater(c.Domain, c.Issuer)
	expect(t, err, nil)
	if seq != 5 {
		t.Fatalf("reopened high-water mark = %d", seq)
	}
}

func TestVerifyFreshness(t *testing.T) {
	for _, state := range []protection.State{protection.RequiredFresh, protection.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()
			p, r := evidence(t, state)
			bounded := state == protection.RequiredBounded
			r.Online = !bounded
			got, err := VerifyFreshness(p, r)
			expect(t, err, nil)
			seq, end, until := uint64(5), 10*time.Second, 10*time.Second
			if bounded {
				seq, end, until = 6, 30*time.Second, 20*time.Second
				if got.Snapshot == nil || got.Snapshot.CredentialID != p.Protected.Credential.ID {
					t.Fatal(got)
				}
				expect(t, r.Availability.CheckCached(r.Trusted, got.Snapshot, 0, false), nil)
			} else if got.Snapshot != nil {
				t.Fatal(got)
			}
			if got.FreshnessClass != p.RequiredFreshness || got.RevocationSequence != seq || !got.IssuedAt.Equal(now) ||
				!got.NotAfter.Equal(now.Add(end)) || !got.ValidUntil.Equal(now.Add(until)) {
				t.Fatal(got)
			}
			c := p.Protected.Credential
			water, err := r.Availability.HighWater(c.Domain, c.Issuer)
			expect(t, err, nil)
			if water != seq {
				t.Fatal(water)
			}
			expect(t, r.Availability.Advance(c.Domain, c.Issuer, seq+1, now), nil)
			rejectEvidence(t, p, r, av.ErrStaleSequence)
		})
	}
}

func rejectEvidence(t *testing.T, p *Prepared, r FreshnessRequest, want error) {
	t.Helper()
	got, err := VerifyFreshness(p, r)
	if got != nil {
		t.Fatal(got)
	}
	expect(t, err, ErrFreshness)
	expect(t, err, want)
}

func TestFreshnessFailures(t *testing.T) {
	t.Parallel()
	p, r := evidence(t, protection.RequiredFresh)
	rejectEvidence(t, nil, r, ErrNotProtected)
	bad := r
	bad.Availability = nil
	rejectEvidence(t, p, bad, av.ErrInvalid)
	bad = r
	bad.Online = false
	rejectEvidence(t, p, bad, av.ErrAuthorityUnavailable)
	bad = r
	bad.LocalRevoked = true
	rejectEvidence(t, p, bad, av.ErrRevoked)
	bad = r
	bad.Elapsed = 6 * time.Second
	rejectEvidence(t, p, bad, av.ErrExchangeExpired)
	bad = r
	bad.StatusResponse = nil
	rejectEvidence(t, p, bad, ex.ErrInvalid)
	bad = r
	bad.StatusKey = ip
	rejectEvidence(t, p, bad, ErrKey)
	r.StatusQuery.ID = message
	rejectEvidence(t, p, r, av.ErrConflict)
	p.Policy.Seq = 1 << 53
	rejectEvidence(t, p, r, av.ErrConflict)
	p.Decision.Enforced = false
	rejectEvidence(t, p, r, ErrNotProtected)

	p, r = evidence(t, protection.RequiredBounded)
	bad = r
	bad.SnapshotResponse = nil
	rejectEvidence(t, p, bad, ex.ErrInvalid)
	bad = r
	bad.LocalRevoked = true
	rejectEvidence(t, p, bad, av.ErrRevoked)
	p.Protected.Action.Operation = "send.task"
	rejectEvidence(t, p, r, av.ErrNotEligible)
	p.Protected.Action.Operation = "send.text"
	for _, s := range []*string{&p.Policy.NotAfter, &p.Protected.Credential.NotAfter} {
		orig := *s
		for _, invalid := range []string{"bad", now.Format(time.RFC3339)} {
			*s = invalid
			rejectEvidence(t, p, r, delegationclock.ErrInvalid)
		}
		*s = orig
	}
}

func TestBoundedDependenciesDerivedFromPrepared(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ex.SnapshotResponse)
	}{
		{"caller kid", func(r *ex.SnapshotResponse) { r.RevokedKIDs = []string{identity.Fingerprint(cp)} }},
		{"issuer kid", func(r *ex.SnapshotResponse) { r.RevokedKIDs = []string{identity.Fingerprint(ip)} }},
		{"subject agent", func(r *ex.SnapshotResponse) { r.DisabledAgents = []string{"caller"} }},
		{"represented agent", func(r *ex.SnapshotResponse) { r.DisabledAgents = []string{"sender"} }},
		{"destination agent", func(r *ex.SnapshotResponse) { r.DisabledAgents = []string{"inbox"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r := evidenceWithSnapshot(t, protection.RequiredBounded, "caller", tc.edit)
			if len(r.RevokedKIDs) != 0 || len(r.DisabledAgents) != 0 {
				t.Fatal("fixture supplied optional dependencies")
			}
			rejectEvidence(t, p, r, av.ErrRevoked)
		})
	}
}

func TestVerifyFreshnessPolicyExpired(t *testing.T) {
	for _, state := range []protection.State{protection.RequiredFresh, protection.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name     string
				notAfter string
			}{
				// Trusted.Uncertainty is 1s, so T + U == NotAfter is expired with no grace.
				{"at uncertainty boundary", at(1000)},
				{"already past", at(-1000)},
			} {
				t.Run(tc.name, func(t *testing.T) {
					p, r := evidence(t, state)
					r.Trusted.Uncertainty = time.Second
					p.Policy.NotAfter = tc.notAfter
					rejectEvidence(t, p, r, delegationclock.ErrPolicyExpired)
					c := p.Protected.Credential
					seq, err := r.Availability.HighWater(c.Domain, c.Issuer)
					expect(t, err, nil)
					if seq != 0 {
						t.Fatalf("expired policy advanced high-water mark to %d", seq)
					}
				})
			}
		})
	}
}
