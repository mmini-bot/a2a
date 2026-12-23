package daemon

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestDelegationStatusStartup(t *testing.T) {
	a, b := capabilityPair(t, nil)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fail := func() {
		t.Helper()
		if s, err := b.loadDelegationStatus(); err == nil || s != nil {
			t.Fatal("expected startup refusal", s, err)
		}
	}
	b.cfg.DelegationStatusEnabled = true
	b.cfg.DelegationStatusRuleID = "text"
	installProtection(t, b, dp.RequiredFresh)
	fail()
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
		r := &p.Rules[0]
		r.StatusNode, r.StatusKey = "b", b.pub.SignKey
		r.IssuerKey = identity.SignKeyString(pub)
		r.AudienceNode = "a"
	})
	p := b.delegationPolicy
	rule := p.Rules[0]
	pd, err := p.Digest()
	must(err)
	h := ds.Heads{RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: pd}
	dir := filepath.Join(b.dataDir, "state", "delegation-status")
	path := filepath.Join(b.dataDir, "protected", "delegation-status.head")
	cfg := ds.Config{Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID, StatusNode: "b", StatusKID: b.keys.KeyID()}
	fail() // Missing store must not bootstrap.
	_, nerr := ds.New(cfg)
	t.Logf("NEW %v", nerr)
	t.Logf("perms data=%o protected=%o state=%o", mustMode(t, b.dataDir), mustMode(t, filepath.Join(b.dataDir, "protected")), mustMode(t, filepath.Join(b.dataDir, "state")))
	offline, err := ds.CreateStore(dir, path, b.keys.Sign, cfg)
	must(err)
	must(offline.SetRuleEnabled(false))
	q, snap := authorityQueries()
	caller, err := identity.ParseSignKey(rule.CallerKey)
	must(err)
	now := time.Now()
	raw, err := credential.SignV2(&credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: q.ID, Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		IssuerKID: identity.Fingerprint(pub), CallerKID: identity.Fingerprint(caller), SubjectNode: rule.SubjectNode, SubjectAgent: rule.SubjectAgent, RepresentedAgent: rule.RepresentedAgent,
		AudienceNode: "a", DestinationNode: "a", DestinationAgent: rule.DestinationAgent,
		RosterSeq: uint64(h.RosterSeq), RosterDigest: h.RosterDigest, PolicySeq: uint64(h.PolicySeq), PolicyDigest: pd,
		Scope: []string{rule.Operation}, Operation: rule.Operation, MessageKind: rule.MessageKind, SingleUse: true,
		RequestID: q.RequestID, ActionDigest: q.ActionDigest, IssuedAt: ids.Format(now), NotBefore: ids.Format(now), NotAfter: ids.Format(now.Add(time.Minute)),
	}, key)
	must(err)
	rec, err := offline.RegisterCredential(raw)
	must(err)
	must(offline.Close())
	protection := b.protection
	b.protection = nil
	fail()
	b.protection = protection
	for name, change := range map[string]func(*delegationpolicy.Policy){
		"missing":         func(p *delegationpolicy.Policy) { p.Rules = nil },
		"duplicate":       func(p *delegationpolicy.Policy) { p.Rules = append(p.Rules, rule) },
		"node":            func(p *delegationpolicy.Policy) { p.Rules[0].StatusNode = "a" },
		"key":             func(p *delegationpolicy.Policy) { p.Rules[0].StatusKey = a.pub.SignKey },
		"config":          func(p *delegationpolicy.Policy) { p.Domain = "other" },
		"policy zero":     func(p *delegationpolicy.Policy) { p.Seq = 0 },
		"policy overflow": func(p *delegationpolicy.Policy) { p.Seq = 1 << 53 },
		"roster overflow": func(p *delegationpolicy.Policy) { p.RosterSeq = 1 << 53 },
		"roster stale":    func(p *delegationpolicy.Policy) { p.RosterSeq++ },
		"roster digest":   func(p *delegationpolicy.Policy) { p.RosterDigest = q.ActionDigest },
	} {
		t.Run(name, func(t *testing.T) {
			bad := *p
			bad.Rules = []delegationpolicy.Rule{rule}
			change(&bad)
			b.delegationPolicy = &bad
			if got, err := b.loadDelegationStatus(); err == nil || got != nil {
				t.Fatal("accepted invalid policy")
			}
		})
	}
	b.delegationPolicy = p
	store, err := b.loadDelegationStatus()
	must(err)
	b.delegationStatus = store
	q.CredentialDigest = rec.CredentialDigest
	q.RosterSeq, q.RosterDigest, q.PolicySeq, q.PolicyDigest = h.RosterSeq, h.RosterDigest, h.PolicySeq, pd
	snap.RosterSeq, snap.RosterDigest, snap.PolicySeq, snap.PolicyDigest = h.RosterSeq, h.RosterDigest, h.PolicySeq, pd
	// The fetch helpers verify the peer signature and query bindings.
	for _, want := range []string{dx.DecisionActive, dx.DecisionUnknown} {
		_, got, err := a.fetchDelegationStatus(t.Context(), "b", q)
		must(err)
		if got.Decision != want {
			t.Fatalf("got %s, want %s", got.Decision, want)
		}
		q.ID = ids.UUIDv7()
	}
	_, result, err := a.fetchDelegationSnapshot(t.Context(), "b", snap)
	must(err)
	if !result.RuleEnabled || len(result.ActiveCredentials) != 1 || result.ActiveCredentials[0].ID != rec.ID {
		t.Fatal(result)
	}
	must(store.Close())
	reopened, err := ds.OpenStore(dir, path, b.keys.Sign, cfg)
	must(err)
	heads, err := reopened.CopyHeads()
	must(err)
	persisted, err := reopened.SnapshotResponse(t.Context(), snap, time.Now())
	must(err)
	if heads != h || !persisted.RuleEnabled {
		t.Fatal("startup state not persisted")
	}
	must(reopened.Close())
	checkpoint, err := os.ReadFile(path)
	must(err)
	must(os.WriteFile(path, []byte("bad"), 0600))
	fail()
	b.cfg.DelegationStatusEnabled = false
	if got, err := b.loadDelegationStatus(); got != nil || err != nil {
		t.Fatal(got, err)
	}
	b.cfg.DelegationStatusEnabled = true
	must(os.WriteFile(path, checkpoint, 0600))
	reopened, err = ds.OpenStore(dir, path, b.keys.Sign, cfg)
	must(err)
	heads.PolicySeq++
	must(reopened.SetHeads(heads))
	must(reopened.Close())
	fail()
}

func mustMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Log(err)
		return 0
	}
	return fi.Mode().Perm()
}
