package delegationlifecycle

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

type lcFixture struct {
	dir       string
	cfg       *config.Config
	keys      *identity.Keys
	policyKey ed25519.PrivateKey
	policyPub ed25519.PublicKey
	policy    *delegationpolicy.Policy
	roles     []delegationprovisioning.Role
	ruleID    string
}

func lcKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func lcWriteKey(t *testing.T, path string, priv ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newLCFixture provisions a single-rule node whose role is sender, issuer or
// receiver. Normal switches for that role are initially on.
func newLCFixture(t *testing.T, role delegationprovisioning.Role) *lcFixture {
	t.Helper()
	dir := t.TempDir()
	capPub, capPriv := lcKey(t)
	matePub, matePriv := lcKey(t)
	cfg := &config.Config{
		NodeID: "n1", APIAddr: "127.0.0.1:0",
		CoordinatorKey: identity.SignKeyString(capPub), MateKey: identity.SignKeyString(matePub),
		DelegationIssuerRuleID: "rule-one", DelegationStatusRuleID: "rule-one",
		DelegationClockUncertaintyMS: 2000,
	}
	switch role {
	case delegationprovisioning.RoleIssuer:
		cfg.DelegationIssuerEnabled = true
		cfg.DelegationStatusEnabled = true
		cfg.ProtectionEnabled = true
		cfg.DelegationPolicyEnabled = true
	case delegationprovisioning.RoleReceiver:
		cfg.DelegationReceiverEnabled = true
		cfg.DelegationClockEnabled = true
		cfg.ProtectionEnabled = true
		cfg.DelegationPolicyEnabled = true
	case delegationprovisioning.RoleSender:
		cfg.DelegationPolicyEnabled = true
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, "n1")
	if err != nil {
		t.Fatal(err)
	}
	peer := func() string {
		p, _ := lcKey(t)
		return identity.SignKeyString(p)
	}
	nodePub := keys.Public()
	nodes := []roster.Node{
		{ID: "n1", SignKey: nodePub.SignKey, EncKey: nodePub.EncKey, TLSSPKI: nodePub.TLSSPKI, Agents: []string{"agent-a", "dest-n1"}},
		{ID: "peer1", SignKey: peer(), Agents: []string{"agent-b"}},
		{ID: "sender1", SignKey: peer(), Agents: []string{"sender-a"}},
		{ID: "hub1", SignKey: peer()},
	}
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: nodes}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
		t.Fatalf("install roster: %v %v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	callerPub, _ := lcKey(t)
	issuerPub, issuerPriv := lcKey(t)
	statusPub, statusPriv := lcKey(t)
	rule := delegationpolicy.Rule{
		RuleID: "rule-one", Enabled: true, Issuer: "hub1", IssuerKey: identity.SignKeyString(issuerPub),
		SubjectNode: "sender1", SubjectAgent: "sender-a", CallerKey: identity.SignKeyString(callerPub),
		RepresentedAgent: "sender-a", AudienceNode: "peer1", DestinationAgent: "agent-b",
		Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh",
		StatusNode: "hub1", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
	}
	switch role {
	case delegationprovisioning.RoleSender:
		rule.SubjectNode, rule.SubjectAgent, rule.RepresentedAgent = "n1", "agent-a", "agent-a"
	case delegationprovisioning.RoleIssuer:
		rule.Issuer, rule.StatusNode = "n1", "n1"
		lcWriteKey(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), issuerPriv)
		lcWriteKey(t, filepath.Join(dir, "keys", "delegation-status.ed25519"), statusPriv)
	case delegationprovisioning.RoleReceiver:
		rule.AudienceNode, rule.DestinationAgent = "n1", "dest-n1"
	}
	policyPub, policyPriv := lcKey(t)
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(time.Now().Add(-time.Hour)), NotAfter: ids.Format(time.Now().Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub), Rules: []delegationpolicy.Rule{rule},
	}
	rawPolicy, err := delegationpolicy.Sign(policy, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := delegationpolicy.Verify(rawPolicy, policyPub)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	cfg.DelegationDomain = "example.test"
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegationprovisioning.Init(delegationprovisioning.InitOptions{
		DataDir: dir, NodeID: "n1", NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		PolicyRaw: rawPolicy, Policy: verified, ExpectPolicyKID: identity.Fingerprint(policyPub),
		Roles: []delegationprovisioning.Role{role}, Switches: delegationprovisioning.Switches{},
		StatusRuleID: "rule-one", IssuerRuleID: "rule-one",
	}); err != nil {
		t.Fatalf("provision %s: %v", role, err)
	}
	return &lcFixture{dir: dir, cfg: loaded, keys: keys, policyKey: policyPriv,
		policyPub: policyPub, policy: verified, roles: []delegationprovisioning.Role{role}, ruleID: "rule-one"}
}

func (f *lcFixture) opts(reason string) Options {
	return Options{DataDir: f.dir, NodeID: "n1", NodeKey: f.keys.Sign,
		PolicyPublicKey: f.policyPub, Config: f.cfg, Reason: reason, RuleID: f.ruleID}
}

func (f *lcFixture) setContainedSwitches() {
	switch f.roles[0] {
	case delegationprovisioning.RoleReceiver:
		f.cfg.DelegationReceiverEnabled = false
		f.cfg.ProtectionEnabled = true
		f.cfg.DelegationPolicyEnabled = true
		f.cfg.DelegationClockEnabled = true
	case delegationprovisioning.RoleIssuer:
		f.cfg.DelegationIssuerEnabled = false
		f.cfg.DelegationStatusEnabled = false
		f.cfg.ProtectionEnabled = true
		f.cfg.DelegationPolicyEnabled = true
	}
}

func entryKindCount(t *testing.T, f *lcFixture, kind delegationprovisioning.Kind) int {
	t.Helper()
	m, err := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range m.Entries() {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func adminEvents(t *testing.T, f *lcFixture) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func countEvent(recs []delegationadminaudit.Record, kind, reason string) int {
	n := 0
	for _, r := range recs {
		if r.Event.Kind == kind && (reason == "" || r.Event.Reason == reason) {
			n++
		}
	}
	return n
}

func TestEachRoleRetires(t *testing.T) {
	for _, role := range []delegationprovisioning.Role{
		delegationprovisioning.RoleSender, delegationprovisioning.RoleIssuer, delegationprovisioning.RoleReceiver,
	} {
		t.Run(string(role), func(t *testing.T) {
			f := newLCFixture(t, role)
			res, err := Retire(f.opts("retire_role"))
			if err != nil {
				t.Fatalf("retire %s: %v", role, err)
			}
			if res.Mode != "retired" || res.EntryKind != string(delegationprovisioning.KindRetired) {
				t.Fatalf("retire result = %+v", res)
			}
			if entryKindCount(t, f, delegationprovisioning.KindRetired) != 1 {
				t.Fatal("retired entry not appended exactly once")
			}
			m, _ := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
			if m.Mode() != delegationprovisioning.ModeRetired {
				t.Fatalf("mode = %s", m.Mode())
			}
			recs := adminEvents(t, f)
			lifecycle := 0
			for _, r := range recs {
				if r.Event.Kind == "lifecycle_transition" {
					lifecycle++
				}
			}
			if lifecycle != len(m.Entries()) {
				t.Fatalf("lifecycle events = %d entries = %d", lifecycle, len(m.Entries()))
			}
			if pending, err := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); err != nil || len(pending) != 0 {
				t.Fatalf("pending after retire = %d, %v", len(pending), err)
			}
		})
	}
}

func TestRetireIssuerWithDisabledRuleAndAllDisabledHead(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleIssuer)
	prevDigest, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	succ := *f.policy
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Seq = 2
	succ.Prev = prevDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules[0].Enabled = false
	raw, err := delegationpolicy.Sign(&succ, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(f.dir, "state", "delegation-policy"),
		filepath.Join(f.dir, "protected", "delegation-policy.head"),
		f.keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	ps.SetNodeID("n1")
	audit, err := delegationadminaudit.Open(
		filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.keys.Sign)
	if err != nil {
		_ = ps.Close()
		t.Fatal(err)
	}
	_, ierr := ps.InstallAudited(audit, raw, "disable_rule")
	ierr = errors.Join(ierr, audit.Close(), ps.Close())
	if ierr != nil {
		t.Fatalf("install successor policy: %v", ierr)
	}
	res, err := Retire(f.opts("retire_disabled"))
	if err != nil {
		t.Fatalf("retire issuer with disabled rule and all-disabled head: %v", err)
	}
	if res.Mode != "retired" || res.EntryKind != string(delegationprovisioning.KindRetired) {
		t.Fatalf("retire result = %+v", res)
	}
}

func TestRetireDoesNotRequireSynchronizedClock(t *testing.T) {
	restore := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return delegationclock.STAUnsync, 0, nil
	}, true)
	defer restore()
	for _, role := range []delegationprovisioning.Role{
		delegationprovisioning.RoleIssuer, delegationprovisioning.RoleReceiver,
	} {
		t.Run(string(role), func(t *testing.T) {
			f := newLCFixture(t, role)
			if _, err := Retire(f.opts("retire_unsynced")); err != nil {
				t.Fatalf("retire with unsynchronized clock: %v", err)
			}
		})
	}
}

func TestContainReleaseRetire(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleReceiver)
	f.setContainedSwitches()
	res, err := Contain(f.opts("compromise"))
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	if res.Mode != "contained" || res.EntryKind != "containment" {
		t.Fatalf("contain result = %+v", res)
	}
	m, _ := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
	if m.Mode() != delegationprovisioning.ModeContained || m.Last().RuleID != "rule-one" {
		t.Fatalf("manifest after contain: mode=%s last=%+v", m.Mode(), m.Last())
	}
	recs := adminEvents(t, f)
	if countEvent(recs, "integrity_failure", "compromise") != 1 {
		t.Fatalf("containment integrity_failure count wrong: %+v", recs)
	}
	res, err = Release(f.opts("containment_released"))
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if res.Mode != "released" || res.EntryKind != "containment_released" {
		t.Fatalf("release result = %+v", res)
	}
	res, err = Retire(f.opts("retire_after_release"))
	if err != nil {
		t.Fatalf("retire released: %v", err)
	}
	if res.Mode != "retired" || res.EntryKind != "retired" {
		t.Fatalf("retire result = %+v", res)
	}
	m, _ = delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
	if m.Mode() != delegationprovisioning.ModeRetired {
		t.Fatalf("final mode = %s", m.Mode())
	}
	recs = adminEvents(t, f)
	if countEvent(recs, "integrity_failure", "compromise") != 1 {
		t.Fatal("containment integrity event count changed")
	}
	lifecycle := 0
	for _, r := range recs {
		if r.Event.Kind == "lifecycle_transition" {
			lifecycle++
		}
	}
	if lifecycle != len(m.Entries()) {
		t.Fatalf("lifecycle events = %d entries = %d", lifecycle, len(m.Entries()))
	}
	// Further mutations are refused after retirement.
	if _, err := Contain(f.opts("again")); err == nil {
		t.Fatal("contain succeeded in retired mode")
	} else {
		var mr *delegationprovisioning.ModeRefusal
		if !errors.As(err, &mr) || mr.Mode != delegationprovisioning.ModeRetired {
			t.Fatalf("contain in retired = %v", err)
		}
	}
	if _, err := Retire(f.opts("again")); err == nil {
		t.Fatal("second retire succeeded after completed retirement")
	}
}

func TestContainmentWriteAheadCrashBetweenLifecycleAndIntegrityEvents(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleReceiver)
	f.setContainedSwitches()
	crash := errors.New("simulated crash after lifecycle event")
	triggered := false
	restore := delegationprovisioning.InjectFaultAfterLifecycleEvent(func(e delegationprovisioning.Entry) error {
		if e.Kind == delegationprovisioning.KindContainment {
			triggered = true
			return crash
		}
		return nil
	})
	_, err := Contain(f.opts("compromise"))
	restore()
	if !triggered || !errors.Is(err, crash) {
		t.Fatalf("contain crash = %v, triggered=%v; want injected crash", err, triggered)
	}
	if got := entryKindCount(t, f, delegationprovisioning.KindContainment); got != 1 {
		t.Fatalf("containment entries after crash = %d, want 1", got)
	}
	recs := adminEvents(t, f)
	containLifecycle := 0
	for _, r := range recs {
		if r.Event.Kind == "lifecycle_transition" && r.Event.ToState == string(delegationprovisioning.ModeContained) {
			containLifecycle++
		}
	}
	if containLifecycle != 1 {
		t.Fatalf("containment lifecycle events after crash = %d, want 1", containLifecycle)
	}
	if got := countEvent(recs, "integrity_failure", "compromise"); got != 0 {
		t.Fatalf("containment integrity_failure events after crash = %d, want 0", got)
	}
	if pending, perr := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); perr != nil || len(pending) != 1 {
		t.Fatalf("pending records after crash = %d, %v; want 1", len(pending), perr)
	}
	recOpts := delegationrecovery.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: f.keys.Sign, PolicyPublicKey: f.policyPub,
		StatusRuleID: "rule-one", IssuerRuleID: "rule-one",
		Switches: delegationprovisioning.SwitchesFromConfig(f.cfg),
	}
	for i := 0; i < 2; i++ {
		if _, rerr := delegationrecovery.RecoverAdmin(recOpts); rerr != nil {
			t.Fatalf("recovery %d: %v", i+1, rerr)
		}
	}
	recs = adminEvents(t, f)
	containLifecycle = 0
	for _, r := range recs {
		if r.Event.Kind == "lifecycle_transition" && r.Event.ToState == string(delegationprovisioning.ModeContained) {
			containLifecycle++
		}
	}
	if containLifecycle != 1 {
		t.Fatalf("containment lifecycle events after recovery = %d, want 1", containLifecycle)
	}
	if got := countEvent(recs, "integrity_failure", "compromise"); got != 1 {
		t.Fatalf("containment integrity_failure events after recovery = %d, want 1", got)
	}
	if got := entryKindCount(t, f, delegationprovisioning.KindContainment); got != 1 {
		t.Fatalf("containment entries after recovery = %d, want 1", got)
	}
	if pending, perr := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); perr != nil || len(pending) != 0 {
		t.Fatalf("pending records after recovery = %d, %v; want 0", len(pending), perr)
	}
}

func TestContainRefusesNormalSwitchesAndMissingClock(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleReceiver)
	f.cfg.DelegationReceiverEnabled = true // normal switches while containing
	f.cfg.DelegationClockEnabled = true
	f.cfg.ProtectionEnabled = true
	f.cfg.DelegationPolicyEnabled = true
	if _, err := Contain(f.opts("compromise")); err == nil || !strings.Contains(err.Error(), "delegation_receiver_enabled false") {
		t.Fatalf("contain with receiver on = %v", err)
	}
	if entryKindCount(t, f, delegationprovisioning.KindContainment) != 0 {
		t.Fatal("refused contain appended entry")
	}
	f.setContainedSwitches()
	f.cfg.DelegationClockEnabled = false
	if _, err := Contain(f.opts("compromise")); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("contained R without clock = %v", err)
	}
}

func TestHooksRefuseReleaseAndRetire(t *testing.T) {
	// Sender normal retirement refusal via intent/evidence hooks.
	s := newLCFixture(t, delegationprovisioning.RoleSender)
	opts := s.opts("retire")
	opts.Hooks.IntentOutstanding = func(*delegationrecovery.P6Context) (bool, error) { return true, nil }
	if _, err := Retire(opts); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) ||
		!strings.Contains(err.Error(), "intent_unresolved") {
		t.Fatalf("retire with non-final intent = %v, want intent_unresolved", err)
	}
	opts.Hooks.IntentOutstanding = nil
	opts.Hooks.EvidenceReconciliation = func(*delegationrecovery.P6Context) (bool, error) { return true, nil }
	if _, err := Retire(opts); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) {
		t.Fatalf("retire with evidence outstanding = %v", err)
	}
	opts.Hooks.EvidenceReconciliation = func(*delegationrecovery.P6Context) (bool, error) {
		return false, delegationrecovery.ErrIntentUnresolved
	}
	if _, err := Retire(opts); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) {
		t.Fatalf("retire with conflict hook = %v", err)
	}
	if entryKindCount(t, s, delegationprovisioning.KindRetired) != 0 {
		t.Fatal("refused retire appended entry")
	}
	opts = s.opts("retire")
	if _, err := Retire(opts); err != nil {
		t.Fatalf("retire after hooks clear: %v", err)
	}

	// Release refuses outstanding work reported by the E hook.
	r := newLCFixture(t, delegationprovisioning.RoleReceiver)
	r.setContainedSwitches()
	if _, err := Contain(r.opts("compromise")); err != nil {
		t.Fatal(err)
	}
	rel := r.opts("containment_released")
	rel.Hooks.EvidenceReconciliation = func(*delegationrecovery.P6Context) (bool, error) { return true, nil }
	if _, err := Release(rel); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) {
		t.Fatalf("release with outstanding work = %v", err)
	}
	rel.Hooks.EvidenceReconciliation = nil
	if _, err := Release(rel); err != nil {
		t.Fatalf("release after hooks clear: %v", err)
	}
}

func TestEvidenceConflictRefusesReleaseAndRetire(t *testing.T) {
	// E runs first and can move an intent to conflict while reporting no
	// outstanding evidence; release and retirement must still refuse.
	s := newLCFixture(t, delegationprovisioning.RoleSender)
	conflict, resolved := false, false
	var order []string
	opts := s.opts("retire")
	opts.Hooks.EvidenceReconciliation = func(*delegationrecovery.P6Context) (bool, error) {
		order = append(order, "E")
		if !resolved {
			conflict = true
		}
		return false, nil
	}
	opts.Hooks.IntentOutstanding = func(*delegationrecovery.P6Context) (bool, error) {
		order = append(order, "intent")
		return conflict, nil
	}
	if _, err := Retire(opts); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) {
		t.Fatalf("retire after E-created conflict = %v, want intent_unresolved", err)
	}
	if len(order) < 2 || order[0] != "E" || order[1] != "intent" {
		t.Fatalf("retire hook order = %v, want E before intent", order)
	}
	if entryKindCount(t, s, delegationprovisioning.KindRetired) != 0 {
		t.Fatal("refused retire appended an entry")
	}
	conflict, resolved = false, true
	if _, err := Retire(opts); err != nil {
		t.Fatalf("retire after conflict resolved: %v", err)
	}

	r := newLCFixture(t, delegationprovisioning.RoleReceiver)
	r.setContainedSwitches()
	if _, err := Contain(r.opts("compromise")); err != nil {
		t.Fatal(err)
	}
	conflict, resolved = false, false
	order = nil
	rel := r.opts("containment_released")
	rel.Hooks.EvidenceReconciliation = func(*delegationrecovery.P6Context) (bool, error) {
		order = append(order, "E")
		if !resolved {
			conflict = true
		}
		return false, nil
	}
	rel.Hooks.IntentOutstanding = func(*delegationrecovery.P6Context) (bool, error) {
		order = append(order, "intent")
		return conflict, nil
	}
	if _, err := Release(rel); !errors.Is(err, delegationrecovery.ErrIntentUnresolved) {
		t.Fatalf("release after E-created conflict = %v, want intent_unresolved", err)
	}
	if len(order) < 2 || order[0] != "E" || order[1] != "intent" {
		t.Fatalf("release hook order = %v, want E before intent", order)
	}
	if entryKindCount(t, r, delegationprovisioning.KindContainmentReleased) != 0 {
		t.Fatal("refused release appended an entry")
	}
	conflict, resolved = false, true
	if _, err := Release(rel); err != nil {
		t.Fatalf("release after conflict resolved: %v", err)
	}
}

func pendingLifecycleEvent(t *testing.T, f *lcFixture, kind delegationprovisioning.Kind, prevKind delegationprovisioning.Kind) (delegationprovisioning.Entry, *delegationadminaudit.Event) {
	t.Helper()
	m, err := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := delegationprovisioning.PrepareLifecycleEntry(m, delegationprovisioning.Entry{Kind: kind})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationprovisioning.DeterministicLifecycleEvent(prepared, prevKind)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := prepared.Digest()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorLifecycle, Kind: string(kind),
		Sequence: int64(len(m.Entries()) + 1), Prev: prepared.Prev, EntryDigest: digest,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	return prepared, ev
}

func TestCrashBeforeRetiredAppendRerun(t *testing.T) {
	for _, released := range []bool{false, true} {
		name := "normal"
		if released {
			name = "released"
		}
		t.Run(name, func(t *testing.T) {
			f := newLCFixture(t, delegationprovisioning.RoleReceiver)
			if released {
				f.setContainedSwitches()
				if _, err := Contain(f.opts("compromise")); err != nil {
					t.Fatal(err)
				}
				if _, err := Release(f.opts("containment_released")); err != nil {
					t.Fatal(err)
				}
			}
			m, _ := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
			prevKind := m.Last().Kind
			pendingLifecycleEvent(t, f, delegationprovisioning.KindRetired, prevKind)
			if entryKindCount(t, f, delegationprovisioning.KindRetired) != 0 {
				t.Fatal("crash-before helper appended manifest")
			}
			if _, err := Retire(f.opts("retire")); err != nil {
				t.Fatalf("rerun retire after crash before append: %v", err)
			}
			if entryKindCount(t, f, delegationprovisioning.KindRetired) != 1 {
				t.Fatal("retired entry count != 1")
			}
		})
	}
}

func TestCrashAfterManifestPublicationBeforeRetiredEvent(t *testing.T) {
	for _, released := range []bool{false, true} {
		name := "normal"
		if released {
			name = "released"
		}
		t.Run(name, func(t *testing.T) {
			f := newLCFixture(t, delegationprovisioning.RoleReceiver)
			if released {
				f.setContainedSwitches()
				if _, err := Contain(f.opts("compromise")); err != nil {
					t.Fatal(err)
				}
				if _, err := Release(f.opts("containment_released")); err != nil {
					t.Fatal(err)
				}
			}
			m, _ := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
			prevKind := m.Last().Kind
			prepared, ev := pendingLifecycleEvent(t, f, delegationprovisioning.KindRetired, prevKind)
			if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired, EventTime: prepared.EventTime}); err != nil {
				t.Fatal(err)
			}
			// Manifest advanced, event not yet appended.
			if countEvent(adminEvents(t, f), "lifecycle_transition", "") != len(m.Entries())-1 {
				t.Fatal("setup failed: event unexpectedly present")
			}
			res, err := Retire(f.opts("retire"))
			if err != nil {
				t.Fatalf("retire resolves pending retired event: %v", err)
			}
			if res.Mode != "retired" {
				t.Fatalf("result mode = %s", res.Mode)
			}
			if entryKindCount(t, f, delegationprovisioning.KindRetired) != 1 {
				t.Fatal("retire appended a duplicate entry")
			}
			recs := adminEvents(t, f)
			found := false
			for _, r := range recs {
				if r.Event.EventID == ev.EventID {
					found = true
				}
			}
			if !found {
				t.Fatal("pending retired event was not appended")
			}
			if got := countEvent(recs, "lifecycle_transition", ""); got != len(m.Entries()) {
				t.Fatalf("lifecycle events = %d entries = %d", got, len(m.Entries()))
			}
			if pending, err := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); err != nil || len(pending) != 0 {
				t.Fatalf("pending after recovery = %d, %v", len(pending), err)
			}
		})
	}
}

func TestCrashAfterRetiredManifestStartRecoveryAppendsOneEvent(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleSender)
	m, _ := delegationprovisioning.Open(f.dir, "n1", f.keys.Sign)
	prepared, ev := pendingLifecycleEvent(t, f, delegationprovisioning.KindRetired, delegationprovisioning.KindEstablished)
	if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired, EventTime: prepared.EventTime}); err != nil {
		t.Fatal(err)
	}
	recOpts := delegationrecovery.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: f.keys.Sign, PolicyPublicKey: f.policyPub,
		StatusRuleID: "rule-one", IssuerRuleID: "rule-one",
		Switches: delegationprovisioning.SwitchesFromConfig(f.cfg),
	}
	if _, err := delegationrecovery.RecoverAdmin(recOpts); err != nil {
		t.Fatalf("recover retired crash: %v", err)
	}
	recs := adminEvents(t, f)
	found := 0
	for _, r := range recs {
		if r.Event.EventID == ev.EventID || r.Event.Kind == "lifecycle_transition" && r.Event.ToState == "retired" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("retired lifecycle events = %d, want 1", found)
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after start recovery = %d, %v", len(pending), err)
	}
	// A second recovery appends nothing.
	if _, err := delegationrecovery.RecoverAdmin(recOpts); err != nil {
		t.Fatal(err)
	}
	if got := countEvent(adminEvents(t, f), "lifecycle_transition", ""); got != len(m.Entries()) {
		t.Fatalf("lifecycle events after second recovery = %d entries = %d", got, len(m.Entries()))
	}
}

func TestContainResolvesCommittedUnregisteredIssuanceWithoutKeys(t *testing.T) {
	f := newLCFixture(t, delegationprovisioning.RoleIssuer)
	f.setContainedSwitches()
	reqID := ids.UUIDv7()
	credID := ids.UUIDv7()
	digest := "sha256:" + strings.Repeat("ab", 32)
	now := time.Now().UTC()
	issDir := filepath.Join(f.dir, "state", "delegation-issuance")
	issCP := filepath.Join(f.dir, "protected", "delegation-issuance.head")
	iss, err := delegationissuance.OpenStore(issDir, issCP, f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ch := &delegationexchange.IssueChallenge{
		V: delegationexchange.Version, Type: delegationexchange.IssueChallengeType,
		Domain: "example.test", Issuer: "n1", IssuerKID: "sha256:" + strings.Repeat("1a", 16),
		SubjectNode: "sender1", SubjectAgent: "agent-a", CallerKID: "sha256:" + strings.Repeat("1b", 16),
		RuleID: "rule-one", RequestDigest: digest, RequestID: reqID, ActionDigest: digest,
		RosterSeq: 1, RosterDigest: digest, PolicySeq: 1, PolicyDigest: digest,
		ClientNonce: strings.Repeat("ef", 32), Challenge: strings.Repeat("12", 32),
		IssuedAt: ids.Format(now.Add(-time.Second)), NotAfter: ids.Format(now.Add(20 * time.Second)),
	}
	if err := iss.RecordChallenge(ch); err != nil {
		t.Fatal(err)
	}
	if err := iss.ConsumeChallenge(ch.Challenge, reqID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := iss.RecordIssuance(reqID, digest, ch.Challenge, digest, now); err != nil {
		t.Fatal(err)
	}
	if err := iss.Close(); err != nil {
		t.Fatal(err)
	}
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: ids.UUIDv7(), EventTime: ids.Now(),
		ReceiverNode: "n1", ActorKID: f.keys.KeyID(), Kind: "credential_issuance",
		Domain: "example.test", SubjectNode: "sender1", SubjectAgent: "agent-a",
		CredentialID: credID, DetailDigest: digest, Reason: "credential_issuance",
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{Type: delegationwriteahead.LocatorIssuance, RequestID: reqID}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	// Issuer and status keys are gone before containment.
	for _, p := range []string{
		filepath.Join(f.dir, "keys", "delegation-issuer.ed25519"),
		filepath.Join(f.dir, "keys", "delegation-status.ed25519"),
	} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Contain(f.opts("compromise_withdrawal")); err != nil {
		t.Fatalf("contain without issuer/status keys: %v", err)
	}
	recs := adminEvents(t, f)
	if countEvent(recs, "credential_issuance", "") != 1 {
		t.Fatalf("credential_issuance event count = %d", countEvent(recs, "credential_issuance", ""))
	}
	if countEvent(recs, "integrity_failure", "committed_unregistered") != 1 {
		t.Fatal("missing committed_unregistered event")
	}
	if countEvent(recs, "integrity_failure", "compromise_withdrawal") != 1 {
		t.Fatal("missing containment integrity_failure event")
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after contain = %d, %v", len(pending), err)
	}
	statusDir := filepath.Join(f.dir, "state", "delegation-status")
	statusCP := filepath.Join(f.dir, "protected", "delegation-status.head")
	cfg := delegationstatus.Config{Domain: "example.test", Issuer: "n1", RuleID: "rule-one", StatusNode: "n1",
		StatusKID: identity.Fingerprint(mustParseKey(t, f.policy.Rules[0].StatusKey))}
	st, err := delegationstatus.OpenStore(statusDir, statusCP, f.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _, cerr := st.CredentialByRequestID(reqID)
	_ = st.Close()
	if !errors.Is(cerr, delegationstatus.ErrUnknown) {
		t.Fatalf("credential unexpectedly registered: %v", cerr)
	}
}

func mustParseKey(t *testing.T, s string) ed25519.PublicKey {
	t.Helper()
	pub, err := identity.ParseSignKey(s)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
