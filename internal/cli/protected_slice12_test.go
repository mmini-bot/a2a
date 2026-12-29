package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

type issuerRotationFixture struct {
	dir        string
	cfg        *config.Config
	keys       *identity.Keys
	policyPub  ed25519.PublicKey
	policyPriv ed25519.PrivateKey
	policyPath string
	policy     *delegationpolicy.Policy
	oldFP      string
}

func newIssuerRotationFixture(t *testing.T) *issuerRotationFixture {
	t.Helper()
	dir := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "i", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("a2a init: exit %d stderr %q", code, errs)
	}
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	cfg.CoordinatorKey = identity.SignKeyString(capPub)
	cfg.MateKey = identity.SignKeyString(matePub)
	cfg.DelegationDomain = "example.test"
	cfg.DelegationIssuerRuleID = "rule-one"
	cfg.DelegationStatusRuleID = "rule-one"
	peer := func() string { p, _ := signKey(t); return identity.SignKeyString(p) }
	pubKey := keys.Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "i", SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI, Agents: []string{"i-agent"}},
		{ID: "s", SignKey: peer(), Agents: []string{"caller"}},
		{ID: "r", SignKey: peer(), Agents: []string{"worker"}},
	}}, []roster.Signer{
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
	oldIssuerPub, oldIssuerPriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	writePrivKey(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), oldIssuerPriv)
	if err := os.WriteFile(filepath.Join(dir, "keys", "delegation-issuer.ed25519.pub"),
		[]byte(identity.SignKeyString(oldIssuerPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivKey(t, filepath.Join(dir, "keys", "delegation-status.ed25519"), statusPriv)
	callerPub, _ := signKey(t)
	policyPub, policyPriv := signKey(t)
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-one", Enabled: true, Issuer: "i", IssuerKey: identity.SignKeyString(oldIssuerPub),
			SubjectNode: "s", SubjectAgent: "caller", CallerKey: identity.SignKeyString(callerPub),
			RepresentedAgent: "caller", AudienceNode: "r", DestinationAgent: "worker",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60,
			Freshness: "fresh", StatusNode: "i", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
		}},
	}
	rawPolicy, err := delegationpolicy.Sign(policy, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, rawPolicy, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyPath,
		"--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("protected init issuer: %d %s %s", code, out, errs)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	loaded.DelegationPolicyEnabled = true
	loaded.ProtectionEnabled = true
	loaded.DelegationIssuerEnabled = true
	loaded.DelegationStatusEnabled = true
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), loaded, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &issuerRotationFixture{
		dir: dir, cfg: loaded, keys: keys, policyPub: policyPub, policyPriv: policyPriv,
		policyPath: policyPath, policy: policy, oldFP: identity.Fingerprint(oldIssuerPub),
	}
}

func (f *issuerRotationFixture) stageSuccessor(t *testing.T) (string, string) {
	t.Helper()
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", filepath.Join(f.dir, "keys"), "--json")
	if code != ExitOK {
		t.Fatalf("keygen issuer stage: %d %s %s", code, out, errs)
	}
	var kg struct {
		KeyID       string `json:"key_id"`
		SignKey     string `json:"sign_key"`
		PrivatePath string `json:"private_path"`
		PublicPath  string `json:"public_path"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil {
		t.Fatalf("keygen json: %v\n%s", err, out)
	}
	prevDigest, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = prevDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].IssuerKey = kg.SignKey
	raw, err := delegationpolicy.Sign(&succ, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "policy-succ.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", path,
		"--reason", "issuer_rotation", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("install issuer rotation policy: %d %s %s", code, out, errs)
	}
	return kg.SignKey, kg.KeyID
}

func (f *issuerRotationFixture) adminRecords(t *testing.T) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func (f *issuerRotationFixture) assertRotated(t *testing.T, newPubStr, newFP string) {
	t.Helper()
	active, err := identity.LoadEd25519(delegationissuer.IssuerKeyPath(f.dir))
	if err != nil {
		t.Fatalf("active issuer key: %v", err)
	}
	if identity.SignKeyString(active.Public().(ed25519.PublicKey)) != newPubStr {
		t.Fatal("active issuer key is not the successor")
	}
	if _, err := os.Stat(delegationissuer.RetiredKeyPath(f.dir, f.oldFP)); err != nil {
		t.Fatalf("old issuer key was not retired: %v", err)
	}
	if _, err := os.Stat(delegationissuer.IssuerNextKeyPath(f.dir)); !os.IsNotExist(err) {
		t.Fatalf(".next private key survived: %v", err)
	}
	if _, err := os.Stat(delegationissuer.IssuerNextPubPath(f.dir)); !os.IsNotExist(err) {
		t.Fatalf(".next public key survived: %v", err)
	}
	pubRaw, err := os.ReadFile(delegationissuer.IssuerPubPath(f.dir))
	if err != nil || strings.TrimSpace(string(pubRaw)) != newPubStr {
		t.Fatalf("active issuer public key = %q (%v), want %q", pubRaw, err, newPubStr)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after activation = %d, %v", len(pending), err)
	}
	detail, err := delegationissuer.RotationDetailDigest(f.oldFP, newFP)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range f.adminRecords(t) {
		if r.Event.Kind == "key_rotation" {
			n++
			if r.Event.SubjectNode != "i" || r.Event.SubjectAgent != "" || r.Event.DetailDigest != detail {
				t.Fatalf("issuer key_rotation event = %+v", r.Event)
			}
		}
	}
	if n != 1 {
		t.Fatalf("key_rotation events = %d, want 1", n)
	}
}

func TestProtectedIssuerRotationActivateAndIdempotence(t *testing.T) {
	f := newIssuerRotationFixture(t)
	oldPrivBefore, err := os.ReadFile(delegationissuer.IssuerKeyPath(f.dir))
	if err != nil {
		t.Fatal(err)
	}
	newPubStr, _ := f.stageSuccessor(t)
	newPub, err := identity.ParseSignKey(newPubStr)
	if err != nil {
		t.Fatal(err)
	}
	newFP := identity.Fingerprint(newPub)
	// Before the successor policy is installed, activation refuses and leaves
	// the old active key and audit history untouched.
	f2 := newIssuerRotationFixture(t)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", filepath.Join(f2.dir, "keys"), "--json")
	if code != ExitOK {
		t.Fatalf("stage before install: %d %s %s", code, out, errs)
	}
	before := len(f2.adminRecords(t))
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f2.dir, "--json")
	if code == ExitOK || !strings.Contains(out+errs, "installed policy") {
		t.Fatalf("activate before policy install: %d %s %s", code, out, errs)
	}
	if len(f2.adminRecords(t)) != before {
		t.Fatal("refused activation appended an audit event")
	}
	if _, err := os.Stat(delegationissuer.IssuerNextKeyPath(f2.dir)); err != nil {
		t.Fatalf("refused activation removed staged key: %v", err)
	}
	// Active key still the old key before activation.
	oldAfter, err := os.ReadFile(delegationissuer.IssuerKeyPath(f.dir))
	if err != nil || string(oldAfter) != string(oldPrivBefore) {
		t.Fatalf("active issuer key changed before activation: %v", err)
	}
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("issuer activate: %d %s %s", code, out, errs)
	}
	var res struct {
		FromFingerprint string `json:"from_fingerprint"`
		ToFingerprint   string `json:"to_fingerprint"`
		EventID         string `json:"event_id"`
		Resumed         bool   `json:"resumed"`
		AlreadyActive   bool   `json:"already_active"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("activate json: %v\n%s", err, out)
	}
	if res.FromFingerprint != f.oldFP || res.ToFingerprint != newFP || res.EventID == "" || res.Resumed {
		t.Fatalf("activate result = %+v", res)
	}
	f.assertRotated(t, newPubStr, newFP)
	// Idempotent rerun: success, one unchanged event, same keys.
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("idempotent issuer activate: %d %s %s", code, out, errs)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Resumed || !res.AlreadyActive || res.ToFingerprint != newFP {
		t.Fatalf("idempotent activate result = %s (%v)", out, err)
	}
	f.assertRotated(t, newPubStr, newFP)
}

func TestProtectedIssuerRotationCrashEachStepResumes(t *testing.T) {
	steps := []struct {
		name string
		set  func(error) func()
	}{
		{"after pending write", func(crash error) func() {
			return delegationissuer.InjectFaultAfterPendingWrite(func() error { return crash })
		}},
		{"after event append", func(crash error) func() {
			return delegationissuer.InjectFaultAfterEventAppend(func() error { return crash })
		}},
		{"after retire old", func(crash error) func() {
			return delegationissuer.InjectFaultAfterRetireOld(func() error { return crash })
		}},
		{"after stage rename", func(crash error) func() {
			return delegationissuer.InjectFaultAfterStageRename(func() error { return crash })
		}},
		{"before pending removal", func(crash error) func() {
			return delegationissuer.InjectFaultBeforePendingRemoval(func() error { return crash })
		}},
	}
	for _, tc := range steps {
		t.Run(tc.name+" rerun", func(t *testing.T) {
			f := newIssuerRotationFixture(t)
			newPubStr, _ := f.stageSuccessor(t)
			newPub, _ := identity.ParseSignKey(newPubStr)
			newFP := identity.Fingerprint(newPub)
			crash := errors.New("injected crash")
			restore := tc.set(crash)
			code, _, errs := runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("activation crash: code %d stderr %q", code, errs)
			}
			code, out, errs := runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("activation rerun: %d %s %s", code, out, errs)
			}
			f.assertRotated(t, newPubStr, newFP)
		})
		t.Run(tc.name+" recover admin", func(t *testing.T) {
			f := newIssuerRotationFixture(t)
			newPubStr, _ := f.stageSuccessor(t)
			newPub, _ := identity.ParseSignKey(newPubStr)
			newFP := identity.Fingerprint(newPub)
			crash := errors.New("injected crash")
			restore := tc.set(crash)
			code, _, errs := runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("activation crash: code %d stderr %q", code, errs)
			}
			code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			switch tc.name {
			case "after pending write":
				if code != ExitOK {
					t.Fatalf("recover after pending write: %d %s %s", code, out, errs)
				}
				pending, perr := delegationwriteahead.ReadAll(f.dir, f.keys.Sign)
				if perr != nil || len(pending) != 0 {
					t.Fatalf("pending after absent-mutation recovery = %d, %v", len(pending), perr)
				}
				active, aerr := identity.LoadEd25519(delegationissuer.IssuerKeyPath(f.dir))
				if aerr != nil || identity.Fingerprint(active.Public().(ed25519.PublicKey)) != f.oldFP {
					t.Fatalf("old active key changed by absent-mutation recovery: %v", aerr)
				}
				code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
				if code != ExitOK {
					t.Fatalf("activate after recovery: %d %s %s", code, out, errs)
				}
			case "after event append", "after retire old":
				if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") ||
					!strings.Contains(out+errs, "a2a protected issuer activate --reason rotate") {
					t.Fatalf("recover partial %s: %d %s %s", tc.name, code, out, errs)
				}
				code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
				if code != ExitOK {
					t.Fatalf("activate after partial recovery: %d %s %s", code, out, errs)
				}
			default:
				if code != ExitOK {
					t.Fatalf("recover %s: %d %s %s", tc.name, code, out, errs)
				}
				code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
				if code != ExitOK {
					t.Fatalf("idempotent activate after recovery: %d %s %s", code, out, errs)
				}
			}
			f.assertRotated(t, newPubStr, newFP)
		})
	}
}

func TestProtectedIssuerNextPrivateNeverLoadedBeforeActivation(t *testing.T) {
	f := newIssuerRotationFixture(t)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", filepath.Join(f.dir, "keys"), "--json")
	if code != ExitOK {
		t.Fatalf("keygen: %d %s %s", code, out, errs)
	}
	var kg struct {
		SignKey     string `json:"sign_key"`
		PrivatePath string `json:"private_path"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil {
		t.Fatal(err)
	}
	nextPrivBefore, err := os.ReadFile(kg.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kg.PrivatePath, []byte("not a private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevDigest, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = prevDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].IssuerKey = kg.SignKey
	raw, err := delegationpolicy.Sign(&succ, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "policy-succ.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Policy installation and offline recovery only inspect .next.pub; a
	// malformed .next.ed25519 is never parsed into a signer before activation.
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", path,
		"--reason", "issuer_rotation", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("policy install with malformed .next private: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover with malformed .next private: %d %s %s", code, out, errs)
	}
	oldBefore, _ := os.ReadFile(delegationissuer.IssuerKeyPath(f.dir))
	code, _, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatal("activation accepted a malformed .next private key")
	}
	oldAfter, _ := os.ReadFile(delegationissuer.IssuerKeyPath(f.dir))
	if string(oldBefore) != string(oldAfter) {
		t.Fatal("failed activation changed the old active key")
	}
	if _, err := os.Stat(delegationissuer.RetiredKeyPath(f.dir, f.oldFP)); !os.IsNotExist(err) {
		t.Fatal("failed activation retired the old key")
	}
	if err := os.WriteFile(kg.PrivatePath, nextPrivBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("activate with restored staged key: %d %s %s", code, out, errs)
	}
	newPub, _ := identity.ParseSignKey(kg.SignKey)
	f.assertRotated(t, kg.SignKey, identity.Fingerprint(newPub))
}

type threeNodeCLIFixture struct {
	dirs         map[string]string
	keys         map[string]*identity.Keys
	cfgs         map[string]*config.Config
	policyPriv   ed25519.PrivateKey
	policyPub    ed25519.PublicKey
	policy       *delegationpolicy.Policy
	policyDigest string
	policyPath   string
	issuerPriv   ed25519.PrivateKey
	issuerPub    ed25519.PublicKey
	statusPriv   ed25519.PrivateKey
	statusPub    ed25519.PublicKey
	rosterSeq    uint64
	rosterDigest string
	credNotAfter map[string]string
	backup       map[string]string
}

func newThreeNodeCLIFixture(t *testing.T) *threeNodeCLIFixture {
	t.Helper()
	dirs := map[string]string{"s": t.TempDir(), "i": t.TempDir(), "r": t.TempDir()}
	keys := map[string]*identity.Keys{}
	cfgs := map[string]*config.Config{}
	for _, id := range []string{"s", "i", "r"} {
		code, _, errs := runCLI(t, "init", "--data-dir", dirs[id], "--node", id, "--api", freeAPIAddr(t))
		if code != ExitOK {
			t.Fatalf("init %s: %d %s", id, code, errs)
		}
		k, err := identity.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		c, err := config.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		keys[id], cfgs[id] = k, c
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	for _, id := range []string{"s", "i", "r"} {
		c := cfgs[id]
		c.CoordinatorKey = identity.SignKeyString(capPub)
		c.MateKey = identity.SignKeyString(matePub)
		c.DelegationDomain = "example.test"
		c.DelegationIssuerRuleID = "rule-one"
		c.DelegationStatusRuleID = "rule-one"
		c.DelegationClockUncertaintyMS = 2000
	}
	sPub, iPub, rPub := keys["s"].Public(), keys["i"].Public(), keys["r"].Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "s", SignKey: sPub.SignKey, EncKey: sPub.EncKey, TLSSPKI: sPub.TLSSPKI, Agents: []string{"caller"}},
		{ID: "i", SignKey: iPub.SignKey, EncKey: iPub.EncKey, TLSSPKI: iPub.TLSSPKI},
		{ID: "r", SignKey: rPub.SignKey, EncKey: rPub.EncKey, TLSSPKI: rPub.TLSSPKI, Agents: []string{"worker"}},
	}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s", "i", "r"} {
		c := cfgs[id]
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), c, 0o600); err != nil {
			t.Fatal(err)
		}
		kr, err := c.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(dirs[id], kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
			t.Fatalf("install roster on %s: %v %v", id, ok, err)
		}
	}
	rosterNow, _ := func() (*roster.Roster, []byte) {
		kr, _ := cfgs["s"].Keyring()
		rs, _ := roster.OpenStoreReadOnly(dirs["s"], kr)
		return rs.Current()
	}()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519"), issuerPriv)
	if err := os.WriteFile(filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519.pub"),
		[]byte(identity.SignKeyString(issuerPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-status.ed25519"), statusPriv)
	callerPub, _ := signKey(t)
	policyPub, policyPriv := signKey(t)
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(rosterNow.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-one", Enabled: true, Issuer: "i", IssuerKey: identity.SignKeyString(issuerPub),
			SubjectNode: "s", SubjectAgent: "caller", CallerKey: identity.SignKeyString(callerPub),
			RepresentedAgent: "caller", AudienceNode: "r", DestinationAgent: "worker",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60,
			Freshness: "fresh", StatusNode: "i", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
		}},
	}
	rawPolicy, err := delegationpolicy.Sign(policy, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyPath, rawPolicy, 0o600); err != nil {
		t.Fatal(err)
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s", "i", "r"} {
		cfgs[id].DelegationPolicyKey = identity.SignKeyString(policyPub)
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	backups := map[string]string{}
	for _, id := range []string{"s", "i", "r"} {
		bdir := t.TempDir()
		copyTree(t, dirs[id], bdir)
		backups[id] = bdir
	}
	roles := map[string]string{"s": "sender", "i": "issuer", "r": "receiver"}
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs := runCLI(t, "protected", "init", "--roles", roles[id],
			"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyPath,
			"--data-dir", dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("init protected %s: %d %s %s", id, code, out, errs)
		}
	}
	// Set normal deployment switches after provisioning.
	cfgs["s"].DelegationPolicyEnabled = true
	cfgs["i"].DelegationPolicyEnabled = true
	cfgs["i"].ProtectionEnabled = true
	cfgs["i"].DelegationIssuerEnabled = true
	cfgs["i"].DelegationStatusEnabled = true
	cfgs["r"].DelegationPolicyEnabled = true
	cfgs["r"].ProtectionEnabled = true
	cfgs["r"].DelegationReceiverEnabled = true
	cfgs["r"].DelegationClockEnabled = true
	for _, id := range []string{"s", "i", "r"} {
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, lerr := config.Load(dirs[id])
		if lerr != nil {
			t.Fatal(lerr)
		}
		cfgs[id] = loaded
	}
	return &threeNodeCLIFixture{dirs: dirs, keys: keys, cfgs: cfgs,
		policyPriv: policyPriv, policyPub: policyPub, policy: policy, policyDigest: policyDigest,
		policyPath: policyPath, issuerPriv: issuerPriv, issuerPub: issuerPub,
		statusPriv: statusPriv, statusPub: statusPub, rosterSeq: rosterNow.Seq, rosterDigest: rosterDigest,
		credNotAfter: map[string]string{}, backup: backups}
}

func (f *threeNodeCLIFixture) rewriteConfig(t *testing.T, id string, mutate func(*config.Config)) {
	t.Helper()
	c := *f.cfgs[id]
	mutate(&c)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dirs[id], "config.json"), &c, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(f.dirs[id])
	if err != nil {
		t.Fatal(err)
	}
	f.cfgs[id] = loaded
}

func (f *threeNodeCLIFixture) createAdmissionUnresolved(t *testing.T, rid string) (msgID, credID, credDigest string) {
	t.Helper()
	now := time.Now().UTC()
	credEnd := now.Add(-2*time.Hour + 60*time.Second)
	credNotAfter := ids.Format(credEnd)
	f.credNotAfter[rid] = credNotAfter
	chNA := now.Add(-time.Hour)
	deadline := now.Add(time.Hour)
	callerPub, _ := signKey(t)
	actionDigest := "sha256:" + strings.Repeat("ab", 32)
	cred := &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: "i",
		IssuerKID: identity.Fingerprint(f.issuerPub), Domain: "example.test", RuleID: "rule-one",
		RosterSeq: uint64(f.rosterSeq), RosterDigest: f.rosterDigest,
		PolicySeq: 1, PolicyDigest: f.policyDigest,
		SubjectNode: "s", SubjectAgent: "caller", CallerKID: identity.Fingerprint(callerPub),
		RepresentedAgent: "caller", AudienceNode: "r", DestinationNode: "r", DestinationAgent: "worker",
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text",
		RequestID: rid, ActionDigest: actionDigest, SingleUse: true,
		IssuedAt: ids.Format(now.Add(-2 * time.Hour)), NotBefore: ids.Format(now.Add(-2 * time.Hour)),
		NotAfter: credNotAfter,
	}
	credRaw, err := credential.SignV2(cred, f.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	credDigest = delegationattestation.ReceiptDigest(credRaw)
	rid = rid
	b := delegationintents.Bindings{
		RequestID: rid, ActionDigest: actionDigest, Domain: "example.test", RuleID: "rule-one", Issuer: "i",
		SubjectNode: "s", SubjectAgent: "caller", RepresentedAgent: "caller",
		AudienceNode: "r", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text",
		Peer: "r", FromAgent: "caller", ToAgent: "worker",
		LogicalDigest: "sha256:" + strings.Repeat("cd", 32), MaxLifetimeSeconds: 60,
	}
	msgID = ids.UUIDv7()
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dirs["s"], NodeID: "s", NodeKey: f.keys["s"].Sign, Policy: f.policy,
		Now: func() (time.Time, error) { return now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartNew(b, msgID, deadline); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.RecordRequested(rid, 1, "challenge", "sha256:"+strings.Repeat("ef", 32), chNA, "sha256:"+strings.Repeat("12", 32)); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.RecordQueued(rid, 1, cred.ID, credDigest, credEnd); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(f.dirs["s"])
	if err != nil {
		t.Fatal(err)
	}
	row := &store.OutRecord{
		MsgID: msgID, Peer: "r", Kind: envelope.KindProtected, IsReceipt: false,
		FromAgent: "caller", ToAgent: "worker", IdempotencyKey: rid,
		CreatedAt: ids.Format(now.Add(-time.Hour)), Deadline: deadline,
		State: envelope.Expired,
		Protected: &store.ProtectedBinding{
			Domain: "example.test", RuleID: "rule-one", Issuer: "i", SubjectAgent: "caller",
			Operation: "send.text", MessageKind: "msg.text", ActionDigest: actionDigest,
			CredentialID: cred.ID, CredentialDigest: credDigest, CredentialRaw: credRaw,
			CredentialExpiry: credEnd, PolicySeq: 1, PolicyDigest: f.policyDigest,
		},
	}
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	mgr, err = delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dirs["s"], NodeID: "s", NodeKey: f.keys["s"].Sign, Policy: f.policy,
		Now: func() (time.Time, error) { return now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Reconcile(); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	it, err := mgr.LookupByRequestID(rid)
	if err != nil || it == nil || it.State != delegationintents.StateAdmissionUnresolved {
		_ = mgr.Close()
		t.Fatalf("intent after reconcile = %+v, %v", it, err)
	}
	_ = mgr.Close()
	return msgID, cred.ID, credDigest
}

func (f *threeNodeCLIFixture) createIssuanceUnknown(t *testing.T, rid string) {
	t.Helper()
	now := time.Now().UTC()
	callerPub, _ := signKey(t)
	b := delegationintents.Bindings{
		RequestID: rid, ActionDigest: "sha256:" + strings.Repeat("ab", 32), Domain: "example.test", RuleID: "rule-one", Issuer: "i",
		SubjectNode: "s", SubjectAgent: "caller", RepresentedAgent: "caller",
		AudienceNode: "r", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text",
		Peer: "r", FromAgent: "caller", ToAgent: "worker",
		LogicalDigest: "sha256:" + strings.Repeat("cd", 32), PayloadHash: "sha256:" + strings.Repeat("ee", 32), MaxLifetimeSeconds: 60,
	}
	_ = callerPub
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dirs["s"], NodeID: "s", NodeKey: f.keys["s"].Sign, Policy: f.policy,
		Now: func() (time.Time, error) { return now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if _, err := mgr.StartNew(b, ids.UUIDv7(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RecordRequested(rid, 1, "challenge", "sha256:"+strings.Repeat("ef", 32), now.Add(-2*time.Hour), "sha256:"+strings.Repeat("12", 32)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RecordIssuanceUnknown(rid, 1, "crash after requested"); err != nil {
		t.Fatal(err)
	}
}

func (f *threeNodeCLIFixture) signNotAdmitted(t *testing.T, rid, msgID, credID, credDigest, requestDigest, actionDigest string) []byte {
	t.Helper()
	now := time.Now().UTC()
	headDigest := "sha256:" + strings.Repeat("aa", 32)
	att := &delegationattestation.Attestation{
		V: delegationattestation.Version, Type: delegationattestation.AttestationType,
		Domain: "example.test", SubjectNode: "s", AudienceNode: "r",
		RequestID: rid, MsgID: msgID, RuleID: "rule-one", ActionDigest: actionDigest,
		RequestDigest: requestDigest, CredentialID: credID, CredentialIssuer: "i",
		CredentialDigest: credDigest, CredentialNotAfter: f.credNotAfter[rid],
		Result: "not_admitted", EvidenceJournal: "fence", EvidenceSeq: 1,
		DifferingFields: []string{},
		Heads: delegationattestation.Heads{
			Admission: delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
			Fence:     delegationattestation.Head{Seq: 1, Digest: headDigest},
		},
		PolicySeq: 1, PolicyDigest: f.policyDigest, ReceiptDigest: "",
		AttestedAt: ids.Format(now.Add(5 * time.Millisecond)), UncertaintyMS: 10,
	}
	u := *att
	u.Sig = ""
	body, err := jcs.Marshal(&u)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(f.keys["r"].Sign, append([]byte(delegationattestation.AttestationDomain+"\n"), body...))
	att.Sig = base64.StdEncoding.EncodeToString(sig)
	raw, err := jcs.Marshal(att)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestContainmentQualificationWithUnresolvedIntentsAndRetire(t *testing.T) {
	f := newThreeNodeCLIFixture(t)
	ridA, ridB, ridC := ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
	msgA, credA, credDigA := f.createAdmissionUnresolved(t, ridA)
	msgB, credB, credDigB := f.createAdmissionUnresolved(t, ridB)
	f.createIssuanceUnknown(t, ridC)
	actionA := "sha256:" + strings.Repeat("ab", 32)
	// Attestation request is allowed in normal mode.
	reqA := filepath.Join(f.dirs["s"], "reqA.json")
	code, out, errs := runCLI(t, "send", "--attest-request", ridA, "--out", reqA,
		"--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("normal attest-request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		RequestDigest string `json:"request_digest"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil || reqRes.RequestDigest == "" {
		t.Fatalf("attest-request json = %s (%v)", out, err)
	}
	// Edit switches to contained rules: R receiver off, I issuer/status off.
	f.rewriteConfig(t, "r", func(c *config.Config) { c.DelegationReceiverEnabled = false })
	f.rewriteConfig(t, "i", func(c *config.Config) {
		c.DelegationIssuerEnabled = false
		c.DelegationStatusEnabled = false
	})
	for _, id := range []string{"r", "i", "s"} {
		code, out, errs = runCLI(t, "protected", "contain", "--rule", "rule-one",
			"--reason", "compromise", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("contain %s: %d %s %s", id, code, out, errs)
		}
	}
	// Attestation request is also allowed in contained mode.
	reqB := filepath.Join(f.dirs["s"], "reqB.json")
	code, out, errs = runCLI(t, "send", "--attest-request", ridB, "--out", reqB,
		"--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("contained attest-request: %d %s %s", code, out, errs)
	}
	var reqResB struct {
		RequestDigest string `json:"request_digest"`
	}
	if err := json.Unmarshal([]byte(out), &reqResB); err != nil || reqResB.RequestDigest == "" {
		t.Fatalf("contained attest-request json = %s (%v)", out, err)
	}
	// Release is refused while unresolved intents remain.
	releaseRefused := func(wantState string) {
		t.Helper()
		code, out, errs := runCLI(t, "protected", "contain", "--release", "--reason", "released",
			"--data-dir", f.dirs["s"], "--json")
		if code == ExitOK || !strings.Contains(out+errs, "intent_unresolved") {
			t.Fatalf("release with %s: code %d out %q err %q", wantState, code, out, errs)
		}
	}
	releaseRefused("all intents unresolved")
	// Resolve the normal-mode admission_unresolved intent in contained mode.
	attA := f.signNotAdmitted(t, ridA, msgA, credA, credDigA, reqRes.RequestDigest, actionA)
	attAPath := filepath.Join(f.dirs["s"], "attA.json")
	if err := os.WriteFile(attAPath, attA, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "send", "--resolve", ridA, "--attestation", attAPath,
		"--reason", "reviewed", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK || !strings.Contains(out, `"state": "resolved_not_admitted"`) {
		t.Fatalf("resolve A in contained: %d %s %s", code, out, errs)
	}
	releaseRefused("contained admission_unresolved and issuance_outcome_unknown")
	attB := f.signNotAdmitted(t, ridB, msgB, credB, credDigB, reqResB.RequestDigest, actionA)
	attBPath := filepath.Join(f.dirs["s"], "attB.json")
	if err := os.WriteFile(attBPath, attB, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "send", "--resolve", ridB, "--attestation", attBPath,
		"--reason", "reviewed", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK || !strings.Contains(out, `"state": "resolved_not_admitted"`) {
		t.Fatalf("resolve B in contained: %d %s %s", code, out, errs)
	}
	releaseRefused("issuance_outcome_unknown")
	// issuance_outcome_unknown is abandoned after its window in contained mode.
	code, out, errs = runCLI(t, "send", "--abandon", ridC, "--reason", "abandoned",
		"--data-dir", f.dirs["s"], "--json")
	if code != ExitOK || !strings.Contains(out, `"state": "abandoned"`) {
		t.Fatalf("abandon C in contained: %d %s %s", code, out, errs)
	}
	// Install a successor disabling the contained rule on every node, still
	// without approvals (issuer rotation/containment successor coverage).
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = f.policyDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].Enabled = false
	rawSucc, err := delegationpolicy.Sign(&succ, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	succPath := filepath.Join(t.TempDir(), "policy-disable.json")
	if err := os.WriteFile(succPath, rawSucc, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"r", "i", "s"} {
		code, out, errs = runCLI(t, "protected", "policy", "install", "--in", succPath,
			"--reason", "disable_contained", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("contained policy install %s: %d %s %s", id, code, out, errs)
		}
	}
	// Now release runs E and succeeds on every node.
	for _, id := range []string{"r", "i", "s"} {
		code, out, errs = runCLI(t, "protected", "contain", "--release",
			"--reason", "released", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("release %s: %d %s %s", id, code, out, errs)
		}
	}
	// Retire follows section 9.3 on every node; then clear switches in one
	// edit and the nodes start ordinary.
	for _, id := range []string{"r", "i", "s"} {
		code, out, errs = runCLI(t, "protected", "retire", "--reason", "retire_role",
			"--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("retire %s: %d %s %s", id, code, out, errs)
		}
		f.rewriteConfig(t, id, func(c *config.Config) {
			c.DelegationPolicyEnabled = false
			c.ProtectionEnabled = false
			c.DelegationIssuerEnabled = false
			c.DelegationStatusEnabled = false
			c.DelegationReceiverEnabled = false
			c.DelegationClockEnabled = false
		})
		keys, err := identity.Load(f.dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		m, err := delegationprovisioning.Open(f.dirs[id], id, keys.Sign)
		if err != nil || m == nil || m.Mode() != delegationprovisioning.ModeRetired {
			t.Fatalf("manifest after retire %s = %v, %v", id, m, err)
		}
	}
}

func TestCLIStatusRuleEmergencyStopAndClear(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	f := newThreeNodeCLIFixture(t)
	startReadinessDaemon(t, f.dirs["i"])
	code, out, errs := runCLI(t, "status", "rule", "--enabled=false", "--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("status rule disable: %d %s %s", code, out, errs)
	}
	var res struct {
		Enabled            bool  `json:"enabled"`
		RevocationSequence int64 `json:"revocation_sequence"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Enabled {
		t.Fatalf("status rule disable result = %s (%v)", out, err)
	}
	code, out, errs = runCLI(t, "status", "rule", "--enabled=true", "--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("status rule enable: %d %s %s", code, out, errs)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Enabled {
		t.Fatalf("status rule enable result = %s (%v)", out, err)
	}
	if code, _, _ := runCLI(t, "status", "rule", "--data-dir", f.dirs["i"]); code != ExitUsage {
		t.Fatalf("status rule without --enabled exit = %d, want usage", code)
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(dst, rel)
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(target, raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestProtectedIssuerRotationThreeNodes(t *testing.T) {
	f := newThreeNodeCLIFixture(t)
	oldActive, err := os.ReadFile(delegationissuer.IssuerKeyPath(f.dirs["i"]))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", filepath.Join(f.dirs["i"], "keys"), "--json")
	if code != ExitOK {
		t.Fatalf("stage issuer key: %d %s %s", code, out, errs)
	}
	var kg struct {
		SignKey string `json:"sign_key"`
		KeyID   string `json:"key_id"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil {
		t.Fatal(err)
	}
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = f.policyDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].IssuerKey = kg.SignKey
	rawSucc, err := delegationpolicy.Sign(&succ, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	succPath := filepath.Join(t.TempDir(), "policy-issuer-rot.json")
	if err := os.WriteFile(succPath, rawSucc, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"i", "s", "r"} {
		code, out, errs = runCLI(t, "protected", "policy", "install", "--in", succPath,
			"--reason", "issuer_rotation", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("install issuer rotation on %s: %d %s %s", id, code, out, errs)
		}
	}
	// The old key remains active on I until activation; .next private is not
	// loaded by policy installation.
	stillActive, err := os.ReadFile(delegationissuer.IssuerKeyPath(f.dirs["i"]))
	if err != nil || string(stillActive) != string(oldActive) {
		t.Fatalf("old active issuer key changed before activation: %v", err)
	}
	code, out, errs = runCLI(t, "protected", "issuer", "activate", "--reason", "issuer_rotation",
		"--data-dir", f.dirs["i"], "--json")
	if code != ExitOK {
		t.Fatalf("issuer activate: %d %s %s", code, out, errs)
	}
	active, err := identity.LoadEd25519(delegationissuer.IssuerKeyPath(f.dirs["i"]))
	if err != nil || identity.SignKeyString(active.Public().(ed25519.PublicKey)) != kg.SignKey {
		t.Fatalf("active issuer key after activation = %v, want %s", err, kg.SignKey)
	}
	if _, err := os.Stat(delegationissuer.IssuerNextKeyPath(f.dirs["i"])); !os.IsNotExist(err) {
		t.Fatal(".next private key survived activation")
	}
	for _, id := range []string{"i", "s", "r"} {
		code, out, errs = runCLI(t, "protected", "check", "--offline", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("offline check after issuer rotation on %s: %d %s %s", id, code, out, errs)
		}
	}
}

func TestFullRollbackRestoresOrdinaryNodesWithoutProtectedArtifacts(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	f := newThreeNodeCLIFixture(t)
	for _, id := range []string{"s", "i", "r"} {
		if err := os.RemoveAll(f.dirs[id]); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(f.dirs[id], 0o700); err != nil {
			t.Fatal(err)
		}
		copyTree(t, f.backup[id], f.dirs[id])
		for _, pat := range []string{"delegation-issuer*", "delegation-status*"} {
			matches, _ := filepath.Glob(filepath.Join(f.dirs[id], "keys", pat))
			for _, m := range matches {
				if err := os.Remove(m); err != nil {
					t.Fatal(err)
				}
			}
		}
		cl, err := config.Load(f.dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		if cl.DelegationPolicyEnabled || cl.ProtectionEnabled || cl.DelegationIssuerEnabled ||
			cl.DelegationStatusEnabled || cl.DelegationReceiverEnabled || cl.DelegationClockEnabled {
			t.Fatalf("restored config on %s still has delegation switches enabled", id)
		}
		startReadinessDaemon(t, f.dirs[id])
		for path := range cliSnapshot(t, f.dirs[id]) {
			if strings.HasPrefix(path, "protected/") || path == "protected" ||
				strings.HasPrefix(path, "state/protection") ||
				strings.HasPrefix(path, "state/delegation-") ||
				strings.HasPrefix(path, "keys/delegation-") ||
				strings.HasPrefix(path, "staging/") {
				t.Fatalf("rolled-back node %s created protected artifact %s", id, path)
			}
		}
		code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("rolled-back live check %s: %d %s %s", id, code, out, errs)
		}
		var rep struct {
			Mode  string `json:"mode"`
			Ready bool   `json:"ready"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != "unprovisioned" || !rep.Ready {
			t.Fatalf("rolled-back readiness %s = %s (%v)", id, out, err)
		}
	}
}

type callerThreeNodeFixture struct {
	*threeNodeCLIFixture
	oldCallerKey  string
	oldCallerFP   string
	approvalPath  string
	rosterPath    string
	trustPath     string
	approvalsDir  string
	policyKeyPath string
	policyFile    string
}

func newCallerThreeNodeFixture(t *testing.T) *callerThreeNodeFixture {
	t.Helper()
	dirs := map[string]string{"s": t.TempDir(), "i": t.TempDir(), "r": t.TempDir()}
	keys := map[string]*identity.Keys{}
	cfgs := map[string]*config.Config{}
	for _, id := range []string{"s", "i", "r"} {
		code, _, errs := runCLI(t, "init", "--data-dir", dirs[id], "--node", id, "--api", freeAPIAddr(t))
		if code != ExitOK {
			t.Fatalf("init %s: %d %s", id, code, errs)
		}
		k, err := identity.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		c, err := config.Load(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		keys[id], cfgs[id] = k, c
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	for _, id := range []string{"s", "i", "r"} {
		c := cfgs[id]
		c.CoordinatorKey = identity.SignKeyString(capPub)
		c.MateKey = identity.SignKeyString(matePub)
		c.DelegationDomain = "example.test"
		c.DelegationIssuerRuleID = "rule-one"
		c.DelegationStatusRuleID = "rule-one"
		c.DelegationClockUncertaintyMS = 2000
	}
	sPub, iPub, rPub := keys["s"].Public(), keys["i"].Public(), keys["r"].Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "s", SignKey: sPub.SignKey, EncKey: sPub.EncKey, TLSSPKI: sPub.TLSSPKI, Agents: []string{"caller"}},
		{ID: "i", SignKey: iPub.SignKey, EncKey: iPub.EncKey, TLSSPKI: iPub.TLSSPKI},
		{ID: "r", SignKey: rPub.SignKey, EncKey: rPub.EncKey, TLSSPKI: rPub.TLSSPKI, Agents: []string{"worker"}},
	}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rosterPath := filepath.Join(t.TempDir(), "roster.json")
	trustPath := filepath.Join(t.TempDir(), "roster-trust.json")
	if err := os.WriteFile(rosterPath, rawRoster, 0o644); err != nil {
		t.Fatal(err)
	}
	trustRaw, err := json.Marshal(map[string]string{
		"coordinator_key": identity.SignKeyString(capPub),
		"mate_key":        identity.SignKeyString(matePub),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, trustRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"s", "i", "r"} {
		c := cfgs[id]
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), c, 0o600); err != nil {
			t.Fatal(err)
		}
		kr, err := c.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(dirs[id], kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
			t.Fatalf("install roster %s: %v %v", id, ok, err)
		}
	}
	kr, _ := cfgs["s"].Keyring()
	rs, _ := roster.OpenStoreReadOnly(dirs["s"], kr)
	rosterNow, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519"), issuerPriv)
	if err := os.WriteFile(filepath.Join(dirs["i"], "keys", "delegation-issuer.ed25519.pub"),
		[]byte(identity.SignKeyString(issuerPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivKey(t, filepath.Join(dirs["i"], "keys", "delegation-status.ed25519"), statusPriv)
	policyPub, policyPriv := signKey(t)
	policyKeyPath := filepath.Join(t.TempDir(), "policy-key.ed25519")
	writePrivKey(t, policyKeyPath, policyPriv)
	for _, id := range []string{"s", "i", "r"} {
		cfgs[id].DelegationPolicyKey = identity.SignKeyString(policyPub)
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Caller request on S before init.
	code, out, errs := runCLI(t, "protected", "caller", "request", "--agent", "caller",
		"--rule", "rule-one", "--reason", "register", "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		CallerKey   string `json:"caller_key"`
		CallerFP    string `json:"caller_fingerprint"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil || reqRes.RequestPath == "" {
		t.Fatalf("caller request json: %s (%v)", out, err)
	}
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(rosterNow.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-one", Enabled: true, Issuer: "i", IssuerKey: identity.SignKeyString(issuerPub),
			SubjectNode: "s", SubjectAgent: "caller", CallerKey: reqRes.CallerKey,
			RepresentedAgent: "caller", AudienceNode: "r", DestinationAgent: "worker",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60,
			Freshness: "fresh", StatusNode: "i", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
		}},
	}
	writeCandidate := func(p delegationpolicy.Policy) string {
		raw, err := json.MarshalIndent(&p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "candidate.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	candPath := writeCandidate(*policy)
	canonPath := filepath.Join(t.TempDir(), "candidate.canonical.json")
	code, out, errs = runCLI(t, "protected", "policy", "candidate", "--in", candPath, "--out", canonPath)
	if code != ExitOK {
		t.Fatalf("policy candidate: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--policy-key", policyKeyPath, "--data-dir", dirs["s"])
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--policy-key", policyKeyPath, "--confirm", digest, "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller approve: %d %s %s", code, out, errs)
	}
	var appRes struct {
		ApprovalPath string `json:"approval_path"`
	}
	if err := json.Unmarshal([]byte(out), &appRes); err != nil || appRes.ApprovalPath == "" {
		t.Fatalf("caller approve json: %s (%v)", out, err)
	}
	approvalsDir := t.TempDir()
	appRaw, err := os.ReadFile(appRes.ApprovalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(approvalsDir, "caller-approval.json"), appRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(t.TempDir(), "policy.json")
	code, out, errs = runCLI(t, "protected", "policy", "sign", "--in", canonPath,
		"--key", policyKeyPath, "--roster", rosterPath, "--roster-trust", trustPath,
		"--approvals", approvalsDir, "--data-dir", dirs["s"], "--out", policyFile)
	if code != ExitOK {
		t.Fatalf("policy sign: %d %s %s", code, out, errs)
	}
	roles := map[string]string{"s": "sender", "i": "issuer", "r": "receiver"}
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs = runCLI(t, "protected", "init", "--roles", roles[id],
			"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyFile,
			"--data-dir", dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("protected init %s: %d %s %s", id, code, out, errs)
		}
	}
	code, out, errs = runCLI(t, "protected", "caller", "activate", "--approval", appRes.ApprovalPath,
		"--reason", "register", "--data-dir", dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller activate: %d %s %s", code, out, errs)
	}
	cfgs["s"].DelegationPolicyEnabled = true
	cfgs["i"].DelegationPolicyEnabled = true
	cfgs["i"].ProtectionEnabled = true
	cfgs["i"].DelegationIssuerEnabled = true
	cfgs["i"].DelegationStatusEnabled = true
	cfgs["r"].DelegationPolicyEnabled = true
	cfgs["r"].ProtectionEnabled = true
	cfgs["r"].DelegationReceiverEnabled = true
	cfgs["r"].DelegationClockEnabled = true
	for _, id := range []string{"s", "i", "r"} {
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(dirs[id], "config.json"), cfgs[id], 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, lerr := config.Load(dirs[id])
		if lerr != nil {
			t.Fatal(err)
		}
		cfgs[id] = loaded
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	base := &threeNodeCLIFixture{dirs: dirs, keys: keys, cfgs: cfgs,
		policyPriv: policyPriv, policyPub: policyPub, policy: policy, policyDigest: policyDigest,
		policyPath: policyFile, issuerPriv: issuerPriv, issuerPub: issuerPub,
		statusPriv: statusPriv, statusPub: statusPub, rosterSeq: rosterNow.Seq, rosterDigest: rosterDigest,
		credNotAfter: map[string]string{}}
	return &callerThreeNodeFixture{threeNodeCLIFixture: base,
		oldCallerKey: reqRes.CallerKey, oldCallerFP: reqRes.CallerFP,
		approvalPath: appRes.ApprovalPath, rosterPath: rosterPath, trustPath: trustPath,
		approvalsDir: approvalsDir, policyKeyPath: policyKeyPath, policyFile: policyFile}
}

func TestCallerRotationThreeNodesSendsRefusedMeanwhile(t *testing.T) {
	f := newCallerThreeNodeFixture(t)
	// Request the successor .next caller key.
	code, out, errs := runCLI(t, "protected", "caller", "request", "--agent", "caller",
		"--rule", "rule-one", "--reason", "caller_rotation", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("caller rotation request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		CallerKey   string `json:"caller_key"`
		CallerFP    string `json:"caller_fingerprint"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil || reqRes.RequestPath == "" {
		t.Fatalf("rotation request json: %s (%v)", out, err)
	}
	if reqRes.CallerKey == f.oldCallerKey {
		t.Fatal("caller rotation reused the active key instead of staging .next")
	}
	succ := *f.policy
	succ.Seq = 2
	succ.Prev = f.policyDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Rules[0].CallerKey = reqRes.CallerKey
	rawCand, err := json.MarshalIndent(&succ, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	candPath := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(candPath, rawCand, 0o600); err != nil {
		t.Fatal(err)
	}
	canonPath := filepath.Join(t.TempDir(), "candidate.canonical.json")
	code, out, errs = runCLI(t, "protected", "policy", "candidate", "--in", candPath, "--out", canonPath)
	if code != ExitOK {
		t.Fatalf("rotation candidate: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dirs["s"])
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", canonPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("rotation approve: %d %s %s", code, out, errs)
	}
	var appRes struct {
		ApprovalPath string `json:"approval_path"`
	}
	if err := json.Unmarshal([]byte(out), &appRes); err != nil || appRes.ApprovalPath == "" {
		t.Fatalf("rotation approve json: %s (%v)", out, err)
	}
	approvals2 := t.TempDir()
	appRaw, err := os.ReadFile(appRes.ApprovalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(approvals2, "caller-approval.json"), appRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policy2 := filepath.Join(t.TempDir(), "policy2.json")
	code, out, errs = runCLI(t, "protected", "policy", "sign", "--in", canonPath,
		"--key", f.policyKeyPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", approvals2, "--prev", f.policyFile, "--data-dir", f.dirs["s"], "--out", policy2)
	if code != ExitOK {
		t.Fatalf("rotation policy sign: %d %s %s", code, out, errs)
	}
	// Install successor on I and R first, then on S.
	for _, id := range []string{"i", "r", "s"} {
		code, out, errs = runCLI(t, "protected", "policy", "install", "--in", policy2,
			"--reason", "caller_rotation", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("rotation policy install %s: %d %s %s", id, code, out, errs)
		}
	}
	// Before activation the installed rule names the successor, so sends are
	// refused with caller_key_not_activated and the old key remains active.
	keys, err := identity.Load(f.dirs["s"])
	if err != nil {
		t.Fatal(err)
	}
	installed, err := delegationcaller.LoadInstalledPolicy(f.dirs["s"], "s", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule := installed.Rules[0]
	if rule.CallerKey != reqRes.CallerKey {
		t.Fatal("successor policy does not name the rotated caller key")
	}
	if _, err := delegationcaller.LoadRuleCallerKey(f.dirs["s"], "s", keys.Sign, f.policyPub, installed, &rule); !errors.Is(err, delegationcaller.ErrCallerKeyNotActivated) {
		t.Fatalf("send key load before activation = %v, want caller_key_not_activated", err)
	}
	// Activate, then the new key loads and sends are available again.
	code, out, errs = runCLI(t, "protected", "caller", "activate", "--approval", appRes.ApprovalPath,
		"--reason", "caller_rotation", "--data-dir", f.dirs["s"], "--json")
	if code != ExitOK {
		t.Fatalf("rotation caller activate: %d %s %s", code, out, errs)
	}
	loadedKey, err := delegationcaller.LoadRuleCallerKey(f.dirs["s"], "s", keys.Sign, f.policyPub, installed, &rule)
	if err != nil {
		t.Fatalf("load rotated caller key: %v", err)
	}
	if identity.SignKeyString(loadedKey.Public().(ed25519.PublicKey)) != reqRes.CallerKey {
		t.Fatal("loaded caller key is not the successor")
	}
	if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dirs["s"], f.oldCallerFP)); err != nil {
		t.Fatalf("old caller key was not retired: %v", err)
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dirs["s"], "caller")); !os.IsNotExist(err) {
		t.Fatalf(".next caller key survived activation: %v", err)
	}
	if _, err := os.Stat(delegationcaller.ActivationRecordPath(f.dirs["s"], reqRes.CallerFP)); err != nil {
		t.Fatalf("rotated activation record missing: %v", err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dirs["s"], keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after caller rotation = %d, %v", len(pending), err)
	}
	for _, id := range []string{"s", "i", "r"} {
		code, out, errs = runCLI(t, "protected", "check", "--offline", "--data-dir", f.dirs[id], "--json")
		if code != ExitOK {
			t.Fatalf("offline check after caller rotation on %s: %d %s %s", id, code, out, errs)
		}
	}
}
