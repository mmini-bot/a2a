package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

type slice5CLIFixture struct {
	dir        string
	cfg        *config.Config
	policyPub  ed25519.PublicKey
	policyPriv ed25519.PrivateKey
	policyPath string
	policy     delegationpolicy.Policy
}

func newSlice5CLIFixture(t *testing.T) *slice5CLIFixture {
	t.Helper()
	dir := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "n1", "--api", freeAPIAddr(t))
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
	cfg.DelegationClockUncertaintyMS = 2000
	peerKey := func() string { p, _ := signKey(t); return identity.SignKeyString(p) }
	pubKey := keys.Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "n1", SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI, Agents: []string{"dest-n1", "agent-a"}},
		{ID: "peer1", SignKey: peerKey(), Agents: []string{"agent-b"}},
		{ID: "sender1", SignKey: peerKey(), Agents: []string{"sender-a"}},
		{ID: "hub1", SignKey: peerKey()},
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
	policyPub, policyPriv := signKey(t)
	ruleKey := func() string { p, _ := signKey(t); return identity.SignKeyString(p) }
	policy := delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(time.Now().Add(-time.Hour)), NotAfter: ids.Format(time.Now().Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-one", Enabled: true, Issuer: "hub1", IssuerKey: ruleKey(),
			SubjectNode: "sender1", SubjectAgent: "sender-a", CallerKey: ruleKey(),
			RepresentedAgent: "sender-a", AudienceNode: "n1", DestinationAgent: "dest-n1",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh",
			StatusNode: "hub1", StatusKey: ruleKey(), MaxDepth: 0,
		}},
	}
	rawPolicy, err := delegationpolicy.Sign(&policy, policyPriv)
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
	code, out, errs := runCLI(t, "protected", "init", "--roles", "receiver",
		"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyPath,
		"--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("protected init: exit %d out %q err %q", code, out, errs)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &slice5CLIFixture{dir: dir, cfg: loaded, policyPub: policyPub, policyPriv: policyPriv,
		policyPath: policyPath, policy: policy}
}

func (f *slice5CLIFixture) writeSwitches(t *testing.T, mutate func(*config.Config)) {
	t.Helper()
	c := *f.cfg
	mutate(&c)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dir, "config.json"), &c, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = loaded
}

func TestProtectedContainReleaseRetireCLIAndGating(t *testing.T) {
	f := newSlice5CLIFixture(t)
	// Normal switches on the receiver refuse containment.
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	code, _, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "delegation_receiver_enabled false") {
		t.Fatalf("contain with normal switches = code %d err %q", code, errs)
	}
	// Contained switches: receiver off, protection/policy/clock on.
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = false
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("contain: code %d out %q err %q", code, out, errs)
	}
	var res struct {
		Mode        string `json:"mode"`
		EntryKind   string `json:"entry_kind"`
		EntryDigest string `json:"entry_digest"`
		Reason      string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Mode != "contained" || res.EntryKind != "containment" || res.EntryDigest == "" {
		t.Fatalf("contain json = %q (%v)", out, err)
	}
	keys, _ := identity.Load(f.dir)
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	integrity := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "compromise" {
			integrity++
		}
	}
	if integrity != 1 {
		t.Fatalf("containment integrity_failure events = %d", integrity)
	}
	// Contained command gating.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"init", []string{"protected", "init", "--roles", "receiver", "--expect-policy-kid", identity.Fingerprint(f.policyPub), "--policy", f.policyPath, "--data-dir", f.dir}},
		{"keygen", []string{"protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys")}},
		{"caller request", []string{"protected", "caller", "request", "--agent", "agent-a", "--rule", "rule-one", "--reason", "register", "--data-dir", f.dir}},
		{"caller activate", []string{"protected", "caller", "activate", "--approval", filepath.Join(f.dir, "absent-approval.json"), "--reason", "register", "--data-dir", f.dir}},
		{"issuer activate", []string{"protected", "issuer", "activate", "--reason", "rotate", "--data-dir", f.dir}},
		{"contain again", []string{"protected", "contain", "--rule", "rule-one", "--reason", "again", "--data-dir", f.dir}},
	} {
		code, out, errs := runCLI(t, tc.args...)
		if code == ExitOK || !strings.Contains(out+errs, "contained") {
			t.Fatalf("%s in contained: code %d out %q err %q", tc.name, code, out, errs)
		}
	}
	// Contained policy install succeeds when the successor keeps the contained
	// rule disabled.
	prevDigest, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	succ := f.policy
	succ.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	succ.Seq = 2
	succ.Prev = prevDigest
	succ.IssuedAt = ids.Now()
	succ.NotAfter = ids.Format(time.Now().Add(24 * time.Hour))
	succ.Rules[0].Enabled = false
	rawSucc, err := delegationpolicy.Sign(&succ, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	succPath := filepath.Join(f.dir, "policy-succ.json")
	if err := os.WriteFile(succPath, rawSucc, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", succPath, "--reason", "disable_contained", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("contained policy install: code %d out %q err %q", code, out, errs)
	}
	// Release and retired-mode gating.
	code, out, errs = runCLI(t, "protected", "contain", "--release", "--reason", "containment_released", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("release: code %d out %q err %q", code, out, errs)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Mode != "released" || res.EntryKind != "containment_released" {
		t.Fatalf("release json = %q", out)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"policy install released", []string{"protected", "policy", "install", "--in", succPath, "--reason", "again", "--data-dir", f.dir}},
		{"caller request released", []string{"protected", "caller", "request", "--agent", "agent-a", "--rule", "rule-one", "--reason", "register", "--data-dir", f.dir}},
		{"keygen released", []string{"protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys")}},
		{"contain release again", []string{"protected", "contain", "--release", "--reason", "again", "--data-dir", f.dir}},
	} {
		code, out, errs := runCLI(t, tc.args...)
		if code == ExitOK || !strings.Contains(out+errs, "released") {
			t.Fatalf("%s in released: code %d out %q err %q", tc.name, code, out, errs)
		}
	}
	code, out, errs = runCLI(t, "protected", "retire", "--reason", "retire_role", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("retire: code %d out %q err %q", code, out, errs)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Mode != "retired" || res.EntryKind != "retired" {
		t.Fatalf("retire json = %q", out)
	}
	code, out, errs = runCLI(t, "protected", "retire", "--reason", "again", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(out+errs, "retired") {
		t.Fatalf("retire in retired: code %d out %q err %q", code, out, errs)
	}
	m, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign)
	if err != nil || m.Mode() != delegationprovisioning.ModeRetired {
		t.Fatalf("final manifest mode = %v, %v", m, err)
	}
}

func TestProtectedKeygenRefusesContainedSymlinkAlias(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = false
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("contain: code %d out %q err %q", code, out, errs)
	}
	alias := filepath.Join(t.TempDir(), "node-keys-alias")
	if err := os.Symlink(filepath.Join(f.dir, "keys"), alias); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", alias)
	if code == ExitOK || !strings.Contains(out+errs, "contained") {
		t.Fatalf("keygen via symlink alias to contained keys: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, "keys", "delegation-status.ed25519")); !os.IsNotExist(err) {
		t.Fatalf("refused keygen created a key file: %v", err)
	}
}

func TestProtectedKeygenFailsClosedWhileLifecycleLockHeld(t *testing.T) {
	f := newSlice5CLIFixture(t)
	lock, err := config.AcquireLock(filepath.Join(f.dir, "run", "daemon.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys"))
	if code == ExitOK || !strings.Contains(strings.ToLower(out+errs), "lock") {
		t.Fatalf("keygen while lifecycle lock held: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, "keys", "delegation-status.ed25519")); !os.IsNotExist(err) {
		t.Fatalf("keygen published keys while lock held: %v", err)
	}
}

func TestProtectedKeygenMissingManifestWithArtifactsRefuses(t *testing.T) {
	f := newSlice5CLIFixture(t)
	if err := os.Remove(delegationprovisioning.ManifestPath(f.dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.dir, "run", "daemon.lock")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	keysDir := filepath.Join(f.dir, "keys")
	before := snapshotTree(t, f.dir)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", keysDir)
	if code == ExitOK || !strings.Contains(errs, "storage_integrity_failure") {
		t.Fatalf("keygen without manifest: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen without manifest", before, snapshotTree(t, f.dir))
}

func TestProtectedKeygenMissingManifestAndLockWithSwitchesRefuses(t *testing.T) {
	dir := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "n1", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("a2a init: exit %d stderr %q", code, errs)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationIssuerEnabled = true
	cfg.DelegationIssuerRuleID = "rule-one"
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "run", "daemon.lock")); !os.IsNotExist(err) {
		t.Fatalf("fresh init unexpectedly created daemon.lock: %v", err)
	}
	before := snapshotTree(t, dir)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(dir, "keys"))
	if code == ExitOK || !strings.Contains(errs, "storage_integrity_failure") {
		t.Fatalf("keygen without manifest/lock with switches: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen with switches", before, snapshotTree(t, dir))
}

func TestProtectedKeygenMissingManifestAndLockWithIdentityOnlyFailsClosed(t *testing.T) {
	f := newSlice5CLIFixture(t)
	if err := os.Remove(delegationprovisioning.ManifestPath(f.dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.dir, "run", "daemon.lock")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys"))
	if code == ExitOK {
		t.Fatalf("keygen with identity markers but no config: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen without config", before, snapshotTree(t, f.dir))
}

func TestProtectedKeygenValidatesInstalledPolicyBeforePublishing(t *testing.T) {
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer: code %d out %q err %q", code, out, errs)
	}
	keysDir := filepath.Join(f.dir, "keys")
	before := snapshotTree(t, f.dir)
	// The established issuer's installed policy names a specific status key;
	// a newly generated missing active status key does not match it.
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", keysDir)
	if code == ExitOK || !strings.Contains(errs, "status_key") {
		t.Fatalf("keygen mismatched status key: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen status", before, snapshotTree(t, f.dir))
	for _, name := range []string{"delegation-status.ed25519", "delegation-status.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(keysDir, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s behind: %v", name, err)
		}
	}
}

func TestProtectedKeygenRefusesPreexistingDuplicateLocalKeys(t *testing.T) {
	f := newSlice5CLIFixture(t)
	keysDir := filepath.Join(f.dir, "keys")
	_, dupPriv := signKey(t)
	writePrivKey(t, filepath.Join(keysDir, "delegation-caller-agent-a.ed25519"), dupPriv)
	writePrivKey(t, filepath.Join(keysDir, "delegation-caller-agent-b.ed25519"), dupPriv)
	before := snapshotTree(t, f.dir)
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "caller",
		"--agent", "agent-c", "--dir", keysDir)
	if code == ExitOK || !strings.Contains(errs, "reuse the same key") {
		t.Fatalf("keygen with duplicate local keys: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen duplicate local keys", before, snapshotTree(t, f.dir))
	for _, name := range []string{"delegation-caller-agent-c.ed25519", "delegation-caller-agent-c.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(keysDir, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s behind: %v", name, err)
		}
	}
}

func TestProtectedKeygenStagedIssuerAgainstActiveIssuerPolicy(t *testing.T) {
	f := newProtectedInitFixture(t)
	activePub, activePriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	p := *f.policy
	p.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	for i := range p.Rules {
		if p.Rules[i].RuleID == "rule-issue" {
			p.Rules[i].IssuerKey = identity.SignKeyString(activePub)
			p.Rules[i].StatusKey = identity.SignKeyString(statusPub)
		}
	}
	raw, err := delegationpolicy.Sign(&p, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(f.dir, "keys")
	writePrivKey(t, filepath.Join(keysDir, "delegation-issuer.ed25519"), activePriv)
	writePrivKey(t, filepath.Join(keysDir, "delegation-status.ed25519"), statusPriv)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer with active key policy: code %d out %q err %q", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "issuer", "--stage",
		"--dir", keysDir, "--json")
	if code != ExitOK {
		t.Fatalf("staged issuer keygen: code %d out %q err %q", code, out, errs)
	}
	var res struct {
		SignKey     string `json:"sign_key"`
		PrivatePath string `json:"private_path"`
		PublicPath  string `json:"public_path"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("staged issuer keygen JSON: %v\n%s", err, out)
	}
	if res.PrivatePath != filepath.Join(keysDir, "delegation-issuer.next.ed25519") ||
		res.PublicPath != filepath.Join(keysDir, "delegation-issuer.next.pub") {
		t.Fatalf("staged issuer paths = %q / %q", res.PrivatePath, res.PublicPath)
	}
	if res.SignKey == identity.SignKeyString(activePub) || res.SignKey == identity.SignKeyString(statusPub) {
		t.Fatalf("staged issuer key reused active issuer or status key: %s", res.SignKey)
	}
	pubRaw, err := os.ReadFile(res.PublicPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(pubRaw)) != res.SignKey {
		t.Fatalf(".next.pub = %q, want %q", strings.TrimSpace(string(pubRaw)), res.SignKey)
	}
	stagedPriv, err := identity.LoadEd25519(res.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if identity.SignKeyString(stagedPriv.Public().(ed25519.PublicKey)) != res.SignKey {
		t.Fatal("staged issuer private key does not match published .next.pub")
	}
	activeBefore, err := os.ReadFile(filepath.Join(keysDir, "delegation-issuer.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	activePrivLoaded, err := identity.LoadEd25519(filepath.Join(keysDir, "delegation-issuer.ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(activeBefore), "PRIVATE KEY") ||
		identity.SignKeyString(activePrivLoaded.Public().(ed25519.PublicKey)) != identity.SignKeyString(activePub) {
		t.Fatal("staged issuer generation modified the active issuer key")
	}
}

func TestProtectedKeygenCaseVariantKeysDirValidatesLocal(t *testing.T) {
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer: code %d out %q err %q", code, out, errs)
	}
	keysDir := filepath.Join(f.dir, "keys")
	variant := filepath.Join(f.dir, "Keys")
	keysInfo, err := os.Stat(keysDir)
	if err != nil {
		t.Fatal(err)
	}
	variantInfo, err := os.Stat(variant)
	if err != nil || !os.SameFile(keysInfo, variantInfo) {
		t.Skip("temporary filesystem is case-sensitive; case-variant path is a distinct directory")
	}
	before := snapshotTree(t, f.dir)
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", variant)
	if code == ExitOK || !strings.Contains(errs, "status_key") {
		t.Fatalf("keygen via case-variant keys dir: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen case-variant keys dir", before, snapshotTree(t, f.dir))
	for _, name := range []string{"delegation-status.ed25519", "delegation-status.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(keysDir, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s behind: %v", name, err)
		}
	}
}

func TestIsKeygenNodeKeysDirUsesFileIdentity(t *testing.T) {
	nodeDir := t.TempDir()
	keysDir := filepath.Join(nodeDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "keys-alias")
	if err := os.Symlink(keysDir, alias); err != nil {
		t.Fatal(err)
	}
	same, err := isKeygenNodeKeysDir(nodeDir, alias)
	if err != nil || !same {
		t.Fatalf("symlink alias to keys dir: same=%v err=%v", same, err)
	}
	same, err = isKeygenNodeKeysDir(nodeDir, filepath.Join(keysDir, "nested"))
	if err != nil || same {
		t.Fatalf("nested destination: same=%v err=%v", same, err)
	}
	renamed := filepath.Join(t.TempDir(), "node")
	if err := os.MkdirAll(renamed, 0o700); err != nil {
		t.Fatal(err)
	}
	same, err = isKeygenNodeKeysDir(renamed, filepath.Join(renamed, "keys", "..", "keys"))
	if err != nil || !same {
		t.Fatalf("normalized non-existing keys destination: same=%v err=%v", same, err)
	}
}

func externalizeKeysDir(t *testing.T, nodeDir string) string {
	t.Helper()
	keysDir := filepath.Join(nodeDir, "keys")
	ext := filepath.Join(t.TempDir(), "external-keys")
	if err := os.Rename(keysDir, ext); err != nil {
		if err := os.MkdirAll(ext, 0o700); err != nil {
			t.Fatal(err)
		}
		entries, rerr := os.ReadDir(keysDir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			info, ierr := ent.Info()
			if ierr != nil {
				t.Fatal(ierr)
			}
			raw, rerr := os.ReadFile(filepath.Join(keysDir, ent.Name()))
			if rerr != nil {
				t.Fatal(rerr)
			}
			if werr := os.WriteFile(filepath.Join(ext, ent.Name()), raw, info.Mode().Perm()); werr != nil {
				t.Fatal(werr)
			}
		}
		if rerr := os.RemoveAll(keysDir); rerr != nil {
			t.Fatal(rerr)
		}
	}
	if err := os.Symlink(ext, keysDir); err != nil {
		t.Fatal(err)
	}
	return ext
}

func TestProtectedKeygenRefusesContainedWithExternalKeysSymlink(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = false
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("contain: code %d out %q err %q", code, out, errs)
	}
	ext := externalizeKeysDir(t, f.dir)
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys"))
	if code == ExitOK || !strings.Contains(out+errs, "contained") {
		t.Fatalf("keygen via externally symlinked keys on contained node: code %d out %q err %q", code, out, errs)
	}
	for _, name := range []string{"delegation-status.ed25519", "delegation-status.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(ext, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s in external keys directory: %v", name, err)
		}
	}
}

func TestProtectedKeygenNormalStatusMismatchExternalKeysSymlink(t *testing.T) {
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer: code %d out %q err %q", code, out, errs)
	}
	ext := externalizeKeysDir(t, f.dir)
	before := snapshotTree(t, ext)
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys"))
	if code == ExitOK || !strings.Contains(errs, "status_key") {
		t.Fatalf("keygen status mismatch via external keys symlink: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen status mismatch external keys", before, snapshotTree(t, ext))
	for _, name := range []string{"delegation-status.ed25519", "delegation-status.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(ext, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s in external keys directory: %v", name, err)
		}
	}
}

func externalKeysAlternatePaths(t *testing.T, nodeDir string) (ext, alias string) {
	t.Helper()
	ext = externalizeKeysDir(t, nodeDir)
	alias = filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Join(nodeDir, "keys"), alias); err != nil {
		t.Fatal(err)
	}
	return ext, alias
}

func assertNoKeygenFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("refused keygen left %s in %s: %v", name, dir, err)
		}
	}
}

func TestProtectedKeygenRefusesContainedWithAlternateKeysPaths(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = false
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("contain: code %d out %q err %q", code, out, errs)
	}
	ext, alias := externalKeysAlternatePaths(t, f.dir)
	for _, tc := range []struct {
		name string
		dir  string
		want string
	}{
		{"alias", alias, "contained"},
		{"external", ext, "owning node data directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotTree(t, ext)
			code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", tc.dir)
			if code == ExitOK || !strings.Contains(out+errs, tc.want) {
				t.Fatalf("keygen via alternate keys path %s on contained node: code %d out %q err %q (want %q)", tc.dir, code, out, errs, tc.want)
			}
			assertTreeUnchanged(t, "refused keygen alternate path "+tc.name, before, snapshotTree(t, ext))
			assertNoKeygenFiles(t, ext, "delegation-status.ed25519", "delegation-status.ed25519.pub")
		})
	}
}

func TestProtectedKeygenNormalStatusMismatchAlternateKeysPaths(t *testing.T) {
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer: code %d out %q err %q", code, out, errs)
	}
	ext, alias := externalKeysAlternatePaths(t, f.dir)
	for _, tc := range []struct {
		name string
		dir  string
		want string
	}{
		{"alias", alias, "status_key"},
		{"external", ext, "owning node data directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := snapshotTree(t, ext)
			code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", tc.dir)
			if code == ExitOK || !strings.Contains(errs, tc.want) {
				t.Fatalf("keygen status mismatch via alternate keys path %s: code %d out %q err %q (want %q)", tc.dir, code, out, errs, tc.want)
			}
			assertTreeUnchanged(t, "refused keygen alternate path mismatch "+tc.name, before, snapshotTree(t, ext))
			assertNoKeygenFiles(t, ext, "delegation-status.ed25519", "delegation-status.ed25519.pub")
		})
	}
}

func TestFindKeygenNodeRejectsConflictingAncestries(t *testing.T) {
	nodeA := t.TempDir()
	nodeB := t.TempDir()
	if err := os.WriteFile(filepath.Join(nodeA, "a2a.marker"), []byte("node-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(nodeB, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeB, "keys", "node.ed25519"), []byte("node-b-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(nodeB, "keys"), filepath.Join(nodeA, "keys")); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := resolveKeygenNodeDir(filepath.Join(nodeA, "keys"))
	if err == nil || !strings.Contains(err.Error(), "conflicting node data directories") {
		t.Fatalf("conflicting node ancestries: err = %v", err)
	}
}

func TestProtectedKeygenIgnoresUnrelatedAncestorConfig(t *testing.T) {
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "config.json"),
		[]byte(`{"name":"unrelated-project","version":1,"entry":"src/index.js"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(project, "tools", "keys")
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", dest)
	if code != ExitOK {
		t.Fatalf("keygen under unrelated ancestor config.json: code %d out %q err %q", code, out, errs)
	}
	for _, name := range []string{"delegation-status.ed25519", "delegation-status.ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(dest, name)); err != nil {
			t.Fatalf("keygen did not publish %s: %v", name, err)
		}
	}
}

func TestProtectedKeygenDoesNotPromoteManifestNextBeforeRefusal(t *testing.T) {
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected init issuer: code %d out %q err %q", code, out, errs)
	}
	manifestPath := delegationprovisioning.ManifestPath(f.dir)
	full, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(full, &entries); err != nil || len(entries) < 2 {
		t.Fatalf("manifest entries: %v (%d)", err, len(entries))
	}
	parts := make([][]byte, len(entries)-1)
	for i := range parts {
		parts[i] = entries[i]
	}
	prefix := append([]byte("["), bytes.Join(parts, []byte(","))...)
	prefix = append(prefix, ']')
	if err := os.WriteFile(manifestPath, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	nextPath := delegationprovisioning.ManifestNextPath(f.dir)
	if err := os.WriteFile(nextPath, full, 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	code, out, errs = runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", filepath.Join(f.dir, "keys"))
	if code == ExitOK || !strings.Contains(errs, "status_key") {
		t.Fatalf("keygen with pending valid .next: code %d out %q err %q", code, out, errs)
	}
	assertTreeUnchanged(t, "refused keygen with pending .next", before, snapshotTree(t, f.dir))
	if _, err := os.Lstat(nextPath); err != nil {
		t.Fatalf("pending .next was not preserved: %v", err)
	}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			out[rel+"/"] = fmt.Sprintf("%o", info.Mode().Perm())
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = fmt.Sprintf("%o:%x", info.Mode().Perm(), raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertTreeUnchanged(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed persistent tree: before %d entries, after %d entries", what, len(before), len(after))
	}
	for path, raw := range before {
		if after[path] != raw {
			t.Fatalf("%s changed persistent entry %s", what, path)
		}
	}
}
