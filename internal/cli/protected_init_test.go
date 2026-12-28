package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type protectedInitFixture struct {
	dir        string
	policyPath string
	policyPub  ed25519.PublicKey
	policyPriv ed25519.PrivateKey
	policy     *delegationpolicy.Policy
}

func newProtectedInitFixture(t *testing.T) *protectedInitFixture {
	t.Helper()
	dd := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dd, "--node", "n1", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("a2a init: exit %d stderr %q", code, errs)
	}
	keys, err := identity.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	capPub, capPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	matePub, matePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.CoordinatorKey = identity.SignKeyString(capPub)
	cfg.MateKey = identity.SignKeyString(matePub)
	cfg.DelegationIssuerRuleID = "rule-issue"
	cfg.DelegationStatusRuleID = "rule-issue"

	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dd, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	pubKey := keys.Public()
	peerKey := func() string {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	rosterRaw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "n1", SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
			Agents: []string{"rep-n1", "dest-n1"}},
		{ID: "peer1", SignKey: peerKey(), Agents: []string{"dest-peer1", "dest-peer1b"}},
		{ID: "peer2", SignKey: peerKey(), Agents: []string{"rep-peer2", "rep-peer2b"}},
		{ID: "hub1", SignKey: peerKey()},
		{ID: "hub2", SignKey: peerKey()},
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
	rs, err := roster.OpenStore(dd, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(rosterRaw, nil); err != nil || !ok {
		t.Fatalf("install roster: ok=%v err=%v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rosterRaw)
	if err != nil {
		t.Fatal(err)
	}
	ruleKey := func() string {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	now := time.Now().UTC()
	_, policyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// policyPriv is the private key; its public half is the pinned policy key.
	policyPub := policyPriv.Public().(ed25519.PublicKey)
	// Replace the config's pinned key with the actual signing key's public half.
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dd, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{
			{RuleID: "rule-send", Enabled: true, Issuer: "hub1", IssuerKey: ruleKey(),
				SubjectNode: "n1", SubjectAgent: "rep-n1", CallerKey: ruleKey(), RepresentedAgent: "rep-n1",
				AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1", StatusKey: ruleKey()},
			{RuleID: "rule-issue", Enabled: true, Issuer: "n1", IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2",
				AudienceNode: "peer1", DestinationAgent: "dest-peer1b", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "n1", StatusKey: ruleKey()},
			{RuleID: "rule-recv", Enabled: true, Issuer: "hub2", IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2b", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2b",
				AudienceNode: "n1", DestinationAgent: "dest-n1", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub2", StatusKey: ruleKey()},
		},
	}
	raw, err := delegationpolicy.Sign(p, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dd, "policy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return &protectedInitFixture{dir: dd, policyPath: path, policyPub: policyPub, policyPriv: policyPriv, policy: p}
}

func TestProtectedInitRolesAndManifest(t *testing.T) {
	for _, tc := range []struct {
		role   string
		stores []string
	}{
		{"sender", []string{"admin_audit", "policy", "intents"}},
		{"issuer", []string{"admin_audit", "policy", "protection", "status", "issuance"}},
		{"receiver", []string{"admin_audit", "policy", "protection", "audit", "admission", "availability", "clock"}},
	} {
		t.Run(tc.role, func(t *testing.T) {
			f := newProtectedInitFixture(t)
			kid := identity.Fingerprint(f.policyPub)
			code, out, errs := runCLI(t, "protected", "init", "--roles", tc.role,
				"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("protected init: exit %d out %q stderr %q", code, out, errs)
			}
			var res struct {
				Mode    string   `json:"mode"`
				Roles   []string `json:"roles"`
				Stores  []string `json:"stores"`
				Entries []struct {
					Kind   string `json:"kind"`
					Digest string `json:"digest"`
					Prev   string `json:"prev"`
				} `json:"entries"`
			}
			if err := json.Unmarshal([]byte(out), &res); err != nil {
				t.Fatalf("init JSON: %v\n%s", err, out)
			}
			if res.Mode != "normal" || len(res.Stores) != len(tc.stores) {
				t.Fatalf("init result = %+v", res)
			}
			for i := range tc.stores {
				if res.Stores[i] != tc.stores[i] {
					t.Fatalf("stores = %v, want %v", res.Stores, tc.stores)
				}
			}
			if len(res.Entries) < 3 || res.Entries[0].Kind != "begin" || res.Entries[len(res.Entries)-1].Kind != "established" {
				t.Fatalf("entries = %+v", res.Entries)
			}
			if res.Entries[0].Prev != delegationprovisioning.GenesisDigest {
				t.Fatalf("begin prev = %s", res.Entries[0].Prev)
			}
			// The admin audit contains lifecycle events for every manifest entry
			// and the genesis policy_installation event.
			records, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
				filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), loadInitNodeKey(t, f.dir))
			if err != nil {
				t.Fatalf("admin audit inspect: %v", err)
			}
			policyEvents := 0
			for _, rec := range records {
				if rec.Event.Kind == "policy_installation" {
					policyEvents++
				}
			}
			if policyEvents != 1 {
				t.Fatalf("policy_installation events = %d, want 1", policyEvents)
			}
			// --expect-policy-kid is required.
			code2, _, errs2 := runCLI(t, "protected", "init", "--roles", tc.role,
				"--policy", f.policyPath, "--data-dir", f.dir)
			if code2 == ExitOK || !strings.Contains(errs2, "--expect-policy-kid") {
				t.Fatalf("missing expect: code %d stderr %q", code2, errs2)
			}
			// --policy is required.
			code3, _, errs3 := runCLI(t, "protected", "init", "--roles", tc.role,
				"--expect-policy-kid", kid, "--data-dir", f.dir)
			if code3 == ExitOK || !strings.Contains(errs3, "--policy") {
				t.Fatalf("missing policy: code %d stderr %q", code3, errs3)
			}
			// Second init on an established node refuses.
			code4, _, errs4 := runCLI(t, "protected", "init", "--roles", tc.role,
				"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir)
			if code4 == ExitOK {
				t.Fatal("second init on established node succeeded")
			}
			if !strings.Contains(errs4, "normal") {
				t.Fatalf("established refusal does not name mode: %q", errs4)
			}
		})
	}
}

func loadInitNodeKey(t *testing.T, dir string) ed25519.PrivateKey {
	t.Helper()
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return keys.Sign
}

func TestProtectedInitPolicyKeyRefusalAndLock(t *testing.T) {
	f := newProtectedInitFixture(t)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(otherPub), "--policy", f.policyPath, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "policy_key_changed") {
		t.Fatalf("expect mismatch: code %d stderr %q", code, errs)
	}
	if _, err := os.Stat(delegationprovisioning.ManifestPath(f.dir)); !os.IsNotExist(err) {
		t.Fatalf("refused init wrote a manifest: %v", err)
	}
	// A held daemon lock refuses init.
	if err := os.MkdirAll(filepath.Join(f.dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := config.AcquireLock(filepath.Join(f.dir, "run", "daemon.lock"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f.policyPub), "--policy", f.policyPath, "--data-dir", f.dir)
	lock.Release()
	if code == ExitOK || !strings.Contains(errs, "lock") {
		t.Fatalf("locked init: code %d stderr %q", code, errs)
	}
	// After release init succeeds.
	code, _, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f.policyPub), "--policy", f.policyPath, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("init after lock release: code %d stderr %q", code, errs)
	}
}

func TestProtectedInitRefusesUnverifiedStaging(t *testing.T) {
	f := newProtectedInitFixture(t)
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	staging := delegationprovisioning.StagingDir(f.dir)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{"challenge_id": "c1", "agent": "agent-a"}
	canon, err := jcs.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"challenge_id": "c1", "agent": "agent-a",
		"node_sig": base64.StdEncoding.EncodeToString(ed25519.Sign(keys.Sign, canon))}
	raw, err := jcs.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "request.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f.policyPub), "--policy", f.policyPath, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "caller request") {
		t.Fatalf("staged request: code %d stderr %q", code, errs)
	}
	if _, err := os.Stat(delegationprovisioning.ManifestPath(f.dir)); !os.IsNotExist(err) {
		t.Fatalf("refused init wrote manifest: %v", err)
	}
}
