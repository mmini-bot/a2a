package delegationprovisioning

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type testNode struct {
	dir          string
	nodeID       string
	key          ed25519.PrivateKey
	policyKey    ed25519.PrivateKey
	policyPub    ed25519.PublicKey
	policy       *delegationpolicy.Policy
	policyRaw    []byte
	policyDigest string
	cfg          *config.Config
}

func newTestNode(t *testing.T, id string) *testNode {
	t.Helper()
	dir := t.TempDir()
	capPub, capPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	matePub, matePriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		NodeID: id, APIAddr: "127.0.0.1:7442",
		CoordinatorKey: identity.SignKeyString(capPub), MateKey: identity.SignKeyString(matePub),
		DelegationIssuerRuleID: "rule-issue", DelegationStatusRuleID: "rule-issue",
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatalf("config.Init: %v", err)
	}
	keys, err := identity.Init(dir, id)
	if err != nil {
		t.Fatalf("identity.Init: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := keys.Public()
	peerKey := func() string {
		p, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	rosterNodes := []roster.Node{
		{ID: id, SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
			Agents: []string{"rep-" + id, "dest-" + id}},
		{ID: "peer1", SignKey: peerKey(), Agents: []string{"dest-peer1", "dest-peer1b"}},
		{ID: "peer2", SignKey: peerKey(), Agents: []string{"rep-peer2", "rep-peer2b"}},
		{ID: "hub1", SignKey: peerKey()},
		{ID: "hub2", SignKey: peerKey()},
	}
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: rosterNodes}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatalf("sign roster: %v", err)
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
		t.Fatalf("install roster: ok=%v err=%v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	ruleKey := func() string {
		p, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(pub),
		Rules: []delegationpolicy.Rule{
			{
				RuleID: "rule-send", Enabled: true, Issuer: "hub1", IssuerKey: ruleKey(),
				SubjectNode: id, SubjectAgent: "rep-" + id, CallerKey: ruleKey(), RepresentedAgent: "rep-" + id,
				AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1", StatusKey: ruleKey(), MaxDepth: 0,
			},
			{
				RuleID: "rule-issue", Enabled: true, Issuer: id, IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2",
				AudienceNode: "peer1", DestinationAgent: "dest-peer1b", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: id, StatusKey: ruleKey(), MaxDepth: 0,
			},
			{
				RuleID: "rule-recv", Enabled: true, Issuer: "hub2", IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2b", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2b",
				AudienceNode: id, DestinationAgent: "dest-" + id, Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub2", StatusKey: ruleKey(), MaxDepth: 0,
			},
		},
	}
	policyRaw, err := delegationpolicy.Sign(policy, priv)
	if err != nil {
		t.Fatalf("sign policy: %v", err)
	}
	verified, err := delegationpolicy.Verify(policyRaw, pub)
	if err != nil {
		t.Fatalf("verify policy: %v", err)
	}
	policyDigest, err := verified.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyKey = identity.SignKeyString(pub)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	nodeKeys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &testNode{dir: dir, nodeID: id, key: nodeKeys.Sign, policyKey: priv, policyPub: pub,
		policy: verified, policyRaw: policyRaw, policyDigest: policyDigest, cfg: loaded}
}

func copyTree(t *testing.T, srcDir, dstDir string) {
	t.Helper()
	err := filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(dstDir, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newTestNodeLike(t *testing.T, base *testNode) *testNode {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(base.dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join(base.dir, "keys"), filepath.Join(dir, "keys"))
	copyTree(t, filepath.Join(base.dir, "roster"), filepath.Join(dir, "roster"))
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &testNode{dir: dir, nodeID: base.nodeID, key: keys.Sign, policyKey: base.policyKey, policyPub: base.policyPub,
		policy: base.policy, policyRaw: base.policyRaw, policyDigest: base.policyDigest, cfg: cfg}
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertSnapshotEqual(t *testing.T, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("storage file count changed: before %d after %d", len(before), len(after))
	}
	for name, want := range before {
		if got, ok := after[name]; !ok || got != want {
			t.Fatalf("storage file %s changed", name)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func (n *testNode) initOpts(roles ...Role) InitOptions {
	return InitOptions{
		DataDir: n.dir, NodeID: n.nodeID, NodeKey: n.key, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, ExpectPolicyKID: identity.Fingerprint(n.policyPub),
		Roles: roles, Switches: SwitchesFromConfig(n.cfg),
		StatusRuleID: n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	}
}

func (n *testNode) storeOpts() StoreOptions {
	return StoreOptions{
		DataDir: n.dir, NodeID: n.nodeID, NodeKey: n.key, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, PolicyDigest: n.policyDigest,
		Profile: "first", StatusRuleID: n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	}
}

func beginEntry(n *testNode, roles []string) Entry {
	rs := make([]Role, len(roles))
	for i, r := range roles {
		rs[i] = Role(r)
	}
	return Entry{Kind: KindBegin, Profile: "first", Roles: roles,
		PolicyKeyFingerprint: identity.Fingerprint(n.policyPub), PolicyDigest: n.policyDigest,
		StagedRequestDigests: []string{}, IntendedStores: storeStrings(StoresForRoles(rs))}
}

func TestEachRoleProvisions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		roles  []Role
		stores []StoreName
	}{
		{"sender", []Role{RoleSender}, []StoreName{StoreAdminAudit, StorePolicy, StoreIntents}},
		{"issuer", []Role{RoleIssuer}, []StoreName{StoreAdminAudit, StorePolicy, StoreProtection, StoreStatus, StoreIssuance}},
		{"receiver", []Role{RoleReceiver}, []StoreName{StoreAdminAudit, StorePolicy, StoreProtection, StoreAudit, StoreAdmission, StoreAvailability, StoreClock}},
		{"all", []Role{RoleSender, RoleIssuer, RoleReceiver}, storeOrder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newTestNode(t, "a")
			res, err := Init(n.initOpts(tc.roles...))
			if err != nil {
				t.Fatalf("Init: %v", err)
			}
			if res.Mode != ModeNormal {
				t.Fatalf("mode = %s, want normal", res.Mode)
			}
			if len(res.Stores) != len(tc.stores) {
				t.Fatalf("stores = %v, want %v", res.Stores, tc.stores)
			}
			for i := range tc.stores {
				if res.Stores[i] != tc.stores[i] {
					t.Fatalf("stores = %v, want %v", res.Stores, tc.stores)
				}
			}
			// begin + one store_created per store + established
			if len(res.Entries) != len(tc.stores)+2 {
				t.Fatalf("entries = %d, want %d", len(res.Entries), len(tc.stores)+2)
			}
			if res.Entries[0].Kind != KindBegin || res.Entries[len(res.Entries)-1].Kind != KindEstablished {
				t.Fatalf("entry kinds: %v", res.Entries)
			}
			m, err := Open(n.dir, n.nodeID, n.key)
			if err != nil || m == nil || m.Mode() != ModeNormal {
				t.Fatalf("reopen: %v %v", m, err)
			}
			opts := n.storeOpts()
			if err := CrossCheckStores(m, opts); err != nil {
				t.Fatalf("cross-check: %v", err)
			}
			if _, err := Init(n.initOpts(tc.roles...)); err == nil {
				t.Fatal("second init succeeded")
			} else {
				var mr *ModeRefusal
				if !errors.As(err, &mr) || mr.Mode != ModeNormal {
					t.Fatalf("second init error = %v, want ModeRefusal(normal)", err)
				}
			}
		})
	}
}

func TestReceiverInitCreatesClockFloor(t *testing.T) {
	n := newTestNode(t, "r")
	if _, err := Init(n.initOpts(RoleReceiver)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(n.dir, "state", "delegation-clock")); err != nil {
		t.Fatalf("clock floor not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(n.dir, "protected", "delegation-clock.head")); err != nil {
		t.Fatalf("clock checkpoint not created: %v", err)
	}
}

func TestLostManifestAndStrayArtifacts(t *testing.T) {
	n := newTestNode(t, "s")
	if _, err := Init(n.initOpts(RoleSender)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ManifestPath(n.dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(n.dir, n.nodeID, n.key); err != nil {
		t.Fatalf("Open without manifest: %v", err)
	}
	if _, err := DeriveMode(nil, n.dir, Switches{}); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("lost manifest mode error = %v, want storage_integrity_failure", err)
	}
	// Stray protected artifact on an otherwise unprovisioned node.
	stray := newTestNodeLike(t, n)
	if err := os.MkdirAll(filepath.Join(stray.dir, "state", "protection"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := DeriveMode(nil, stray.dir, Switches{}); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("stray artifact error = %v", err)
	}
	if _, err := Init(stray.initOpts(RoleReceiver)); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("init with stray artifact = %v", err)
	}
	// A switch without a manifest is also an integrity failure.
	sw := newTestNode(t, "s")
	if _, err := DeriveMode(nil, sw.dir, Switches{DelegationReceiver: true}); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("switch without manifest = %v", err)
	}
}

func TestDeletedStoreWithClearedSwitchesRefused(t *testing.T) {
	n := newTestNode(t, "s")
	if _, err := Init(n.initOpts(RoleSender)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(n.dir, "state", "delegation-intents")); err != nil {
		t.Fatal(err)
	}
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil || m == nil {
		t.Fatal(m, err)
	}
	// Lifecycle derivation does not look at the cleared switches before the
	// normal-mode cross-check refuses the missing recorded store.
	if mode, err := DeriveMode(m, n.dir, Switches{}); err != nil || mode != ModeNormal {
		t.Fatalf("mode = %s, %v", mode, err)
	}
	if err := CrossCheckStores(m, n.storeOpts()); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("deleted store cross-check = %v, want inconsistent", err)
	}
}

func TestPolicyKeyChangeRefused(t *testing.T) {
	n := newTestNode(t, "s")
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := n.initOpts(RoleSender)
	opts.ExpectPolicyKID = identity.Fingerprint(otherPub)
	if _, err := Init(opts); !errors.Is(err, ErrPolicyKeyChanged) {
		t.Fatalf("expect mismatch = %v, want policy_key_changed", err)
	}
	// Make a begin-only interrupted provisioning state, then change the
	// configured policy key and resume.
	if _, err := Init(n.initOpts(RoleSender)); err != nil {
		t.Fatal(err)
	}
	// Start from a fresh node whose manifest has only begin.
	n2 := newTestNode(t, "s")
	m, err := NewManifest(n2.dir, n2.nodeID, n2.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(beginEntry(n2, []string{"S"})); err != nil {
		t.Fatal(err)
	}
	opts2 := n2.initOpts(RoleSender)
	opts2.PolicyPublicKey = otherPub
	if _, err := Init(opts2); !errors.Is(err, ErrPolicyKeyChanged) {
		t.Fatalf("resume with changed policy key = %v, want policy_key_changed", err)
	}
}

func TestManifestNextRecovery(t *testing.T) {
	n := newTestNode(t, "s")
	roles := []Role{RoleSender}
	res, err := Init(n.initOpts(roles...))
	if err != nil {
		t.Fatal(err)
	}
	entries := res.Entries
	// Lone first .next with an otherwise unprovisioned node resumes.
	lone := newTestNodeLike(t, n)
	raw, err := encodeEntries(entries[:1])
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureProtectedDir(lone.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestNextPath(lone.dir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Open(lone.dir, lone.nodeID, lone.key)
	if err != nil || m == nil || len(m.Entries()) != 1 || m.Mode() != ModeProvisioning {
		t.Fatalf("lone next recovery: %v %v", m, err)
	}
	if _, err := os.Stat(ManifestPath(lone.dir)); err != nil {
		t.Fatalf("lone next was not renamed: %v", err)
	}
	if _, err := os.Stat(ManifestNextPath(lone.dir)); !os.IsNotExist(err) {
		t.Fatalf("lone next remains: %v", err)
	}
	// Invalid lone .next refuses.
	bad := newTestNodeLike(t, n)
	if err := ensureProtectedDir(bad.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestNextPath(bad.dir), []byte("not a manifest"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bad.dir, bad.nodeID, bad.key); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("invalid lone next = %v", err)
	}
	// Valid current plus one valid next entry is renamed.
	plus := newTestNodeLike(t, n)
	if err := ensureProtectedDir(plus.dir); err != nil {
		t.Fatal(err)
	}
	curRaw, err := encodeEntries(entries[:len(entries)-1])
	if err != nil {
		t.Fatal(err)
	}
	nextRaw, err := encodeEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestPath(plus.dir), curRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestNextPath(plus.dir), nextRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	pm, err := Open(plus.dir, plus.nodeID, plus.key)
	if err != nil || pm == nil || len(pm.Entries()) != len(entries) {
		t.Fatalf("valid next recovery: %v %v", pm, err)
	}
	// Any other .next beside valid current is removed with a warning.
	stray := newTestNodeLike(t, n)
	if err := ensureProtectedDir(stray.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestPath(stray.dir), curRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestNextPath(stray.dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	sm, err := Open(stray.dir, stray.nodeID, stray.key)
	if err != nil || sm == nil || len(sm.Entries()) != len(entries)-1 || len(sm.Warnings()) == 0 {
		t.Fatalf("stray next: %v %v warnings=%v", sm, err, sm.Warnings())
	}
	if _, err := os.Stat(ManifestNextPath(stray.dir)); !os.IsNotExist(err) {
		t.Fatalf("stray next not removed: %v", err)
	}
	// Corrupt current is always an integrity failure.
	corrupt := newTestNodeLike(t, n)
	if err := ensureProtectedDir(corrupt.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestPath(corrupt.dir), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(corrupt.dir, corrupt.nodeID, corrupt.key); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("corrupt current = %v", err)
	}
}

func TestDigestReconstructionAndChain(t *testing.T) {
	n := newTestNode(t, "r")
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ManifestPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	var objects []map[string]any
	if err := json.Unmarshal(raw, &objects); err != nil {
		t.Fatalf("manifest is not a JSON list: %v", err)
	}
	if len(objects) != len(res.Entries) {
		t.Fatalf("entries = %d, want %d", len(objects), len(res.Entries))
	}
	prev := GenesisDigest
	for i, obj := range objects {
		delete(obj, "sig")
		body, err := jcs.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		want := "sha256:" + hexSHA(body)
		got, err := res.Entries[i].Digest()
		if err != nil || got != want {
			t.Fatalf("entry %d digest = %s, want %s (%v)", i, got, want, err)
		}
		if res.Entries[i].Prev != prev {
			t.Fatalf("entry %d prev = %s, want %s", i, res.Entries[i].Prev, prev)
		}
		prev = got
	}
	if _, err := Open(n.dir, n.nodeID, n.key); err != nil {
		t.Fatal(err)
	}
}

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return strings.ToLower(hexEncode(sum[:]))
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0xf]
	}
	return string(out)
}

func copyStoreArtifacts(t *testing.T, fromDir, toDir string, name StoreName) {
	t.Helper()
	srcDir, srcCP := storePaths(fromDir, name)
	dstDir, dstCP := storePaths(toDir, name)
	if fi, err := os.Stat(srcDir); err == nil && fi.IsDir() {
		if err := filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(srcDir, path)
			dst := filepath.Join(dstDir, rel)
			if info.IsDir() {
				return os.MkdirAll(dst, 0o700)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(dst, raw, info.Mode().Perm())
		}); err != nil {
			t.Fatalf("copy store %s dir: %v", name, err)
		}
	} else {
		raw, err := os.ReadFile(srcDir)
		if err != nil {
			t.Fatalf("read store %s: %v", name, err)
		}
		if err := os.MkdirAll(filepath.Dir(dstDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dstDir, raw, 0o600); err != nil {
			t.Fatalf("copy store %s: %v", name, err)
		}
	}
	raw, err := os.ReadFile(srcCP)
	if err != nil {
		t.Fatalf("read store %s checkpoint: %v", name, err)
	}
	if name == StoreClock {
		lockRaw, err := os.ReadFile(srcDir + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dstDir+".lock", lockRaw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureProtectedDir(toDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstCP, raw, 0o600); err != nil {
		t.Fatalf("copy store %s checkpoint: %v", name, err)
	}
	if name == StoreAdmission {
		for _, suffix := range []string{".rejections", ".outcomes"} {
			raw, err := os.ReadFile(srcCP + suffix)
			if err != nil {
				t.Fatalf("read store %s checkpoint suffix: %v", name, err)
			}
			if err := os.WriteFile(dstCP+suffix, raw, 0o600); err != nil {
				t.Fatalf("copy store %s checkpoint suffix: %v", name, err)
			}
		}
	}
}

func verifyCompleteHistory(t *testing.T, n *testNode, entries []Entry) {
	t.Helper()
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatalf("open manifest: %v", err)
	}
	if m.Mode() != ModeNormal {
		t.Fatalf("manifest mode = %s, want normal", m.Mode())
	}
	if len(m.Entries()) != len(entries) {
		t.Fatalf("manifest entries = %d, want %d", len(m.Entries()), len(entries))
	}
	opts := n.storeOpts()
	if err := CrossCheckStores(m, opts); err != nil {
		t.Fatalf("cross-check history: %v", err)
	}
	records, err := readAdminAuditRecords(opts)
	if err != nil {
		t.Fatalf("read admin audit: %v", err)
	}
	if err := VerifyLifecycleEvents(m.Entries(), records); err != nil {
		t.Fatalf("verify lifecycle events: %v", err)
	}
	lifecycle := 0
	seen := map[string]bool{}
	for _, rec := range records {
		if rec.Event.Kind != "lifecycle_transition" {
			continue
		}
		lifecycle++
		if seen[rec.Event.EventID] {
			t.Fatalf("duplicate lifecycle event %s", rec.Event.EventID)
		}
		seen[rec.Event.EventID] = true
	}
	if lifecycle != len(m.Entries()) {
		t.Fatalf("lifecycle events = %d, want %d", lifecycle, len(m.Entries()))
	}
}

// TestResumptionAfterEachProductionWrite restarts init after every durable
// production write boundary (manifest append and lifecycle event append) using
// fault injection, rather than constructing synthetic manifest prefixes.
func TestResumptionAfterEachProductionWrite(t *testing.T) {
	crash := errors.New("simulated crash")
	defer func() { faultAfterManifestAppend = nil; faultAfterLifecycleEvent = nil }()
	totalSteps := 0
	for crashAt := 1; ; crashAt++ {
		n := newTestNode(t, "r")
		step := 0
		crashed := false
		faultAfterManifestAppend = func(Entry) error {
			step++
			if step == crashAt {
				crashed = true
				return crash
			}
			return nil
		}
		faultAfterLifecycleEvent = func(Entry) error {
			step++
			if step == crashAt {
				crashed = true
				return crash
			}
			return nil
		}
		res, err := Init(n.initOpts(RoleReceiver))
		faultAfterManifestAppend = nil
		faultAfterLifecycleEvent = nil
		if !crashed {
			if err != nil {
				t.Fatalf("clean run: %v", err)
			}
			totalSteps = step
			if totalSteps < 8 {
				t.Fatalf("production writes = %d, expected many more", totalSteps)
			}
			verifyCompleteHistory(t, n, res.Entries)
			break
		}
		if !errors.Is(err, crash) {
			t.Fatalf("crash at step %d = %v, want injected crash", crashAt, err)
		}
		res, err = Init(n.initOpts(RoleReceiver))
		if err != nil {
			var mr *ModeRefusal
			if !errors.As(err, &mr) || mr.Mode != ModeNormal {
				t.Fatalf("resume after crash at step %d: %v", crashAt, err)
			}
			m, oerr := Open(n.dir, n.nodeID, n.key)
			if oerr != nil {
				t.Fatal(oerr)
			}
			res = &InitResult{Entries: m.Entries()}
		} else if res.Mode != ModeNormal {
			t.Fatalf("resume after crash at step %d mode = %s", crashAt, res.Mode)
		}
		verifyCompleteHistory(t, n, res.Entries)
	}
	if totalSteps == 0 {
		t.Fatal("no production write steps observed")
	}
}

func TestResumptionAcceptsExistingUnrecordedGenesis(t *testing.T) {
	n := newTestNode(t, "s")
	m, err := NewManifest(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
		t.Fatal(err)
	}
	if err := createStore(n.storeOpts(), StorePolicy); err != nil {
		t.Fatal(err)
	}
	res, err := Init(n.initOpts(RoleSender))
	if err != nil {
		t.Fatalf("resume with complete unrecorded genesis: %v", err)
	}
	if res.Mode != ModeNormal {
		t.Fatalf("mode = %s, want normal", res.Mode)
	}
	verifyCompleteHistory(t, n, res.Entries)
}

func TestEstablishedTransitionCrashAndRecovery(t *testing.T) {
	n := newTestNode(t, "r")
	crash := errors.New("crash after established manifest append")
	defer func() { faultAfterManifestAppend = nil; faultAfterLifecycleEvent = nil }()
	faultAfterManifestAppend = func(e Entry) error {
		if e.Kind == KindEstablished {
			return crash
		}
		return nil
	}
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, crash) {
		t.Fatalf("init = %v, want injected crash", err)
	}
	faultAfterManifestAppend = nil
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil || m.Mode() != ModeNormal {
		t.Fatalf("manifest after crash = %v, %v", m, err)
	}
	opts := n.storeOpts()
	if err := CrossCheckStores(m, opts); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("startup cross-check with missing event = %v, want storage_integrity_failure", err)
	}
	records, err := readAdminAuditRecords(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLifecycleEvents(m.Entries()[:len(m.Entries())-1], records); err != nil {
		t.Fatalf("audit should be exactly one event behind: %v", err)
	}
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatalf("init recovery: %v", err)
	}
	if res.Mode != ModeNormal {
		t.Fatalf("recovered mode = %s, want normal", res.Mode)
	}
	verifyCompleteHistory(t, n, res.Entries)
	// A complete established node still refuses ordinary init.
	if _, err := Init(n.initOpts(RoleReceiver)); err == nil {
		t.Fatal("complete established init succeeded")
	} else {
		var mr *ModeRefusal
		if !errors.As(err, &mr) || mr.Mode != ModeNormal {
			t.Fatalf("complete established init = %v, want ModeRefusal(normal)", err)
		}
	}
}

func TestStoreCreatedTransitionCrashAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target StoreName
	}{
		{"admin_audit_bootstrap", StoreAdminAudit},
		{"policy", StorePolicy},
		{"protection", StoreProtection},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newTestNode(t, "r")
			crash := errors.New("crash after store_created manifest append")
			defer func() { faultAfterManifestAppend = nil; faultAfterLifecycleEvent = nil }()
			faultAfterManifestAppend = func(e Entry) error {
				if e.Kind == KindStoreCreated && e.Store == string(tc.target) {
					return crash
				}
				return nil
			}
			if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, crash) {
				t.Fatalf("init = %v, want injected crash", err)
			}
			faultAfterManifestAppend = nil
			m, err := Open(n.dir, n.nodeID, n.key)
			if err != nil || m.Mode() != ModeProvisioning {
				t.Fatalf("manifest after crash = %v, %v", m, err)
			}
			entries := m.Entries()
			if len(entries) < 2 || entries[1].Kind != KindStoreCreated || entries[1].Store != string(StoreAdminAudit) {
				t.Fatalf("admin audit was not created first: %+v", entries)
			}
			// Audit lifecycle events must match a manifest prefix, and be
			// exactly behind the manifest after the crash.
			opts := n.storeOpts()
			var records []delegationadminaudit.Record
			if tc.target != StoreAdminAudit {
				records, err = readAdminAuditRecords(opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := VerifyLifecycleEvents(entries[:len(entries)-1], records); err != nil {
					t.Fatalf("audit prefix mismatch: %v", err)
				}
				if err := VerifyLifecycleEvents(entries, records); !errors.Is(err, ErrStorageIntegrityFailure) {
					t.Fatalf("complete audit accepted: %v", err)
				}
			}
			res, err := Init(n.initOpts(RoleReceiver))
			if err != nil {
				t.Fatalf("init recovery: %v", err)
			}
			if res.Mode != ModeNormal {
				t.Fatalf("recovered mode = %s, want normal", res.Mode)
			}
			verifyCompleteHistory(t, n, res.Entries)
		})
	}
}

func TestInterruptedPolicyGenesisInstallResumes(t *testing.T) {
	t.Run("document written checkpoint behind", func(t *testing.T) {
		n := newTestNode(t, "s")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		dir, cp := storePaths(n.dir, StorePolicy)
		if _, err := delegationpolicy.CreateStore(dir, cp, n.key, n.policyPub); err != nil {
			t.Fatal(err)
		}
		doc := filepath.Join(dir, "00000000000000000001.json")
		if err := os.WriteFile(doc, n.policyRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cpBefore, err := os.ReadFile(cp)
		if err != nil {
			t.Fatal(err)
		}
		// Ordinary inspection stays read-only and reports the ahead state.
		if _, err := delegationpolicy.Inspect(dir, cp, n.key, n.policyPub); !errors.Is(err, delegationpolicy.ErrStorageRollback) {
			t.Fatalf("read-only inspection = %v, want ErrStorageRollback", err)
		}
		cpAfterInspect, _ := os.ReadFile(cp)
		if string(cpAfterInspect) != string(cpBefore) {
			t.Fatal("ordinary inspection modified the policy checkpoint")
		}
		res, err := Init(n.initOpts(RoleSender))
		if err != nil {
			t.Fatalf("init did not complete policy genesis recovery: %v", err)
		}
		if res.Mode != ModeNormal || res.Entries[0].PolicyDigest != n.policyDigest {
			t.Fatalf("unexpected result %+v", res)
		}
		insp, err := delegationpolicy.Inspect(dir, cp, n.key, n.policyPub)
		if err != nil {
			t.Fatalf("policy store after recovery: %v", err)
		}
		if insp.Seq != 1 || insp.FirstDigest != n.policyDigest {
			t.Fatalf("recovered policy seq=%d digest=%s, want 1/%s", insp.Seq, insp.FirstDigest, n.policyDigest)
		}
		verifyCompleteHistory(t, n, res.Entries)
	})
	t.Run("ahead document conflicts with signed begin", func(t *testing.T) {
		n := newTestNode(t, "s")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		wrong := *n.policy
		wrong.Domain = "other.test"
		wrongRaw, err := delegationpolicy.Sign(&wrong, n.policyKey)
		if err != nil {
			t.Fatal(err)
		}
		dir, cp := storePaths(n.dir, StorePolicy)
		if _, err := delegationpolicy.CreateStore(dir, cp, n.key, n.policyPub); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "00000000000000000001.json"), wrongRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cpBefore, err := os.ReadFile(cp)
		if err != nil {
			t.Fatal(err)
		}
		docPath := filepath.Join(dir, "00000000000000000001.json")
		docBefore, err := os.ReadFile(docPath)
		if err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, n.dir)
		if _, err := Init(n.initOpts(RoleSender)); err == nil {
			t.Fatal("init accepted a policy ahead of checkpoint that does not match begin")
		} else if !errors.Is(err, ErrInconsistent) || !errors.Is(err, ErrStorageIntegrityFailure) {
			t.Fatalf("conflicting ahead policy = %v, want inconsistent/storage_integrity_failure", err)
		}
		cpAfter, err := os.ReadFile(cp)
		if err != nil || string(cpAfter) != string(cpBefore) {
			t.Fatal("refused mismatched signed policy recovery modified the checkpoint")
		}
		docAfter, err := os.ReadFile(docPath)
		if err != nil || string(docAfter) != string(docBefore) {
			t.Fatal("refused mismatched signed policy recovery modified the policy document")
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	})
	t.Run("empty policy store completes install", func(t *testing.T) {
		n := newTestNode(t, "s")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		dir, cp := storePaths(n.dir, StorePolicy)
		if _, err := delegationpolicy.CreateStore(dir, cp, n.key, n.policyPub); err != nil {
			t.Fatal(err)
		}
		res, err := Init(n.initOpts(RoleSender))
		if err != nil {
			t.Fatalf("init with empty policy store: %v", err)
		}
		verifyCompleteHistory(t, n, res.Entries)
	})
}

func TestResumptionRefusesIncompatibleGenesisConfig(t *testing.T) {
	t.Run("status", func(t *testing.T) {
		baseNode := newTestNode(t, "i")
		base, err := expectedStatusConfig(baseNode.storeOpts())
		if err != nil {
			t.Fatal(err)
		}
		variants := map[string]func(*delegationstatus.Config){
			"domain":      func(c *delegationstatus.Config) { c.Domain = "other.test" },
			"issuer":      func(c *delegationstatus.Config) { c.Issuer = "peer2" },
			"rule_id":     func(c *delegationstatus.Config) { c.RuleID = "other-rule" },
			"status_node": func(c *delegationstatus.Config) { c.StatusNode = "peer2" },
			"status_kid":  func(c *delegationstatus.Config) { c.StatusKID = "sha256:00000000000000000000000000000000" },
		}
		for name, mutate := range variants {
			t.Run(name, func(t *testing.T) {
				n := newTestNode(t, "i")
				m, err := NewManifest(n.dir, n.nodeID, n.key)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.Append(beginEntry(n, []string{"I"})); err != nil {
					t.Fatal(err)
				}
				cfg := base
				mutate(&cfg)
				dir, cp := storePaths(n.dir, StoreStatus)
				s, err := delegationstatus.CreateStore(dir, cp, n.key, cfg)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := Init(n.initOpts(RoleIssuer)); err == nil {
					t.Fatal("resume accepted incompatible status genesis")
				} else if !errors.Is(err, ErrStorageIntegrityFailure) || !errors.Is(err, ErrInconsistent) {
					t.Fatalf("incompatible status genesis = %v, want consistent refusal", err)
				}
				mm, err := Open(n.dir, n.nodeID, n.key)
				if err != nil || mm.Mode() != ModeProvisioning || len(mm.Entries()) != 1 {
					t.Fatalf("refused resume mutated manifest: %v %v entries=%d", mm, err, len(mm.Entries()))
				}
			})
		}
	})
	t.Run("protection", func(t *testing.T) {
		baseNode := newTestNode(t, "r")
		makeChange := func(n *testNode) *delegationprotection.Change {
			return &delegationprotection.Change{
				V: 1, Type: delegationprotection.ChangeType, Domain: n.policy.Domain,
				ReceiverNode: n.nodeID, Revision: 1, PrevDigest: delegationprotection.GenesisDigest,
				DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{},
				IssuedAt: ids.Now(), KeyID: identity.Fingerprint(n.key.Public().(ed25519.PublicKey)),
			}
		}
		variants := map[string]func(*delegationprotection.Change){
			"domain": func(c *delegationprotection.Change) { c.Domain = "other.test" },
			"node":   func(c *delegationprotection.Change) { c.ReceiverNode = "peer2" },
			"default_observe": func(c *delegationprotection.Change) {
				c.DefaultState = delegationprotection.Observe
			},
			"rule_enabled": func(c *delegationprotection.Change) {
				c.Rules = []delegationprotection.Rule{{
					Operation: "send.text", MessageKind: "msg.text",
					RepresentedAgent: "rep-" + baseNode.nodeID, DestinationAgent: "dest-peer1",
					State: delegationprotection.Disabled,
				}}
			},
		}
		for name, mutate := range variants {
			t.Run(name, func(t *testing.T) {
				n := newTestNode(t, "r")
				m, err := NewManifest(n.dir, n.nodeID, n.key)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.Append(beginEntry(n, []string{"R"})); err != nil {
					t.Fatal(err)
				}
				ch := makeChange(n)
				mutate(ch)
				raw, err := delegationprotection.Sign(ch, n.key)
				if err != nil {
					t.Fatal(err)
				}
				dir, cp := storePaths(n.dir, StoreProtection)
				s, err := delegationprotection.CreateStore(dir, cp, n.key, raw)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := Init(n.initOpts(RoleReceiver)); err == nil {
					t.Fatal("resume accepted incompatible protection genesis")
				} else if !errors.Is(err, ErrStorageIntegrityFailure) || !errors.Is(err, ErrInconsistent) {
					t.Fatalf("incompatible protection genesis = %v, want consistent refusal", err)
				}
				mm, err := Open(n.dir, n.nodeID, n.key)
				if err != nil || mm.Mode() != ModeProvisioning || len(mm.Entries()) != 1 {
					t.Fatalf("refused resume mutated manifest: %v %v entries=%d", mm, err, len(mm.Entries()))
				}
			})
		}
	})
}

func TestResumptionRefusesNonGenesisStore(t *testing.T) {
	n := newTestNode(t, "r")
	m, err := NewManifest(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(beginEntry(n, []string{"R"})); err != nil {
		t.Fatal(err)
	}
	// Protection store exists at genesis first, then advance it to revision 2.
	if err := createStore(n.storeOpts(), StoreProtection); err != nil {
		t.Fatal(err)
	}
	dir, cp := storePaths(n.dir, StoreProtection)
	s, err := delegationprotection.OpenStore(dir, cp, n.key)
	if err != nil {
		t.Fatal(err)
	}
	cur, _, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	d, _ := cur.Digest()
	raw, err := delegationprotection.Sign(&delegationprotection.Change{
		V: 1, Type: delegationprotection.ChangeType, Domain: cur.Domain, ReceiverNode: n.nodeID,
		Revision: 2, PrevDigest: d, DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{},
		IssuedAt: ids.Now(), KeyID: identity.Fingerprint(n.key.Public().(ed25519.PublicKey)),
	}, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(raw); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("resume with progressed store = %v, want inconsistent", err)
	}
	// Wrong node key genesis is an integrity failure.
	n2 := newTestNode(t, "r")
	m2, _ := NewManifest(n2.dir, n2.nodeID, n2.key)
	if _, err := m2.Append(beginEntry(n2, []string{"S"})); err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	_ = otherPub
	opts := n2.storeOpts()
	opts.NodeKey = otherPriv
	opts.PolicyPublicKey = n2.policyPub
	// Create an intents store signed by another node key in n2's data dir.
	if err := createIntentsStore(n2.dir, otherPriv); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(n2.initOpts(RoleSender)); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("resume with wrong-key store = %v, want storage_integrity_failure", err)
	}
}

func TestLifecycleModesAndRefusals(t *testing.T) {
	n := newTestNode(t, "s")
	if _, err := Init(n.initOpts(RoleSender)); err != nil {
		t.Fatal(err)
	}
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(Entry{Kind: KindContainment, RuleID: "rule-1"}); err != nil {
		t.Fatal(err)
	}
	if mode, err := DeriveMode(m, n.dir, Switches{}); err != nil || mode != ModeContained {
		t.Fatalf("contained mode = %s, %v", mode, err)
	}
	if _, err := Init(n.initOpts(RoleSender)); err == nil {
		t.Fatal("init succeeded in contained mode")
	} else {
		var mr *ModeRefusal
		if !errors.As(err, &mr) || mr.Mode != ModeContained || !strings.Contains(err.Error(), "contained") {
			t.Fatalf("contained init error = %v", err)
		}
	}
	if _, err := m.Append(Entry{Kind: KindContainmentReleased}); err != nil {
		t.Fatal(err)
	}
	if mode, err := DeriveMode(m, n.dir, Switches{}); err != nil || mode != ModeReleased {
		t.Fatalf("released mode = %s, %v", mode, err)
	}
	if _, err := m.Append(Entry{Kind: KindRetired}); err != nil {
		t.Fatal(err)
	}
	if mode, err := DeriveMode(m, n.dir, Switches{}); err != nil || mode != ModeRetired {
		t.Fatalf("retired mode = %s, %v", mode, err)
	}
	if _, err := Init(n.initOpts(RoleSender)); err == nil {
		t.Fatal("init succeeded in retired mode")
	}
}

func TestStagingRefusesUnverifiedRequests(t *testing.T) {
	n := newTestNode(t, "s")
	if err := os.MkdirAll(StagingDir(n.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckStagingAvailable(n.dir); err != nil {
		t.Fatalf("empty staging directory refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(StagingDir(n.dir), "req1.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(n.initOpts(RoleSender)); !errors.Is(err, ErrCallerRequestVerifierUnavailable) {
		t.Fatalf("init with staged request = %v, want caller_request_verifier_unavailable", err)
	}
	if _, err := os.Stat(ManifestPath(n.dir)); !os.IsNotExist(err) {
		t.Fatalf("refused init wrote a manifest: %v", err)
	}
	// An interrupted begin followed by a staged file also refuses.
	extra := newTestNode(t, "s")
	em, err := NewManifest(extra.dir, extra.nodeID, extra.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := em.Append(beginEntry(extra, []string{"S"})); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(StagingDir(extra.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(StagingDir(extra.dir), "extra.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(extra.initOpts(RoleSender)); !errors.Is(err, ErrCallerRequestVerifierUnavailable) {
		t.Fatalf("resume with staged file = %v, want caller_request_verifier_unavailable", err)
	}
}

func TestOlderManifestPrefixBesideNewerAuditFails(t *testing.T) {
	n := newTestNode(t, "r")
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatal(err)
	}
	entries := res.Entries
	records, err := readAdminAuditRecords(n.storeOpts())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyLifecycleEvents(entries, records); err != nil {
		t.Fatalf("matching events rejected: %v", err)
	}
	if err := VerifyLifecycleEvents(entries[:len(entries)-1], records); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("older manifest prefix accepted: %v", err)
	}
	// CrossCheckStores accepts the established node with its matching audit.
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CrossCheckStores(m, n.storeOpts()); err != nil {
		t.Fatalf("cross-check with matching audit: %v", err)
	}
	// An older manifest prefix beside the newer audit stream fails with both
	// inconsistent and storage_integrity_failure identities.
	old := newTestNodeLike(t, n)
	if err := os.MkdirAll(filepath.Join(old.dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join(n.dir, "state"), filepath.Join(old.dir, "state"))
	copyTree(t, filepath.Join(n.dir, "protected"), filepath.Join(old.dir, "protected"))
	rawPrefix, err := encodeEntries(entries[:len(entries)-1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ManifestPath(old.dir), rawPrefix, 0o600); err != nil {
		t.Fatal(err)
	}
	om, err := Open(old.dir, old.nodeID, old.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CrossCheckStores(om, old.storeOpts()); !errors.Is(err, ErrInconsistent) || !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("older manifest prefix beside newer audit = %v, want inconsistent and storage_integrity_failure", err)
	}
	// The genesis policy is installed durable as seq 1.
	pdir, pcp := storePaths(n.dir, StorePolicy)
	insp, err := delegationpolicy.Inspect(pdir, pcp, n.key, n.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if insp.Seq != 1 || insp.FirstDigest != n.policyDigest {
		t.Fatalf("policy store genesis seq=%d digest=%s, want seq 1 digest %s", insp.Seq, insp.FirstDigest, n.policyDigest)
	}
}

func TestInitRefusesMissingInputsAndRoleMismatch(t *testing.T) {
	n := newTestNode(t, "s")
	opts := n.initOpts(RoleSender)
	noPolicy := opts
	noPolicy.PolicyRaw = nil
	noPolicy.Policy = nil
	if _, err := Init(noPolicy); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing policy = %v, want invalid", err)
	}
	noExpect := opts
	noExpect.ExpectPolicyKID = ""
	if _, err := Init(noExpect); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing expect-policy-kid = %v, want invalid", err)
	}
	if _, err := os.Stat(ManifestPath(n.dir)); !os.IsNotExist(err) {
		t.Fatalf("refused init wrote manifest: %v", err)
	}
	// A policy without an issuer rule cannot initialize an issuer node.
	issuerNode := newTestNode(t, "i")
	badPolicy := *issuerNode.policy
	badPolicy.Rules = append([]delegationpolicy.Rule(nil), issuerNode.policy.Rules[:1]...)
	raw, err := delegationpolicy.Sign(&badPolicy, issuerNode.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	issuerOpts := issuerNode.initOpts(RoleIssuer)
	issuerOpts.PolicyRaw = raw
	verified, err := delegationpolicy.Verify(raw, issuerNode.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	issuerOpts.Policy = verified
	if _, err := Init(issuerOpts); !errors.Is(err, ErrProfileViolation) {
		t.Fatalf("role mismatch = %v, want profile violation", err)
	}
	if _, err := os.Stat(ManifestPath(issuerNode.dir)); !os.IsNotExist(err) {
		t.Fatalf("role mismatch wrote manifest: %v", err)
	}
	// No installed roster refuses.
	noRoster := newTestNode(t, "s")
	if err := os.RemoveAll(filepath.Join(noRoster.dir, "roster")); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(noRoster.initOpts(RoleSender)); err == nil {
		t.Fatal("init without installed roster succeeded")
	}
}

func TestResumeRefusesNonGenesisAndUnexpectedStore(t *testing.T) {
	t.Run("non-genesis", func(t *testing.T) {
		n := newTestNode(t, "s")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		if err := createIntentsStore(n.dir, n.key); err != nil {
			t.Fatal(err)
		}
		dir, cp := intentsPaths(n.dir)
		s, err := delegationintents.Open(dir, cp, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Append("preparing", map[string]any{"request_id": "r1"}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(n.initOpts(RoleSender)); !errors.Is(err, ErrInconsistent) {
			t.Fatalf("resume with non-genesis store = %v, want inconsistent", err)
		}
		mm, err := Open(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if mm.Mode() != ModeProvisioning {
			t.Fatalf("refused resume published mode %s", mm.Mode())
		}
	})
	t.Run("unexpected", func(t *testing.T) {
		n := newTestNode(t, "s")
		m, err := NewManifest(n.dir, n.nodeID, n.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(beginEntry(n, []string{"S"})); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(n.dir, "state", "delegation-audit"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Init(n.initOpts(RoleSender)); !errors.Is(err, ErrInconsistent) {
			t.Fatalf("resume with unexpected store = %v, want inconsistent", err)
		}
	})
}

func TestManifestNextDirectoryAndSyncFailures(t *testing.T) {
	n := newTestNode(t, "s")
	if _, err := Init(n.initOpts(RoleSender)); err != nil {
		t.Fatal(err)
	}
	// An unexpected directory at .next is an integrity failure and is not
	// recursively removed.
	next := ManifestNextPath(n.dir)
	if err := os.Mkdir(next, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(next, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(n.dir, n.nodeID, n.key); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("directory .next = %v, want storage_integrity_failure", err)
	}
	if _, err := os.Stat(filepath.Join(next, "keep")); err != nil {
		t.Fatalf("directory .next was removed recursively: %v", err)
	}
	if err := os.RemoveAll(next); err != nil {
		t.Fatal(err)
	}
	// Directory-sync failure while removing an invalid regular .next is
	// propagated with its identity.
	if err := os.WriteFile(next, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ManifestPath(n.dir))
	parent := filepath.Dir(dir)
	if err := os.Rename(dir, parent+"/protected.moved"); err == nil {
		_ = os.Rename(parent+"/protected.moved", dir)
	}
	failure := errors.New("dir sync failed")
	restore := fsutil.InjectDirSyncFailure(dir, failure)
	_, err := Open(n.dir, n.nodeID, n.key)
	restore()
	if !errors.Is(err, failure) || !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("stray .next removal sync failure = %v", err)
	}
	// Publication propagates directory-sync failure and preserves identity.
	restore = fsutil.InjectDirSyncFailure(dir, failure)
	_, err = Open(n.dir, n.nodeID, n.key)
	restore()
	if err == nil {
		// .next was removed on prior attempt; recreate and append a new entry.
		m, oerr := Open(n.dir, n.nodeID, n.key)
		if oerr != nil {
			t.Fatal(oerr)
		}
		restore = fsutil.InjectDirSyncFailure(dir, failure)
		_, err = m.Append(Entry{Kind: KindContainment, RuleID: "rule-1"})
		restore()
	}
	if err != nil && !errors.Is(err, failure) {
		t.Fatalf("manifest publication sync failure = %v", err)
	}
}

func TestReadOnlyCrossCheckDoesNotRepairPartialAdmission(t *testing.T) {
	n := newTestNode(t, "r")
	if _, err := Init(n.initOpts(RoleReceiver)); err != nil {
		t.Fatal(err)
	}
	dir, cp := storePaths(n.dir, StoreAdmission)
	journal := filepath.Join(dir, "admission.journal")
	before, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	partial := append(append([]byte(nil), before...), []byte(`{"seq":1`)...)
	if err := os.WriteFile(journal, partial, 0o600); err != nil {
		t.Fatal(err)
	}
	cpBefore, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegationadmission.InspectGenesis(dir, cp, n.key, nil); err == nil {
		t.Fatal("InspectGenesis accepted a partial journal")
	}
	after, err := os.ReadFile(journal)
	if err != nil || string(after) != string(partial) {
		t.Fatal("InspectGenesis truncated the partial journal")
	}
	cpAfter, err := os.ReadFile(cp)
	if err != nil || string(cpAfter) != string(cpBefore) {
		t.Fatal("InspectGenesis republished the admission checkpoint")
	}
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := CrossCheckStores(m, n.storeOpts()); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("partial admission cross-check = %v, want inconsistent", err)
	}
	after2, err := os.ReadFile(journal)
	if err != nil || string(after2) != string(partial) {
		t.Fatal("startup cross-check truncated the partial journal")
	}
}

func TestRestoredOlderAuditPairAfterEstablishmentRefusedReadOnly(t *testing.T) {
	n := newTestNode(t, "r")
	dir, cp := storePaths(n.dir, StoreAdminAudit)
	journalPath := filepath.Join(dir, "admin.journal")
	var savedJournal, savedCP []byte
	defer func() { faultAfterManifestAppend = nil }()
	faultAfterManifestAppend = func(e Entry) error {
		if e.Kind == KindEstablished {
			var err error
			savedJournal, err = os.ReadFile(journalPath)
			if err != nil {
				return err
			}
			savedCP, err = os.ReadFile(cp)
			if err != nil {
				return err
			}
		}
		return nil
	}
	res, err := Init(n.initOpts(RoleReceiver))
	faultAfterManifestAppend = nil
	if err != nil {
		t.Fatalf("initial init: %v", err)
	}
	if len(savedJournal) == 0 || len(savedCP) == 0 {
		t.Fatal("did not capture the pre-established audit journal/checkpoint pair")
	}
	verifyCompleteHistory(t, n, res.Entries)
	if err := os.WriteFile(journalPath, savedJournal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, savedCP, 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := readAdminAuditRecords(n.storeOpts())
	if err != nil {
		t.Fatalf("restored pair inspection: %v", err)
	}
	if err := VerifyLifecycleEvents(res.Entries[:len(res.Entries)-1], records); err != nil {
		t.Fatalf("restored pair is not the matching pre-established prefix: %v", err)
	}
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil || m.Mode() != ModeNormal {
		t.Fatalf("manifest after restore: %v %v", m, err)
	}
	before := snapshotTree(t, n.dir)
	if err := CrossCheckStores(m, n.storeOpts()); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("startup cross-check with rolled-back admin history = %v, want storage_integrity_failure", err)
	}
	assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("init with rolled-back admin history = %v, want storage_integrity_failure", err)
	}
	assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
	if _, err := os.Stat(AdminPendingDir(n.dir)); err == nil {
		pend, perr := readPendingRecords(n.dir, n.key)
		if perr != nil || len(pend) != 0 {
			t.Fatalf("refused rollback recovery created pending records: %v %v", pend, perr)
		}
	}
}

func TestInterruptedAuditCheckpointPublicationRecovers(t *testing.T) {
	t.Run("bootstrap backfill", func(t *testing.T) {
		n := newTestNode(t, "r")
		crash := errors.New("crash after journal sync")
		triggered := false
		restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error {
			if triggered {
				return nil
			}
			triggered = true
			return crash
		})
		_, err := Init(n.initOpts(RoleReceiver))
		restore()
		if !triggered || !errors.Is(err, crash) {
			t.Fatalf("init = %v, triggered=%v, want injected crash after journal sync", err, triggered)
		}
		dir, cp := storePaths(n.dir, StoreAdminAudit)
		journalPath := filepath.Join(dir, "admin.journal")
		cpBefore, rerr := os.ReadFile(cp)
		if rerr != nil {
			t.Fatal(rerr)
		}
		journalBefore, rerr := os.ReadFile(journalPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if _, err := delegationadminaudit.Inspect(dir, cp, n.key); !errors.Is(err, delegationadminaudit.ErrCorrupt) {
			t.Fatalf("ordinary inspection with journal ahead = %v, want read-only corruption refusal", err)
		}
		cpAfter, _ := os.ReadFile(cp)
		journalAfter, _ := os.ReadFile(journalPath)
		if string(cpAfter) != string(cpBefore) || string(journalAfter) != string(journalBefore) {
			t.Fatal("ordinary inspection modified the audit journal or checkpoint")
		}
		pending, err := readPendingRecords(n.dir, n.key)
		if err != nil || len(pending) != 1 {
			t.Fatalf("pending records after bootstrap crash = %d, %v; want 1", len(pending), err)
		}
		res, err := Init(n.initOpts(RoleReceiver))
		if err != nil {
			t.Fatalf("init recovery after interrupted bootstrap backfill: %v", err)
		}
		if res.Mode != ModeNormal {
			t.Fatalf("recovered mode = %s, want normal", res.Mode)
		}
		verifyCompleteHistory(t, n, res.Entries)
		pending, err = readPendingRecords(n.dir, n.key)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pending records after recovery = %d, %v; want 0", len(pending), err)
		}
	})

	t.Run("established transition", func(t *testing.T) {
		n := newTestNode(t, "r")
		crash := errors.New("crash after journal sync")
		triggered := false
		crashedEventID := ""
		restore := delegationadminaudit.InjectFaultAfterJournalSync(func(rec delegationadminaudit.Record) error {
			if !triggered && rec.Event.Kind == "lifecycle_transition" &&
				rec.Event.FromState == string(ModeProvisioning) && rec.Event.ToState == string(ModeNormal) {
				triggered = true
				crashedEventID = rec.Event.EventID
				return crash
			}
			return nil
		})
		_, err := Init(n.initOpts(RoleReceiver))
		restore()
		if !triggered || !errors.Is(err, crash) {
			t.Fatalf("init = %v, triggered=%v, want injected crash after journal sync", err, triggered)
		}
		dir, cp := storePaths(n.dir, StoreAdminAudit)
		cpBefore, rerr := os.ReadFile(cp)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if _, err := delegationadminaudit.Inspect(dir, cp, n.key); !errors.Is(err, delegationadminaudit.ErrCorrupt) {
			t.Fatalf("ordinary inspection with journal ahead = %v, want read-only corruption refusal", err)
		}
		cpAfter, _ := os.ReadFile(cp)
		if string(cpAfter) != string(cpBefore) {
			t.Fatal("ordinary inspection modified the audit checkpoint")
		}
		pending, err := readPendingRecords(n.dir, n.key)
		if err != nil || len(pending) != 1 || pending[0].rec.EventID != crashedEventID {
			t.Fatalf("pending records after established crash = %+v, %v", pending, err)
		}
		m, err := Open(n.dir, n.nodeID, n.key)
		if err != nil || m.Mode() != ModeNormal {
			t.Fatalf("manifest after established crash: %v %v", m, err)
		}
		before := snapshotTree(t, n.dir)
		if err := CrossCheckStores(m, n.storeOpts()); !errors.Is(err, ErrStorageIntegrityFailure) {
			t.Fatalf("startup cross-check before recovery = %v, want storage_integrity_failure", err)
		}
		assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
		res, err := Init(n.initOpts(RoleReceiver))
		if err != nil {
			t.Fatalf("init recovery after interrupted established append: %v", err)
		}
		if res.Mode != ModeNormal {
			t.Fatalf("recovered mode = %s, want normal", res.Mode)
		}
		verifyCompleteHistory(t, n, res.Entries)
		pending, err = readPendingRecords(n.dir, n.key)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pending records after recovery = %d, %v; want 0", len(pending), err)
		}
	})
}

func TestPendingRecordWithoutManifestEntryIsDiscarded(t *testing.T) {
	n := newTestNode(t, "r")
	crash := errors.New("crash after pending write")
	var crashed Entry
	defer func() { faultAfterPendingWrite = nil }()
	faultAfterPendingWrite = func(e Entry) error {
		if e.Kind == KindStoreCreated && e.Store == string(StorePolicy) {
			crashed = e
			return crash
		}
		return nil
	}
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, crash) {
		t.Fatalf("init = %v, want crash after pending write", err)
	}
	faultAfterPendingWrite = nil
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Entries()) != 2 {
		t.Fatalf("manifest entries = %d, want 2 (begin and admin_audit)", len(m.Entries()))
	}
	pending, err := readPendingRecords(n.dir, n.key)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending records = %d, %v; want 1", len(pending), err)
	}
	p := pending[0]
	if p.rec.Locator.Kind != string(KindStoreCreated) || p.rec.Locator.Sequence != 3 ||
		p.event.EventTime != crashed.EventTime ||
		p.rec.Locator.EntryDigest != p.event.DetailDigest {
		t.Fatalf("pending locator/event_time = %+v / %s (entry %s)", p.rec.Locator, p.event.EventTime, crashed.EventTime)
	}
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatalf("init after pending-without-manifest crash: %v", err)
	}
	if res.Mode != ModeNormal {
		t.Fatalf("recovered mode = %s, want normal", res.Mode)
	}
	verifyCompleteHistory(t, n, res.Entries)
	pending, err = readPendingRecords(n.dir, n.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending records after recovery = %d, %v; want 0", len(pending), err)
	}
}

func TestAbandonedPendingTempFileIsCleanedOnInitRecovery(t *testing.T) {
	n := newTestNode(t, "r")
	crash := errors.New("crash after pending write")
	defer func() { faultAfterPendingWrite = nil }()
	faultAfterPendingWrite = func(e Entry) error {
		if e.Kind == KindStoreCreated && e.Store == string(StorePolicy) {
			return crash
		}
		return nil
	}
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, crash) {
		t.Fatalf("init = %v, want crash after pending write", err)
	}
	faultAfterPendingWrite = nil
	tmpPath := filepath.Join(AdminPendingDir(n.dir), ".tmp-abandoned")
	if err := os.WriteFile(tmpPath, []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatalf("init with abandoned pending temporary: %v", err)
	}
	if res.Mode != ModeNormal {
		t.Fatalf("recovered mode = %s, want normal", res.Mode)
	}
	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("abandoned pending temporary survived: %v", err)
	}
	verifyCompleteHistory(t, n, res.Entries)
}

func TestConflictingPendingAuditBytesIsConflict(t *testing.T) {
	n := newTestNode(t, "r")
	crash := errors.New("crash after established manifest append")
	defer func() { faultAfterManifestAppend = nil }()
	faultAfterManifestAppend = func(e Entry) error {
		if e.Kind == KindEstablished {
			return crash
		}
		return nil
	}
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, crash) {
		t.Fatalf("init = %v, want crash after manifest append", err)
	}
	faultAfterManifestAppend = nil
	pending, err := readPendingRecords(n.dir, n.key)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending records = %d, %v; want 1", len(pending), err)
	}
	conflicting := *pending[0].event
	conflicting.Reason = "startup_recovery"
	dir, cp := storePaths(n.dir, StoreAdminAudit)
	s, err := delegationadminaudit.Open(dir, cp, n.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append(conflicting); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, n.dir)
	if _, err := Init(n.initOpts(RoleReceiver)); !errors.Is(err, ErrConflict) || !errors.Is(err, delegationadminaudit.ErrConflict) {
		t.Fatalf("init with conflicting audit bytes = %v, want ErrConflict", err)
	}
	assertSnapshotEqual(t, before, snapshotTree(t, n.dir))
}

func TestLifecycleEventTimestampsAreCaptured(t *testing.T) {
	n := newTestNode(t, "r")
	start := time.Now().UTC()
	res, err := Init(n.initOpts(RoleReceiver))
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC()
	m, err := Open(n.dir, n.nodeID, n.key)
	if err != nil {
		t.Fatal(err)
	}
	entries := m.Entries()
	if len(entries) != len(res.Entries) {
		t.Fatalf("manifest entries = %d, want %d", len(entries), len(res.Entries))
	}
	records, err := readAdminAuditRecords(n.storeOpts())
	if err != nil {
		t.Fatal(err)
	}
	byDigest := map[string]delegationadminaudit.Event{}
	for _, rec := range records {
		if rec.Event.Kind == "lifecycle_transition" {
			byDigest[rec.Event.DetailDigest] = rec.Event
		}
	}
	for i, e := range entries {
		tm, err := ids.Parse(e.EventTime)
		if err != nil {
			t.Fatalf("entry %d event_time %q: %v", i+1, e.EventTime, err)
		}
		if tm.Before(start.Add(-2*time.Second)) || tm.After(end.Add(2*time.Second)) {
			t.Fatalf("entry %d event_time %s is not near the transition time", i+1, e.EventTime)
		}
		d, err := e.Digest()
		if err != nil {
			t.Fatal(err)
		}
		wantID, err := LifecycleEventID(e)
		if err != nil {
			t.Fatal(err)
		}
		ev, ok := byDigest[d]
		if !ok || ev.EventTime != e.EventTime || ev.EventID != wantID {
			t.Fatalf("entry %d lifecycle event = %+v, want event_time %s id %s", i+1, ev, e.EventTime, wantID)
		}
	}
}

func TestLifecycleRetirementStateReporting(t *testing.T) {
	retired := Entry{
		V: ManifestVersion, Kind: KindRetired, NodeID: "n1",
		Prev:      "sha256:" + strings.Repeat("0", 64),
		EventTime: ids.Now(),
		KeyID:     "sha256:" + strings.Repeat("0", 32),
	}
	normal, err := DeterministicLifecycleEvent(retired, KindEstablished)
	if err != nil {
		t.Fatal(err)
	}
	if normal.FromState != string(ModeNormal) || normal.ToState != string(ModeRetired) {
		t.Fatalf("retirement from established = %s -> %s, want normal -> retired", normal.FromState, normal.ToState)
	}
	released, err := DeterministicLifecycleEvent(retired, KindContainmentReleased)
	if err != nil {
		t.Fatal(err)
	}
	if released.FromState != string(ModeReleased) || released.ToState != string(ModeRetired) {
		t.Fatalf("retirement from released = %s -> %s, want released -> retired", released.FromState, released.ToState)
	}
}
