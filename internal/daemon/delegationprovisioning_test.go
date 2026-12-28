package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

type provisioningNode struct {
	dir           string
	cfg           *config.Config
	keys          *identity.Keys
	policyPub     ed25519.PublicKey
	policyPriv    ed25519.PrivateKey
	policy        *delegationpolicy.Policy
	policyRaw     []byte
	policyDigest  string
	rosterNodes   []roster.Node
	rosterSigners []roster.Signer
	roster        *roster.Roster
	rosterRaw     []byte
	senderCaller  ed25519.PrivateKey
	issueCaller   ed25519.PrivateKey
}

func writeTestEd25519Key(t *testing.T, path string, priv ed25519.PrivateKey) {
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

func newProvisioningNode(t *testing.T, id string) *provisioningNode {
	t.Helper()
	dir := t.TempDir()
	capPub, capPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	matePub, matePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		NodeID: id, APIAddr: "127.0.0.1:0",
		CoordinatorKey: identity.SignKeyString(capPub), MateKey: identity.SignKeyString(matePub),
		DelegationIssuerRuleID: "rule-issue", DelegationStatusRuleID: "rule-issue",
	}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Init(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	peerKey := func() string {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	pubKey := keys.Public()
	rosterNodes := []roster.Node{
		{ID: id, SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
			Agents: []string{"rep-" + id, "dest-" + id}},
		{ID: "peer1", SignKey: peerKey(), Agents: []string{"dest-peer1", "dest-peer1b"}},
		{ID: "peer2", SignKey: peerKey(), Agents: []string{"rep-peer2", "rep-peer2b"}},
		{ID: "hub1", SignKey: peerKey()},
		{ID: "hub2", SignKey: peerKey()},
	}
	rosterSigners := []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: rosterNodes}, rosterSigners, nil, nil)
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
		t.Fatalf("install roster: ok=%v err=%v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	newSignKey := func() (string, ed25519.PrivateKey) {
		p, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p), sk
	}
	issuerKeyStr, issuerKey := newSignKey()
	statusKeyStr, statusKey := newSignKey()
	writeTestEd25519Key(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), issuerKey)
	writeTestEd25519Key(t, filepath.Join(dir, "keys", "delegation-status.ed25519"), statusKey)
	ruleKey := func() string {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	senderCallerPub, senderCallerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issueCallerPub, issueCallerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyPub, policyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{
			{RuleID: "rule-send", Enabled: true, Issuer: "hub1", IssuerKey: ruleKey(),
				SubjectNode: id, SubjectAgent: "rep-" + id, CallerKey: identity.SignKeyString(senderCallerPub), RepresentedAgent: "rep-" + id,
				AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1", StatusKey: ruleKey()},
			{RuleID: "rule-issue", Enabled: true, Issuer: id, IssuerKey: issuerKeyStr,
				SubjectNode: "peer2", SubjectAgent: "rep-peer2", CallerKey: identity.SignKeyString(issueCallerPub), RepresentedAgent: "rep-peer2",
				AudienceNode: "peer1", DestinationAgent: "dest-peer1b", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: id, StatusKey: statusKeyStr},
			{RuleID: "rule-recv", Enabled: true, Issuer: "hub2", IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2b", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2b",
				AudienceNode: id, DestinationAgent: "dest-" + id, Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub2", StatusKey: ruleKey()},
		},
	}
	policyRaw, err := delegationpolicy.Sign(policy, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := delegationpolicy.Verify(policyRaw, policyPub)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest, err := verified.Digest()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &provisioningNode{dir: dir, cfg: loaded, keys: keys, policyPub: policyPub,
		policyPriv: policyPriv, policy: verified, policyRaw: policyRaw, policyDigest: policyDigest,
		rosterNodes: rosterNodes, rosterSigners: rosterSigners, roster: r, rosterRaw: rawRoster,
		senderCaller: senderCallerPriv, issueCaller: issueCallerPriv}
}

func (n *provisioningNode) provision(t *testing.T, roles ...delegationprovisioning.Role) {
	t.Helper()
	_, err := delegationprovisioning.Init(delegationprovisioning.InitOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, ExpectPolicyKID: identity.Fingerprint(n.policyPub),
		Roles: roles, Switches: delegationprovisioning.SwitchesFromConfig(n.cfg),
		StatusRuleID: n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	})
	if err != nil {
		t.Fatalf("provision %v: %v", roles, err)
	}
}

// activateSender installs a caller activation for rule-send so a node with the
// sender role can satisfy caller_activation_verified.
func (n *provisioningNode) activateSender(t *testing.T) {
	t.Helper()
	agent := "rep-" + n.cfg.NodeID
	der, err := x509.MarshalPKCS8PrivateKey(n.senderCaller)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := secretfile.Write(delegationcaller.CallerNextKeyPath(n.dir, agent), pemBytes, 0o600, secretfile.Key); err != nil {
		t.Fatal(err)
	}
	req, err := delegationcaller.RunRequest(delegationcaller.RequestOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign, Roster: n.roster,
		Agent: agent, RuleID: "rule-send", Reason: "register", Domain: "example.test",
		AfterInit: true,
	})
	if err != nil {
		t.Fatalf("caller request: %v", err)
	}
	candidate := *n.policy
	candidate.Sig = ""
	candidateRaw, err := jcs.Marshal(&candidate)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "caller-approval.json")
	approveOpts := delegationcaller.ApproveOptions{
		DataDir: n.dir, RequestRaw: req.Raw, CandidateRaw: candidateRaw,
		Roster: n.roster, RosterRaw: n.rosterRaw, PolicyPriv: n.policyPriv,
		OutputPaths: []string{output},
	}
	prep, err := delegationcaller.PrepareApproval(approveOpts)
	if err != nil {
		t.Fatalf("prepare approval: %v", err)
	}
	approveOpts.Confirm = prep.Digest
	approved, err := delegationcaller.Approve(approveOpts)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := delegationcaller.Activate(delegationcaller.ActivationOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
		PolicyPublicKey: n.policyPub, Roster: n.roster,
		ApprovalRaw: approved.ApprovalRaw, Reason: "register",
	}); err != nil {
		t.Fatalf("activate sender: %v", err)
	}
}

func (n *provisioningNode) storeOpts() delegationprovisioning.StoreOptions {
	return delegationprovisioning.StoreOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, PolicyDigest: n.policyDigest,
		Profile: "first", StatusRuleID: n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	}
}

func (n *provisioningNode) check() error {
	return checkDelegationProvisioning(n.dir, n.cfg, n.keys, nil)
}

func TestCheckDelegationProvisioningModes(t *testing.T) {
	un := newProvisioningNode(t, "n1")
	if err := un.check(); err != nil {
		t.Fatalf("unprovisioned check: %v", err)
	}
	sw := newProvisioningNode(t, "n1")
	sw.cfg.DelegationClockEnabled = true
	if err := sw.check(); !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("clock switch without manifest = %v", err)
	}
	st := newProvisioningNode(t, "n1")
	if err := os.MkdirAll(filepath.Join(st.dir, "protected"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.dir, "protected", "stray"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.check(); !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("stray artifact check = %v", err)
	}
	prov := newProvisioningNode(t, "n1")
	m, err := delegationprovisioning.NewManifest(prov.dir, prov.cfg.NodeID, prov.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindBegin, Profile: "first",
		Roles: []string{"S"}, PolicyKeyFingerprint: identity.Fingerprint(prov.policyPub),
		PolicyDigest:         prov.policyDigest,
		StagedRequestDigests: []string{}, IntendedStores: []string{"policy", "admin_audit", "intents"}}); err != nil {
		t.Fatal(err)
	}
	if err := prov.check(); !errors.Is(err, delegationprovisioning.ErrProvisioningIncomplete) {
		t.Fatalf("provisioning check = %v", err)
	}
	normal := newProvisioningNode(t, "n1")
	normal.provision(t, delegationprovisioning.RoleReceiver)
	if err := normal.check(); err != nil {
		t.Fatalf("normal check: %v", err)
	}
	oldKey := normal.cfg.DelegationPolicyKey
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	normal.cfg.DelegationPolicyKey = identity.SignKeyString(otherPub)
	if err := normal.check(); !errors.Is(err, delegationprovisioning.ErrPolicyKeyChanged) {
		t.Fatalf("changed policy key = %v, want policy_key_changed", err)
	}
	normal.cfg.DelegationPolicyKey = oldKey
	normal.cfg = &config.Config{NodeID: "n1", DelegationPolicyKey: oldKey}
	if err := os.RemoveAll(filepath.Join(normal.dir, "state", "delegation-admission")); err != nil {
		t.Fatal(err)
	}
	if err := normal.check(); !errors.Is(err, delegationprovisioning.ErrInconsistent) {
		t.Fatalf("deleted store with switches cleared = %v, want inconsistent", err)
	}
	extra := newProvisioningNode(t, "n1")
	extra.provision(t, delegationprovisioning.RoleSender)
	if err := os.MkdirAll(filepath.Join(extra.dir, "state", "delegation-audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := extra.check(); !errors.Is(err, delegationprovisioning.ErrInconsistent) {
		t.Fatalf("unrecorded store = %v, want inconsistent", err)
	}
}

func TestCheckDelegationProvisioningContainedReleasedRetired(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry delegationprovisioning.Entry
		mode  delegationprovisioning.Mode
	}{
		{"contained", delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-1"}, delegationprovisioning.ModeContained},
		{"released", delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainmentReleased}, delegationprovisioning.ModeReleased},
		{"retired", delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired}, delegationprovisioning.ModeRetired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newProvisioningNode(t, "n1")
			n.provision(t, delegationprovisioning.RoleSender)
			m, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == delegationprovisioning.ModeReleased {
				if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-1"}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.Append(tc.entry); err != nil {
				t.Fatal(err)
			}
			err = n.check()
			// Slice 5 replaces the slice-2 mode refusal with mode-correct
			// startup; a synthetic manifest entry without its lifecycle event is
			// now a storage integrity failure.
			if !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
				t.Fatalf("check = %v, want storage_integrity_failure for incomplete %s history", err, tc.mode)
			}
		})
	}
}

func TestCheckDelegationProvisioningOlderManifestPrefix(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	if err := n.check(); err != nil {
		t.Fatalf("established check: %v", err)
	}
	m, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	entries := m.Entries()
	dir, cp := filepath.Join(n.dir, "state", "delegation-admin-audit"), filepath.Join(n.dir, "protected", "delegation-admin-audit.head")
	records, err := delegationadminaudit.Inspect(dir, cp, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationprovisioning.VerifyLifecycleEvents(entries, records); err != nil {
		t.Fatalf("matching lifecycle events: %v", err)
	}
	if err := delegationprovisioning.VerifyLifecycleEvents(entries[:len(entries)-1], records); !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("older manifest prefix accepted: %v", err)
	}
}

func TestDaemonRunRefusesProvisioningAndContained(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m, err := delegationprovisioning.NewManifest(n.dir, n.cfg.NodeID, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindBegin, Profile: "first",
		Roles: []string{"S"}, PolicyKeyFingerprint: identity.Fingerprint(n.policyPub),
		PolicyDigest: n.policyDigest, StagedRequestDigests: []string{},
		IntendedStores: []string{"policy", "admin_audit", "intents"}}); err != nil {
		t.Fatal(err)
	}
	err = Run(ctx, n.dir, "test", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "provisioning_incomplete") {
		t.Fatalf("provisioning daemon Run = %v", err)
	}
	if _, err := delegationprovisioning.Init(delegationprovisioning.InitOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, ExpectPolicyKID: identity.Fingerprint(n.policyPub),
		Roles:        []delegationprovisioning.Role{delegationprovisioning.RoleSender},
		StatusRuleID: n.cfg.DelegationStatusRuleID, IssuerRuleID: n.cfg.DelegationIssuerRuleID,
	}); err != nil {
		t.Fatal(err)
	}
	m2, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-1"}); err != nil {
		t.Fatal(err)
	}
	err = Run(ctx, n.dir, "test", io.Discard)
	if !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("contained daemon Run with incomplete lifecycle history = %v, want storage_integrity_failure", err)
	}
}

func TestCheckDelegationProvisioningAdminAuditDeletion(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	for _, path := range []string{
		filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"),
	} {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.check(); !errors.Is(err, delegationprovisioning.ErrInconsistent) {
		t.Fatalf("deleted admin audit = %v, want inconsistent", err)
	}
}

func TestCheckDelegationProvisioningManifestNextDirectory(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleSender)
	next := delegationprovisioning.ManifestNextPath(n.dir)
	if err := os.Mkdir(next, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(next, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.check(); !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
		t.Fatalf("manifest .next directory = %v, want storage_integrity_failure", err)
	}
	if _, err := os.Stat(filepath.Join(next, "keep")); err != nil {
		t.Fatalf("unexpected directory was recursively removed: %v", err)
	}
}

func TestProvisionedStoresOpenWithRealLoaders(t *testing.T) {
	t.Run("issuer", func(t *testing.T) {
		n := newProvisioningNode(t, "n1")
		n.provision(t, delegationprovisioning.RoleIssuer)
		if err := n.check(); err != nil {
			t.Fatalf("recover/P6 before status load: %v", err)
		}
		n.cfg.ProtectionEnabled = true
		n.cfg.DelegationPolicyEnabled = true
		n.cfg.DelegationIssuerEnabled = true
		n.cfg.DelegationStatusEnabled = true
		prot, err := loadProtection(n.dir, n.cfg, n.keys)
		if err != nil {
			t.Fatalf("load protection: %v", err)
		}
		policy, err := loadDelegationPolicy(n.dir, n.cfg, n.keys)
		if err != nil {
			t.Fatalf("load policy: %v", err)
		}
		kr, err := n.cfg.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(n.dir, kr)
		if err != nil {
			t.Fatal(err)
		}
		node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, protection: prot, delegationPolicy: policy}
		status, err := node.loadDelegationStatus()
		if err != nil {
			t.Fatalf("load status: %v", err)
		}
		t.Cleanup(func() { _ = status.Close() })
		issuance, rule, err := node.loadDelegationIssuance()
		if err != nil {
			t.Fatalf("load issuance: %v", err)
		}
		t.Cleanup(func() { _ = issuance.Close() })
		if rule.RuleID != "rule-issue" || status == nil {
			t.Fatalf("issuer loaders returned rule %+v", rule)
		}
	})
	t.Run("receiver", func(t *testing.T) {
		n := newProvisioningNode(t, "n1")
		n.provision(t, delegationprovisioning.RoleReceiver)
		n.cfg.ProtectionEnabled = true
		n.cfg.DelegationPolicyEnabled = true
		n.cfg.DelegationReceiverEnabled = true
		n.cfg.DelegationClockEnabled = true
		n.cfg.DelegationClockUncertaintyMS = 2000
		forceClockSynchronized(t, true)
		prot, err := loadProtection(n.dir, n.cfg, n.keys)
		if err != nil {
			t.Fatalf("load protection: %v", err)
		}
		policy, err := loadDelegationPolicy(n.dir, n.cfg, n.keys)
		if err != nil {
			t.Fatalf("load policy: %v", err)
		}
		kr, err := n.cfg.Keyring()
		if err != nil {
			t.Fatal(err)
		}
		rs, err := roster.OpenStore(n.dir, kr)
		if err != nil {
			t.Fatal(err)
		}
		node := &Node{dataDir: n.dir, cfg: n.cfg, keys: n.keys, rs: rs, protection: prot, delegationPolicy: policy}
		if err := node.loadDelegationReceiver(); err != nil {
			t.Fatalf("load receiver: %v", err)
		}
		t.Cleanup(func() {
			_ = node.delegationAdmission.Close()
			_ = node.delegationAvailability.Close()
			_ = node.delegationAudit.Close()
		})
		if err := node.loadDelegationClock(); err != nil {
			t.Fatalf("load clock: %v", err)
		}
		t.Cleanup(func() { _ = node.delegationClock.Close() })
		if node.delegationAdmission == nil || node.delegationAvailability == nil || node.delegationAudit == nil || node.delegationClock == nil {
			t.Fatal("receiver loaders did not open every store")
		}
	})
}

func TestInitRequiresPolicyAndPlatform(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	opts := delegationprovisioning.InitOptions{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign, PolicyPublicKey: n.policyPub,
		PolicyRaw: n.policyRaw, Policy: n.policy, ExpectPolicyKID: identity.Fingerprint(n.policyPub),
		Roles: []delegationprovisioning.Role{delegationprovisioning.RoleSender},
	}
	restore := delegationclock.SetOSClockForTest(nil, false)
	if _, err := delegationprovisioning.Init(opts); !errors.Is(err, delegationclock.ErrNoClockReader) {
		t.Fatalf("unsupported platform init = %v, want ErrNoClockReader", err)
	}
	restore()
	if _, err := os.Stat(delegationprovisioning.ManifestPath(n.dir)); !os.IsNotExist(err) {
		t.Fatalf("unsupported platform wrote manifest: %v", err)
	}
}

func TestDaemonStartupRefusesChangedRosterPolicyMismatch(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleSender)
	kr, err := n.cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(n.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDelegationRosterBinding(n.dir, n.cfg, n.keys, rs, n.policy); err != nil {
		t.Fatalf("startup roster binding with unchanged roster: %v", err)
	}
	// Install a successor roster whose content no longer matches the policy
	// roster pins (seq 1 / old digest).
	nodes := make([]roster.Node, len(n.rosterNodes))
	copy(nodes, n.rosterNodes)
	for i := range nodes {
		nodes[i].Agents = append([]string(nil), n.rosterNodes[i].Agents...)
		if nodes[i].ID == "hub1" {
			nodes[i].Agents = append(nodes[i].Agents, "extra-agent")
		}
	}
	_, currentRaw := rs.Current()
	nextRaw, err := roster.Sign(&roster.Roster{Nodes: nodes}, n.rosterSigners, currentRaw, nil)
	if err != nil {
		t.Fatalf("sign successor roster: %v", err)
	}
	if ok, err := rs.Install(nextRaw, nil); err != nil || !ok {
		t.Fatalf("install successor roster: ok=%v err=%v", ok, err)
	}
	if r, _ := rs.Current(); r == nil || r.Seq != 2 {
		t.Fatalf("successor roster not current: %+v", r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = Run(ctx, n.dir, "test", io.Discard)
	if err == nil {
		t.Fatal("daemon start succeeded with roster changed away from policy pins")
	}
	if !errors.Is(err, delegationprovisioning.ErrPolicyKeyChanged) && !errors.Is(err, delegationprovisioning.ErrInconsistent) {
		t.Fatalf("startup roster mismatch = %v, want policy_key_changed or inconsistent", err)
	}
}

func daemonStorageSnapshot(t *testing.T, dataDir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, sub := range []string{"protected", "state"} {
		root := filepath.Join(dataDir, sub)
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(dataDir, path)
			if err != nil {
				return err
			}
			out[rel] = string(raw)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestDaemonStartupCorruptAuditLeavesManifestAndStoresUnchanged(t *testing.T) {
	for _, nextMode := range []string{"promotable", "discardable"} {
		for _, auditMode := range []string{"corrupt", "rolled_back"} {
			t.Run(nextMode+"/"+auditMode, func(t *testing.T) {
				n := newProvisioningNode(t, "n1")
				n.provision(t, delegationprovisioning.RoleSender)
				curPath := delegationprovisioning.ManifestPath(n.dir)
				nextPath := delegationprovisioning.ManifestNextPath(n.dir)
				origCur, err := os.ReadFile(curPath)
				if err != nil {
					t.Fatal(err)
				}
				switch nextMode {
				case "promotable":
					m, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-1"}); err != nil {
						t.Fatal(err)
					}
					nextRaw, err := os.ReadFile(curPath)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(curPath, origCur, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(nextPath, nextRaw, 0o600); err != nil {
						t.Fatal(err)
					}
				case "discardable":
					if err := os.WriteFile(nextPath, []byte(`{"stray":true}`), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				adminDir := filepath.Join(n.dir, "state", "delegation-admin-audit")
				adminCP := filepath.Join(n.dir, "protected", "delegation-admin-audit.head")
				journalPath := filepath.Join(adminDir, "admin.journal")
				switch auditMode {
				case "corrupt":
					raw, err := os.ReadFile(journalPath)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(journalPath, append(raw, []byte("corrupt\n")...), 0o600); err != nil {
						t.Fatal(err)
					}
				case "rolled_back":
					oldJournal, err := os.ReadFile(journalPath)
					if err != nil {
						t.Fatal(err)
					}
					stream, err := delegationadminaudit.Open(adminDir, adminCP, n.keys.Sign)
					if err != nil {
						t.Fatal(err)
					}
					ev := &delegationadminaudit.Event{
						V: 1, Type: delegationadminaudit.EventType, EventID: ids.UUIDv7(), EventTime: ids.Now(),
						ReceiverNode: n.cfg.NodeID, ActorKID: n.keys.KeyID(), Kind: "integrity_failure",
						Domain: "protected-delegation", Reason: "injected",
						DetailDigest: "sha256:" + strings.Repeat("00", 32),
					}
					if _, err := stream.Append(*ev); err != nil {
						_ = stream.Close()
						t.Fatal(err)
					}
					if err := stream.Close(); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(journalPath, oldJournal, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before := daemonStorageSnapshot(t, n.dir)
				err = Run(context.Background(), n.dir, "test", io.Discard)
				if err == nil || !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
					t.Fatalf("daemon startup with %s audit = %v, want storage_integrity_failure", auditMode, err)
				}
				after := daemonStorageSnapshot(t, n.dir)
				if len(before) != len(after) {
					t.Fatalf("storage file count changed: before %d after %d", len(before), len(after))
				}
				for name, want := range before {
					if got, ok := after[name]; !ok || got != want {
						t.Fatalf("storage file %s changed during refused startup", name)
					}
				}
				if _, err := os.Stat(nextPath); err != nil {
					t.Fatalf("manifest .next was not preserved: %v", err)
				}
			})
		}
	}
}

func TestDaemonStartupMissingAdminAuditEstablishedRefusesBeforeManifestChange(t *testing.T) {
	for _, nextMode := range []string{"promotable", "discardable"} {
		t.Run(nextMode, func(t *testing.T) {
			n := newProvisioningNode(t, "n1")
			n.provision(t, delegationprovisioning.RoleSender)
			curPath := delegationprovisioning.ManifestPath(n.dir)
			nextPath := delegationprovisioning.ManifestNextPath(n.dir)
			origCur, err := os.ReadFile(curPath)
			if err != nil {
				t.Fatal(err)
			}
			switch nextMode {
			case "promotable":
				m, err := delegationprovisioning.Open(n.dir, n.cfg.NodeID, n.keys.Sign)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindContainment, RuleID: "rule-1"}); err != nil {
					t.Fatal(err)
				}
				nextRaw, err := os.ReadFile(curPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(curPath, origCur, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(nextPath, nextRaw, 0o600); err != nil {
					t.Fatal(err)
				}
			case "discardable":
				if err := os.WriteFile(nextPath, []byte(`{"stray":true}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			adminDir := filepath.Join(n.dir, "state", "delegation-admin-audit")
			adminCP := filepath.Join(n.dir, "protected", "delegation-admin-audit.head")
			if err := os.RemoveAll(adminDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(adminCP); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			before := daemonStorageSnapshot(t, n.dir)
			err = Run(context.Background(), n.dir, "test", io.Discard)
			if err == nil || !errors.Is(err, delegationprovisioning.ErrStorageIntegrityFailure) {
				t.Fatalf("daemon startup with total admin audit loss = %v, want storage_integrity_failure", err)
			}
			if !errors.Is(err, delegationprovisioning.ErrInconsistent) {
				t.Fatalf("daemon startup with total admin audit loss = %v, want inconsistent", err)
			}
			after := daemonStorageSnapshot(t, n.dir)
			if len(before) != len(after) {
				t.Fatalf("storage file count changed: before %d after %d", len(before), len(after))
			}
			for name, want := range before {
				if got, ok := after[name]; !ok || got != want {
					t.Fatalf("storage file %s changed during refused startup", name)
				}
			}
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("manifest .next was not preserved: %v", err)
			}
		})
	}
}
