package delegationrecovery

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationissuance"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type recFixture struct {
	dir          string
	nodeID       string
	key          ed25519.PrivateKey
	keyID        string
	policyKey    ed25519.PrivateKey
	policyPub    ed25519.PublicKey
	policy       *delegationpolicy.Policy
	policyRaw    []byte
	policyDigest string
	cfg          *config.Config
	roles        []delegationprovisioning.Role
}

func newRecFixture(t *testing.T, id string, roles ...delegationprovisioning.Role) *recFixture {
	return newRecFixtureWith(t, id, nil, roles...)
}

func newRecFixtureWith(t *testing.T, id string, mutate func(*delegationpolicy.Policy, *config.Config), roles ...delegationprovisioning.Role) *recFixture {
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
		NodeID: id, APIAddr: "127.0.0.1:7442",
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
	nodes := []roster.Node{
		{ID: id, SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
			Agents: []string{"rep-" + id, "dest-" + id}},
		{ID: "peer1", SignKey: peerKey(), Agents: []string{"dest-peer1", "dest-peer1b"}},
		{ID: "peer2", SignKey: peerKey(), Agents: []string{"rep-peer2", "rep-peer2b"}},
		{ID: "hub1", SignKey: peerKey()},
		{ID: "hub2", SignKey: peerKey()},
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
		t.Fatalf("install roster: ok=%v err=%v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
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
				SubjectNode: id, SubjectAgent: "rep-" + id, CallerKey: ruleKey(), RepresentedAgent: "rep-" + id,
				AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1", StatusKey: ruleKey()},
			{RuleID: "rule-issue", Enabled: true, Issuer: id, IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2",
				AudienceNode: "peer1", DestinationAgent: "dest-peer1b", Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: id, StatusKey: ruleKey()},
			{RuleID: "rule-recv", Enabled: true, Issuer: "hub2", IssuerKey: ruleKey(),
				SubjectNode: "peer2", SubjectAgent: "rep-peer2b", CallerKey: ruleKey(), RepresentedAgent: "rep-peer2b",
				AudienceNode: id, DestinationAgent: "dest-" + id, Operation: "send.text", MessageKind: "msg.text",
				MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub2", StatusKey: ruleKey()},
		},
	}
	if mutate != nil {
		mutate(policy, cfg)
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
	if err := os.WriteFile(filepath.Join(dir, "config.json"), mustJSON(t, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := &recFixture{dir: dir, nodeID: id, key: keys.Sign, keyID: keys.KeyID(),
		policyKey: policyPriv, policyPub: policyPub, policy: verified, policyRaw: policyRaw,
		policyDigest: policyDigest, cfg: loaded, roles: roles}
	f.provision(t)
	return f
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *recFixture) initOpts() delegationprovisioning.InitOptions {
	return delegationprovisioning.InitOptions{
		DataDir: f.dir, NodeID: f.nodeID, NodeKey: f.key, PolicyPublicKey: f.policyPub,
		PolicyRaw: f.policyRaw, Policy: f.policy, ExpectPolicyKID: identity.Fingerprint(f.policyPub),
		Roles: f.roles, Switches: delegationprovisioning.SwitchesFromConfig(f.cfg),
		StatusRuleID: f.cfg.DelegationStatusRuleID, IssuerRuleID: f.cfg.DelegationIssuerRuleID,
	}
}

func (f *recFixture) provision(t *testing.T) {
	t.Helper()
	if _, err := delegationprovisioning.Init(f.initOpts()); err != nil {
		t.Fatalf("provision: %v", err)
	}
}

func (f *recFixture) recoverOpts() Options {
	return Options{
		DataDir: f.dir, NodeID: f.nodeID, NodeKey: f.key, PolicyPublicKey: f.policyPub,
		StatusRuleID: f.cfg.DelegationStatusRuleID, IssuerRuleID: f.cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(f.cfg),
	}
}

func adminRecords(t *testing.T, f *recFixture) []delegationadminaudit.Record {
	t.Helper()
	dir, cp := storePaths(f.dir, labelAdminAudit)
	recs, err := delegationadminaudit.Inspect(dir, cp, f.key)
	if err != nil {
		t.Fatalf("inspect admin audit: %v", err)
	}
	return recs
}

func countKind(records []delegationadminaudit.Record, kind string) int {
	n := 0
	for _, r := range records {
		if r.Event.Kind == kind {
			n++
		}
	}
	return n
}

func countPolicySeq(records []delegationadminaudit.Record, seq uint64) int {
	n := 0
	for _, r := range records {
		if r.Event.Kind == "policy_installation" && r.Event.PolicySeq == seq {
			n++
		}
	}
	return n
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

func zeroDigest() string { return "sha256:" + strings.Repeat("00", 32) }

func makeAdminAhead(t *testing.T, f *recFixture) *delegationadminaudit.Inspection {
	t.Helper()
	dir, cp := storePaths(f.dir, labelAdminAudit)
	s, err := delegationadminaudit.Open(dir, cp, f.key)
	if err != nil {
		t.Fatal(err)
	}
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: ids.UUIDv7(), EventTime: ids.Now(),
		ReceiverNode: f.nodeID, ActorKID: f.keyID, Kind: "integrity_failure",
		Domain: "protected-delegation", Reason: "injected_journal_sync", DetailDigest: zeroDigest(),
	}
	if _, err := ev.Canonical(); err != nil {
		t.Fatal(err)
	}
	crash := errors.New("crash after journal sync")
	triggered := false
	restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error {
		if !triggered {
			triggered = true
			return crash
		}
		return nil
	})
	_, err = s.Append(*ev)
	restore()
	if !errors.Is(err, crash) || !triggered {
		t.Fatalf("append = %v triggered=%v", err, triggered)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if !insp.Ahead {
		t.Fatal("admin audit is not ahead after injected crash")
	}
	return insp
}

func TestAdminSelfRecoveryCrashEachStepOneEvent(t *testing.T) {
	f := newRecFixture(t, "n1", delegationprovisioning.RoleSender)
	before := makeAdminAhead(t, f)
	wantToSeq := before.CheckpointSeq + 1
	if before.HeadSeq != wantToSeq {
		t.Fatalf("head=%d to=%d", before.HeadSeq, wantToSeq)
	}
	crash := errors.New("crash")
	steps := []struct {
		name string
		fn   func()
	}{
		{"after pending write", func() {
			faultAfterPendingWrite = func(store string, ev *delegationadminaudit.Event) error {
				if store == labelAdminAudit {
					return crash
				}
				return nil
			}
		}},
		{"after checkpoint republication", func() {
			faultAfterStoreRecovered = func(store string, ev *delegationadminaudit.Event) error {
				if store == labelAdminAudit {
					return crash
				}
				return nil
			}
		}},
		{"after event append", func() {
			faultAfterRecoveryEventAppend = func(store string, ev *delegationadminaudit.Event) error {
				if store == labelAdminAudit {
					return crash
				}
				return nil
			}
		}},
		{"before pending removal", func() {
			faultBeforePendingRemoval = func(store string, ev *delegationadminaudit.Event) error {
				if store == labelAdminAudit {
					return crash
				}
				return nil
			}
		}},
	}
	var capturedID, capturedDigest, capturedRaw string
	for _, step := range steps {
		faultAfterPendingWrite, faultAfterStoreRecovered, faultAfterRecoveryEventAppend, faultBeforePendingRemoval = nil, nil, nil, nil
		step.fn()
		_, err := RecoverAdmin(f.recoverOpts())
		faultAfterPendingWrite, faultAfterStoreRecovered, faultAfterRecoveryEventAppend, faultBeforePendingRemoval = nil, nil, nil, nil
		if !errors.Is(err, crash) {
			t.Fatalf("%s: recover = %v, want crash", step.name, err)
		}
		pending, perr := delegationwriteahead.ReadAll(f.dir, f.key)
		if perr != nil || len(pending) != 1 {
			t.Fatalf("%s: pending = %d, %v; want 1", step.name, len(pending), perr)
		}
		p := pending[0]
		if p.Record.Locator.Type != delegationwriteahead.LocatorRecovery || p.Record.Locator.Store != labelAdminAudit {
			t.Fatalf("%s: pending locator = %+v", step.name, p.Record.Locator)
		}
		wantID, werr := delegationadminaudit.StorageRecoveryEventID(f.nodeID, labelAdminAudit,
			p.Record.Locator.ToSeq, p.Record.Locator.ToDigest, p.Event.EventTime)
		if werr != nil || p.Event.EventID != wantID {
			t.Fatalf("%s: event id formula = %s want %s (%v)", step.name, p.Event.EventID, wantID, werr)
		}
		rawFile, rerr := os.ReadFile(p.Path)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if capturedID == "" {
			capturedID, capturedDigest, capturedRaw = p.Event.EventID, p.Digest, string(rawFile)
		} else {
			if p.Event.EventID != capturedID || p.Digest != capturedDigest || string(rawFile) != capturedRaw {
				t.Fatalf("%s: pending event changed across crash: id %s/%s digest %s/%s", step.name, p.Event.EventID, capturedID, p.Digest, capturedDigest)
			}
		}
	}
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("final recover: %v", err)
	}
	recs := adminRecords(t, f)
	n := 0
	for _, r := range recs {
		if r.Event.Kind == "storage_recovery" && r.Event.EventID == capturedID {
			n++
			d, derr := r.Event.Digest()
			if derr != nil || d != capturedDigest {
				t.Fatalf("recovered event digest = %s want %s (%v)", d, capturedDigest, derr)
			}
		}
	}
	if n != 1 {
		t.Fatalf("identical storage_recovery events = %d, want 1", n)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after recovery = %d, %v", len(pending), err)
	}
}

func TestAdminSelfRecoveryNonPrefixToRefuses(t *testing.T) {
	f := newRecFixture(t, "n1", delegationprovisioning.RoleSender)
	insp := makeAdminAhead(t, f)
	evTime := ids.Now()
	badTo := "sha256:" + strings.Repeat("ab", 32)
	wantDigest := badTo
	ev, err := delegationadminaudit.NewStorageRecoveryEvent(f.nodeID, f.keyID, labelAdminAudit,
		insp.HeadSeq, wantDigest, evTime, "startup_recovery")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorRecovery, Store: labelAdminAudit,
		FromSeq: insp.CheckpointSeq, FromDigest: insp.CheckpointDigest,
		ToSeq: insp.HeadSeq, ToDigest: wantDigest,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	_, err = RecoverAdmin(f.recoverOpts())
	if err == nil || !errors.Is(err, ErrStorageIntegrityFailure) || !strings.Contains(err.Error(), "prefix") {
		t.Fatalf("recover with non-prefix to = %v, want storage_integrity_failure naming prefix", err)
	}
	// The pending record and journal/checkpoint are unchanged by the refusal.
	after := snapshotTree(t, f.dir)
	for name, want := range before {
		if name == "run/daemon.lock" || strings.HasPrefix(name, "protected/admin-pending/") && strings.HasSuffix(name, ".tmp") {
			continue
		}
		if after[name] != want {
			t.Fatalf("%s changed on non-prefix refusal", name)
		}
	}
}

func TestCorruptAuditRefusesAllRecoveryWithoutMutation(t *testing.T) {
	f := newRecFixture(t, "n1", delegationprovisioning.RoleSender)
	makeAdminAhead(t, f)
	// Append an invalid fragment to the admin audit journal.
	dir, _ := storePaths(f.dir, labelAdminAudit)
	jpath := filepath.Join(dir, "admin.journal")
	raw, err := os.ReadFile(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jpath, append(raw, []byte("not-json\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, delegationadminaudit.ErrCorrupt) {
		t.Fatalf("recover corrupt audit = %v, want ErrCorrupt", err)
	}
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("recover corrupt audit = %v, want storage_integrity_failure", err)
	}
	assertSnapshotEqual(t, before, snapshotTree(t, f.dir))
}

func successorPolicy(t *testing.T, f *recFixture) []byte {
	t.Helper()
	head, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	next := *f.policy
	next.Seq = 2
	next.Prev = head
	next.IssuedAt = ids.Format(now)
	next.NotAfter = ids.Format(now.Add(24 * time.Hour))
	raw, err := delegationpolicy.Sign(&next, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestInstallAuditedFourFaultPointsAndSuccessorP4(t *testing.T) {
	points := []struct {
		point         delegationpolicy.InstallFaultPoint
		wantInstalled bool
		wantRecovery  bool
	}{
		{delegationpolicy.InstallFaultAfterPendingWrite, false, false},
		{delegationpolicy.InstallFaultAfterDocumentWrite, true, true},
		{delegationpolicy.InstallFaultAfterCheckpoint, true, false},
		{delegationpolicy.InstallFaultAfterEventAppend, true, false},
		{delegationpolicy.InstallFaultBeforePendingRemoval, true, false},
	}
	for _, tc := range points {
		t.Run(string(tc.point), func(t *testing.T) {
			f := newRecFixture(t, "n1", delegationprovisioning.RoleSender)
			succRaw := successorPolicy(t, f)
			succ, err := delegationpolicy.Verify(succRaw, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			dir, cp := storePaths(f.dir, labelPolicy)
			ps, err := delegationpolicy.OpenStore(dir, cp, f.key, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			adminDir, adminCP := storePaths(f.dir, labelAdminAudit)
			audit, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
			if err != nil {
				t.Fatal(err)
			}
			crash := errors.New("install crash")
			restore := delegationpolicy.InjectInstallFault(tc.point, func(*delegationpolicy.Policy) error { return crash })
			_, err = ps.InstallAudited(audit, succRaw, "operator_install")
			restore()
			_ = ps.Close()
			_ = audit.Close()
			if !errors.Is(err, crash) {
				t.Fatalf("install fault = %v, want crash", err)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("recover after %s: %v", tc.point, err)
			}
			insp, err := delegationpolicy.Inspect(dir, cp, f.key, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantInstalled {
				if insp.Seq != 2 {
					t.Fatalf("policy seq = %d, want 2", insp.Seq)
				}
				d, _ := succ.Digest()
				if insp.Head == nil {
					t.Fatal("missing policy head")
				}
				hd, _ := insp.Head.Digest()
				if hd != d {
					t.Fatalf("head digest = %s want %s", hd, d)
				}
			} else if insp.Seq != 1 {
				t.Fatalf("policy seq = %d, want 1 (absent successor)", insp.Seq)
			}
			recs := adminRecords(t, f)
			wantEvents := 0
			if tc.wantInstalled {
				wantEvents = 1
			}
			if got := countPolicySeq(recs, 2); got != wantEvents {
				t.Fatalf("policy_installation seq2 events = %d, want %d", got, wantEvents)
			}
			wantRec := 0
			if tc.wantRecovery {
				wantRec = 1
			}
			if got := countKind(recs, "storage_recovery"); got != wantRec {
				t.Fatalf("storage_recovery events = %d, want %d", got, wantRec)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending = %d, %v", len(pending), err)
			}
			// A second recovery is a no-op.
			before := len(adminRecords(t, f))
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("second recover: %v", err)
			}
			if after := len(adminRecords(t, f)); after != before {
				t.Fatalf("second recovery appended %d events", after-before)
			}
		})
	}
}

func TestInterruptedGenesisInstallRefusesStartUntilInitCompletes(t *testing.T) {
	points := []delegationpolicy.InstallFaultPoint{
		delegationpolicy.InstallFaultAfterPendingWrite,
		delegationpolicy.InstallFaultAfterDocumentWrite,
		delegationpolicy.InstallFaultAfterCheckpoint,
		delegationpolicy.InstallFaultAfterEventAppend,
		delegationpolicy.InstallFaultBeforePendingRemoval,
	}
	for _, point := range points {
		t.Run(string(point), func(t *testing.T) {
			dir := t.TempDir()
			capPub, capPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			matePub, matePriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{NodeID: "n1", APIAddr: "127.0.0.1:7442",
				CoordinatorKey: identity.SignKeyString(capPub), MateKey: identity.SignKeyString(matePub),
				DelegationIssuerRuleID: "rule-issue", DelegationStatusRuleID: "rule-issue"}
			if err := config.Init(dir, cfg); err != nil {
				t.Fatal(err)
			}
			keys, err := identity.Init(dir, "n1")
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
			rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
				{ID: "n1", SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
					Agents: []string{"rep-n1", "dest-n1"}},
				{ID: "peer1", SignKey: peerKey(), Agents: []string{"dest-peer1", "dest-peer1b"}},
				{ID: "peer2", SignKey: peerKey(), Agents: []string{"rep-peer2", "rep-peer2b"}},
				{ID: "hub1", SignKey: peerKey()}, {ID: "hub2", SignKey: peerKey()},
			}}, []roster.Signer{{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv}}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			kr, _ := cfg.Keyring()
			rs, _ := roster.OpenStore(dir, kr)
			if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
				t.Fatalf("roster install: %v %v", ok, err)
			}
			r, _ := rs.Current()
			rosterDigest, _ := roster.Hash(rawRoster)
			ruleKey := func() string {
				p, _, _ := ed25519.GenerateKey(rand.Reader)
				return identity.SignKeyString(p)
			}
			policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
			now := time.Now().UTC()
			policy := &delegationpolicy.Policy{
				V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
				Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
				IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
				KeyID: identity.Fingerprint(policyPub),
				Rules: []delegationpolicy.Rule{{
					RuleID: "rule-send", Enabled: true, Issuer: "hub1", IssuerKey: ruleKey(),
					SubjectNode: "n1", SubjectAgent: "rep-n1", CallerKey: ruleKey(), RepresentedAgent: "rep-n1",
					AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text", MessageKind: "msg.text",
					MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1", StatusKey: ruleKey(),
				}},
			}
			policyRaw, err := delegationpolicy.Sign(policy, policyPriv)
			if err != nil {
				t.Fatal(err)
			}
			verified, _ := delegationpolicy.Verify(policyRaw, policyPub)
			cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
			if err := os.WriteFile(filepath.Join(dir, "config.json"), mustJSON(t, cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, _ := config.Load(dir)
			f := &recFixture{dir: dir, nodeID: "n1", key: keys.Sign, keyID: keys.KeyID(),
				policyKey: policyPriv, policyPub: policyPub, policy: verified, policyRaw: policyRaw,
				cfg: loaded, roles: []delegationprovisioning.Role{delegationprovisioning.RoleSender}}
			f.policyDigest, _ = verified.Digest()
			crash := errors.New("install crash")
			restore := delegationpolicy.InjectInstallFault(point, func(*delegationpolicy.Policy) error { return crash })
			_, err = delegationprovisioning.Init(f.initOpts())
			restore()
			if !errors.Is(err, crash) {
				t.Fatalf("init fault = %v, want crash", err)
			}
			if _, err := Run(f.recoverOpts()); !errors.Is(err, delegationprovisioning.ErrProvisioningIncomplete) {
				t.Fatalf("startup on interrupted genesis = %v, want provisioning_incomplete", err)
			}
			res, err := delegationprovisioning.Init(f.initOpts())
			if err != nil {
				t.Fatalf("resume init: %v", err)
			}
			if res.Mode != delegationprovisioning.ModeNormal {
				t.Fatalf("mode = %s, want normal", res.Mode)
			}
			recs := adminRecords(t, f)
			if got := countKind(recs, "policy_installation"); got != 1 {
				t.Fatalf("policy_installation events = %d, want 1", got)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending = %d, %v", len(pending), err)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("recover after init: %v", err)
			}
		})
	}
}

func statusCfgForTest(t *testing.T, f *recFixture) delegationstatus.Config {
	t.Helper()
	p := f.policy
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Enabled && r.Issuer == f.nodeID && r.StatusNode == f.nodeID {
			pub, err := identity.ParseSignKey(r.StatusKey)
			if err != nil {
				t.Fatal(err)
			}
			return delegationstatus.Config{Domain: p.Domain, Issuer: r.Issuer, RuleID: r.RuleID,
				StatusNode: r.StatusNode, StatusKID: identity.Fingerprint(pub)}
		}
	}
	t.Fatal("no issuer status rule")
	return delegationstatus.Config{}
}

func newTestCredential(t *testing.T, cfg delegationstatus.Config, requestID string) ([]byte, string) {
	t.Helper()
	now := time.Now().UTC()
	c := credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Domain: cfg.Domain, Issuer: cfg.Issuer, RuleID: cfg.RuleID,
		IssuerKID: "sha256:" + strings.Repeat("b", 32), CallerKID: "sha256:" + strings.Repeat("c", 32),
		SubjectNode: "origin", SubjectAgent: "caller", RepresentedAgent: "sender",
		AudienceNode: "receiver", DestinationNode: "receiver", DestinationAgent: "inbox",
		RosterSeq: 1, RosterDigest: zeroDigest(), PolicySeq: 1, PolicyDigest: zeroDigest(),
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text", SingleUse: true,
		RequestID: requestID, ActionDigest: zeroDigest(),
		IssuedAt: ids.Format(now.Add(-time.Minute)), NotBefore: ids.Format(now), NotAfter: ids.Format(now.Add(7 * time.Second)),
		Sig: base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	canon, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	return raw, "sha256:" + fmtHex(sum[:])
}

func fmtHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0xf]
	}
	return string(out)
}

func makeStatusAhead(t *testing.T, f *recFixture, register bool, requestID string) (credID, credDigest string) {
	t.Helper()
	cfg := statusCfgForTest(t, f)
	dir, cp := storePaths(f.dir, labelStatus)
	oldCP, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	s, err := delegationstatus.OpenStore(dir, cp, f.key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if register {
		raw, _ := newTestCredential(t, cfg, requestID)
		rec, err := s.RegisterCredential(raw)
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		credID, credDigest = rec.ID, rec.CredentialDigest
	} else {
		if err := s.SetRuleEnabled(false); err != nil {
			s.Close()
			t.Fatal(err)
		}
		credID = ids.UUIDv7()
		credDigest = zeroDigest()
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationstatus.InspectRecovery(dir, cp, f.key)
	if err != nil || !insp.Ahead {
		t.Fatalf("status ahead inspection: %+v %v", insp, err)
	}
	return credID, credDigest
}

func makeIssuanceAhead(t *testing.T, f *recFixture, requestID string) {
	t.Helper()
	cfg := statusCfgForTest(t, f)
	dir, cp := storePaths(f.dir, labelIssuance)
	oldCP, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	s, err := delegationissuance.OpenStore(dir, cp, f.key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	requestDigest := zeroDigest()
	actionDigest := zeroDigest()
	ch := &delegationexchange.IssueChallenge{
		V: delegationexchange.Version, Type: delegationexchange.IssueChallengeType,
		Domain: cfg.Domain, Issuer: f.nodeID, IssuerKID: "sha256:" + strings.Repeat("1a", 16),
		SubjectNode: "origin", SubjectAgent: "caller", CallerKID: "sha256:" + strings.Repeat("1a", 16),
		RuleID: cfg.RuleID, RequestDigest: requestDigest, RequestID: requestID, ActionDigest: actionDigest,
		RosterSeq: 1, RosterDigest: zeroDigest(), PolicySeq: 1, PolicyDigest: zeroDigest(),
		ClientNonce: strings.Repeat("ef", 32), Challenge: strings.Repeat("12", 32),
		IssuedAt: ids.Format(now.Add(-time.Second)), NotAfter: ids.Format(now.Add(20 * time.Second)),
	}
	if err := s.RecordChallenge(ch); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.ConsumeChallenge(ch.Challenge, requestID, now); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if _, _, err := s.RecordIssuance(requestID, requestDigest, ch.Challenge, actionDigest, now); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationissuance.InspectRecovery(dir, cp, f.key)
	if err != nil || !insp.Ahead {
		t.Fatalf("issuance ahead inspection: %+v %v", insp, err)
	}
}

func writeIssuancePending(t *testing.T, f *recFixture, requestID, credID, credDigest string) string {
	t.Helper()
	ev := &delegationadminaudit.Event{
		V: 1, Type: delegationadminaudit.EventType, EventID: ids.UUIDv7(), EventTime: ids.Now(),
		ReceiverNode: f.nodeID, ActorKID: f.keyID, Kind: "credential_issuance",
		Domain: f.policy.Domain, SubjectNode: "origin", SubjectAgent: "caller",
		CredentialID: credID, DetailDigest: credDigest, Reason: "credential_issuance",
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{Type: delegationwriteahead.LocatorIssuance, RequestID: requestID}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	return rec.EventID
}

func setupAheadIssuer(t *testing.T, registered bool) (*recFixture, string, string) {
	t.Helper()
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	reqID := ids.UUIDv7()
	credID, credDigest := makeStatusAhead(t, f, registered, reqID)
	makeIssuanceAhead(t, f, reqID)
	evID := writeIssuancePending(t, f, reqID, credID, credDigest)
	return f, reqID, evID
}

func assertIssuanceRecovered(t *testing.T, f *recFixture, registered bool, reqID, credEvID string) {
	t.Helper()
	dir, cp := storePaths(f.dir, labelStatus)
	if insp, err := delegationstatus.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
		t.Fatalf("status after recovery: %+v %v", insp, err)
	}
	dir, cp = storePaths(f.dir, labelIssuance)
	if insp, err := delegationissuance.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
		t.Fatalf("issuance after recovery: %+v %v", insp, err)
	}
	recs := adminRecords(t, f)
	if got := countKind(recs, "storage_recovery"); got != 2 {
		t.Fatalf("storage_recovery events = %d, want 2", got)
	}
	credEvents := 0
	for _, r := range recs {
		if r.Event.Kind == "credential_issuance" {
			credEvents++
			if r.Event.EventID != credEvID {
				t.Fatalf("credential event id = %s want %s", r.Event.EventID, credEvID)
			}
		}
	}
	if credEvents != 1 {
		t.Fatalf("credential_issuance events = %d, want 1", credEvents)
	}
	wantIntegrity := 0
	if !registered {
		wantIntegrity = 1
	}
	if got := countKind(recs, "integrity_failure"); got != wantIntegrity {
		t.Fatalf("integrity_failure events = %d, want %d", got, wantIntegrity)
	}
	if !registered {
		found := false
		for _, r := range recs {
			if r.Event.Kind == "integrity_failure" && r.Event.Reason == "committed_unregistered" {
				found = true
			}
		}
		if !found {
			t.Fatal("missing committed_unregistered integrity_failure event")
		}
	}
	// The issuance lookup found the committed request.
	issDir, issCP := storePaths(f.dir, labelIssuance)
	iss, err := delegationissuance.OpenStore(issDir, issCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := iss.LookupIssuance(reqID)
	iss.Close()
	if err != nil || rec == nil {
		t.Fatalf("issuance lookup after recovery: %v %v", rec, err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after recovery = %d, %v", len(pending), err)
	}
}

func TestStatusIssuanceBothAheadWithPendingCredential(t *testing.T) {
	for _, registered := range []bool{true, false} {
		t.Run(fmt.Sprintf("clean registered=%v", registered), func(t *testing.T) {
			f, reqID, evID := setupAheadIssuer(t, registered)
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("recover: %v", err)
			}
			assertIssuanceRecovered(t, f, registered, reqID, evID)
		})
		t.Run(fmt.Sprintf("crash after status before issuance registered=%v", registered), func(t *testing.T) {
			f, reqID, evID := setupAheadIssuer(t, registered)
			crash := errors.New("crash after status")
			faultAfterStoreComplete = func(store string) error {
				if store == labelStatus {
					return crash
				}
				return nil
			}
			_, err := RecoverAdmin(f.recoverOpts())
			faultAfterStoreComplete = nil
			if !errors.Is(err, crash) {
				t.Fatalf("recover = %v, want crash after status", err)
			}
			dir, cp := storePaths(f.dir, labelStatus)
			if insp, err := delegationstatus.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
				t.Fatalf("status should be recovered before crash: %+v %v", insp, err)
			}
			dir, cp = storePaths(f.dir, labelIssuance)
			if insp, err := delegationissuance.InspectRecovery(dir, cp, f.key); err != nil || !insp.Ahead {
				t.Fatalf("issuance should still be ahead: %+v %v", insp, err)
			}
			if got := countKind(adminRecords(t, f), "credential_issuance"); got != 0 {
				t.Fatalf("credential events before P4 = %d, want 0", got)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("resume recover: %v", err)
			}
			assertIssuanceRecovered(t, f, registered, reqID, evID)
		})
		t.Run(fmt.Sprintf("crash after both before P4 registered=%v", registered), func(t *testing.T) {
			f, reqID, evID := setupAheadIssuer(t, registered)
			crash := errors.New("crash before P4")
			faultBeforeP4 = func() error { return crash }
			_, err := RecoverAdmin(f.recoverOpts())
			faultBeforeP4 = nil
			if !errors.Is(err, crash) {
				t.Fatalf("recover = %v, want crash before P4", err)
			}
			dir, cp := storePaths(f.dir, labelStatus)
			if insp, err := delegationstatus.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
				t.Fatalf("status should be recovered: %+v %v", insp, err)
			}
			dir, cp = storePaths(f.dir, labelIssuance)
			if insp, err := delegationissuance.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
				t.Fatalf("issuance should be recovered: %+v %v", insp, err)
			}
			recs := adminRecords(t, f)
			if got := countKind(recs, "storage_recovery"); got != 2 {
				t.Fatalf("storage_recovery events before P4 = %d, want 2", got)
			}
			if got := countKind(recs, "credential_issuance"); got != 0 {
				t.Fatalf("credential events before P4 = %d, want 0", got)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorIssuance {
				t.Fatalf("pending before resume = %+v, %v", pending, err)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("resume recover: %v", err)
			}
			assertIssuanceRecovered(t, f, registered, reqID, evID)
		})
	}
}

func TestDependentStoreResumesRecordAfterCPRepublicated(t *testing.T) {
	for _, afterEvent := range []bool{false, true} {
		t.Run(fmt.Sprintf("after_event_append=%v", afterEvent), func(t *testing.T) {
			f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
			makeStatusAhead(t, f, false, ids.UUIDv7())
			crash := errors.New("dependent crash")
			if afterEvent {
				faultBeforePendingRemoval = func(store string, ev *delegationadminaudit.Event) error {
					if store == labelStatus {
						return crash
					}
					return nil
				}
			} else {
				faultAfterStoreRecovered = func(store string, ev *delegationadminaudit.Event) error {
					if store == labelStatus {
						return crash
					}
					return nil
				}
			}
			_, err := RecoverAdmin(f.recoverOpts())
			faultBeforePendingRemoval = nil
			faultAfterStoreRecovered = nil
			if !errors.Is(err, crash) {
				t.Fatalf("recover = %v, want crash", err)
			}
			dir, cp := storePaths(f.dir, labelStatus)
			if insp, err := delegationstatus.InspectRecovery(dir, cp, f.key); err != nil || insp.Ahead {
				t.Fatalf("status CP was not republished before crash: %+v %v", insp, err)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 1 || pending[0].Record.Locator.Store != labelStatus {
				t.Fatalf("pending after dependent crash = %+v, %v", pending, err)
			}
			recs := adminRecords(t, f)
			if afterEvent {
				if got := countKind(recs, "storage_recovery"); got != 1 {
					t.Fatalf("storage_recovery events before resume = %d, want 1", got)
				}
			} else if got := countKind(recs, "storage_recovery"); got != 0 {
				t.Fatalf("storage_recovery events before resume = %d, want 0", got)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("resume recover: %v", err)
			}
			recs = adminRecords(t, f)
			if got := countKind(recs, "storage_recovery"); got != 1 {
				t.Fatalf("storage_recovery events after resume = %d, want 1", got)
			}
			pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending after resume = %d, %v", len(pending), err)
			}
		})
	}
}

func TestClockRecoveryResumesAfterCPRepublication(t *testing.T) {
	f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
	clockDir, clockCP := storePaths(f.dir, labelClock)
	m, err := delegationclock.Open(clockDir, clockCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	var cpAt5 []byte
	for i := 0; ; i++ {
		s := delegationclock.Sample{
			Wall: time.Unix(1000+int64(i), 0).UTC(), Monotonic: time.Duration(i) * time.Second,
			Uncertainty: time.Second, Synchronized: true,
		}
		if _, oerr := m.Observe(s); oerr != nil && !errors.Is(oerr, delegationclock.ErrClockJump) {
			_ = m.Close()
			t.Fatalf("clock observe %d: %v", i, oerr)
		}
		seq, _, ierr := delegationclock.InspectGenesis(clockDir, clockCP, f.key)
		if ierr != nil {
			_ = m.Close()
			t.Fatalf("clock inspect after observe %d: %v", i, ierr)
		}
		if seq == 5 {
			raw, rerr := os.ReadFile(clockCP)
			if rerr != nil {
				_ = m.Close()
				t.Fatal(rerr)
			}
			cpAt5 = raw
		}
		if seq >= 6 {
			break
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if len(cpAt5) == 0 {
		t.Fatal("did not capture clock checkpoint at seq 5")
	}
	// Simulate a clock recovery interrupted after publishing checkpoint 6:
	// restore checkpoint 5 while the floor is already at 6, keeping .previous.
	if err := os.WriteFile(clockCP, cpAt5, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationclock.InspectRecovery(clockDir, clockCP, f.key)
	if err != nil || !insp.Ahead || insp.HeadSeq != 6 || insp.CheckpointSeq != 5 {
		t.Fatalf("clock ahead inspection = %+v, %v", insp, err)
	}
	crash := errors.New("crash after clock checkpoint publication")
	faultAfterStoreRecovered = func(store string, ev *delegationadminaudit.Event) error {
		if store == labelClock {
			return crash
		}
		return nil
	}
	_, err = RecoverAdmin(f.recoverOpts())
	faultAfterStoreRecovered = nil
	if !errors.Is(err, crash) {
		t.Fatalf("clock recovery = %v, want crash after checkpoint publication", err)
	}
	insp, err = delegationclock.InspectRecovery(clockDir, clockCP, f.key)
	if err != nil || insp.Ahead || insp.HeadSeq != 6 || insp.CheckpointSeq != 6 {
		t.Fatalf("clock after CP publication = %+v, %v", insp, err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Record.Locator.Store != labelClock ||
		pending[0].Record.Locator.FromSeq != 5 || pending[0].Record.Locator.ToSeq != 6 {
		t.Fatalf("clock pending after CP publication = %+v, %v", pending, err)
	}
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("clock restart recovery after CP publication: %v", err)
	}
	recs := adminRecords(t, f)
	recoveries := 0
	for _, rec := range recs {
		if rec.Event.Kind != "storage_recovery" {
			continue
		}
		recoveries++
		if rec.Event.DetailDigest != insp.HeadDigest {
			t.Fatalf("clock recovery event digest = %s, want %s", rec.Event.DetailDigest, insp.HeadDigest)
		}
	}
	if recoveries != 1 {
		t.Fatalf("clock storage_recovery events = %d, want 1", recoveries)
	}
	pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("clock pending after restart = %d, %v", len(pending), err)
	}
}

func TestClockRecoveryMalformedFloorHugeSequenceRefuses(t *testing.T) {
	f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
	clockDir, clockCP := storePaths(f.dir, labelClock)
	raw, err := os.ReadFile(clockDir)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(raw), `"seq":0`, `"seq":1099511627776`, 1)
	if bad == string(raw) {
		t.Fatalf("unexpected clock floor bytes: %s", raw)
	}
	if err := os.WriteFile(clockDir, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	start := time.Now()
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("malformed huge clock floor = %v, want storage_integrity_failure", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("malformed clock floor refused too slowly")
	}
	assertSnapshotEqual(t, before, snapshotTree(t, f.dir))
	_ = clockCP
}

func admissionAuditEvent(f *recFixture, decision, reqID, msgID, action, at string) *delegationaudit.Event {
	reason, stage := "policy_denied", "proof"
	if decision == "retry" {
		reason, stage = "retry_requested", "freshness"
	}
	return &delegationaudit.Event{
		EventTime: at, EventID: ids.UUIDv7(), ReceiverNode: f.nodeID,
		AuthenticatedNode: "peer1", AuthenticatedCaller: "caller",
		DestinationAgent: "dest", Operation: "send.text", MessageKind: "msg.text",
		RequestID: reqID, MsgID: msgID, ActionDigest: action,
		Decision: decision, Reason: reason, VerificationStage: stage,
	}
}

func admissionRecordForTest(f *recFixture, at string) delegationadmission.Record {
	now, _ := ids.Parse(at)
	reqID, msgID, credID := ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
	d := zeroDigest()
	keyID := "sha256:" + strings.Repeat("1a", 16)
	ref, _ := delegationaudit.CredentialReference("example.test", "hub1", credID)
	ev := &delegationaudit.Event{
		EventTime: at, EventID: ids.UUIDv7(), ReceiverNode: f.nodeID, AuthenticatedNode: "peer1",
		AuthenticatedCaller: "caller", CallerKID: keyID, Issuer: "hub1", IssuerKID: keyID,
		RepresentedAgent: "agent-a", DestinationAgent: "dest", Operation: "send.text", MessageKind: "msg.text",
		RequestID: reqID, MsgID: msgID, ActionDigest: d, CredentialReference: ref, RuleID: "rule-recv",
		RosterSeq: 1, RosterDigest: d, PolicySeq: 1, PolicyDigest: d, RevocationSequence: 0,
		FreshnessClass: "fresh", Decision: "admission", Reason: "allowed", VerificationStage: "commit",
	}
	return delegationadmission.Record{
		Domain: "example.test", OriginNode: "peer1", ReceiverNode: f.nodeID, SubjectNode: "peer1",
		Agent: "agent-a", Destination: "dest", RequestID: reqID, CredentialID: credID,
		CredentialIssuer: "hub1", CredentialDigest: d, CredentialNotAfter: ids.Format(now.Add(time.Hour)),
		ProofID: ids.UUIDv7(), CallerKey: keyID, MsgID: msgID, From: "peer1", IdempotencyKey: reqID,
		ActionDigest: d, EnvelopeDigest: d,
		Heads:      delegationadmission.Heads{RosterSeq: 1, RosterDigest: d, PolicySeq: 1, PolicyDigest: d},
		Receipt:    json.RawMessage(`{"ok":true}`),
		AdmittedAt: at, Audit: ev, ProofDeadline: ids.Format(now.Add(time.Hour)),
	}
}

func makeAdmissionAhead(t *testing.T, f *recFixture, modes ...string) (string, string) {
	t.Helper()
	auditDir, auditCP := storePaths(f.dir, labelReceiverAudit)
	audit, err := delegationaudit.Open(auditDir, auditCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	dir, cp := storePaths(f.dir, labelAdmission)
	cps := []string{cp, cp + ".rejections", cp + ".outcomes", cp + ".fences"}
	old := map[string][]byte{}
	for _, p := range cps {
		raw, err := os.ReadFile(p)
		if err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		old[p] = raw
	}
	at := ids.Format(time.Now().UTC())
	atTime, _ := ids.Parse(at)
	clock := func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(atTime.Add(time.Minute), 0)
	}
	s, err := delegationadmission.OpenWithOptions(dir, cp, f.key, audit,
		delegationadmission.WithLocalNode(f.nodeID),
		delegationadmission.WithProfile("first"),
		delegationadmission.WithClock(clock))
	if err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	for _, mode := range modes {
		switch mode {
		case "admission":
			if _, created, err := s.Admit(admissionRecordForTest(f, at), time.Time{}); err != nil || !created {
				_ = s.Close()
				_ = audit.Close()
				t.Fatalf("admit ahead record: created=%v err=%v", created, err)
			}
		case "rejection":
			reqID, msgID := ids.UUIDv7(), ids.UUIDv7()
			r := delegationadmission.Rejection{
				Domain: "example.test", OriginNode: "peer1", ReceiverNode: f.nodeID,
				RequestID: reqID, MsgID: msgID, ActionDigest: zeroDigest(), EnvelopeDigest: zeroDigest(),
				Reason: "policy_denied", At: at, Audit: admissionAuditEvent(f, "denial", reqID, msgID, zeroDigest(), at),
			}
			if _, created, err := s.Reject(r, time.Time{}); err != nil || !created {
				_ = s.Close()
				_ = audit.Close()
				t.Fatalf("reject ahead record: created=%v err=%v", created, err)
			}
		case "outcome":
			reqID, msgID := ids.UUIDv7(), ids.UUIDv7()
			o := delegationadmission.Outcome{
				Domain: "example.test", OriginNode: "peer1", ReceiverNode: f.nodeID,
				RequestID: reqID, MsgID: msgID, ActionDigest: zeroDigest(), EnvelopeDigest: zeroDigest(),
				Decision: "retry", Reason: "retry_requested", At: at,
				Audit: admissionAuditEvent(f, "retry", reqID, msgID, zeroDigest(), at),
			}
			if _, created, err := s.RecordOutcome(o, time.Time{}); err != nil || !created {
				_ = s.Close()
				_ = audit.Close()
				t.Fatalf("outcome ahead record: created=%v err=%v", created, err)
			}
		case "fence":
			reqID, msgID, credID := ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
			na := ids.Format(time.Now().UTC().Add(time.Hour))
			in := delegationadmission.AttestInput{
				Domain: "example.test", SubjectNode: "peer1", ReceiverNode: f.nodeID,
				RequestID: reqID, MsgID: msgID, RuleID: "rule-recv",
				ActionDigest: zeroDigest(), CredentialID: credID,
				CredentialIssuer: "hub1", CredentialDigest: zeroDigest(),
				CredentialNotAfter: na, AttestationRequestDigest: zeroDigest(), Reason: "revoked",
			}
			clockNow, _ := ids.Parse(na)
			clock := func() (delegationclock.TrustedTime, error) {
				return delegationclock.NewTrusted(clockNow.Add(time.Minute), time.Second)
			}
			if err := s.Attest(in, clock, func(delegationadmission.AttestOutcome) error { return nil }); err != nil {
				_ = s.Close()
				_ = audit.Close()
				t.Fatalf("fence ahead record: %v", err)
			}
		default:
			t.Fatalf("unknown admission ahead mode %q", mode)
		}
	}
	if err := s.Close(); err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range cps {
		if err := os.WriteFile(p, old[p], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, cp
}

func TestAdmissionSecondaryOnlyRecoveryRecordsSecondaryTarget(t *testing.T) {
	for _, mode := range []string{"rejection", "outcome", "fence"} {
		t.Run(mode, func(t *testing.T) {
			f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
			dir, cp := makeAdmissionAhead(t, f, mode)
			insp, err := delegationadmission.InspectRecovery(dir, cp, f.key, nil)
			if err != nil || !insp.Ahead {
				t.Fatalf("admission ahead inspect = %+v, %v", insp, err)
			}
			if len(insp.Journals) != 4 {
				t.Fatalf("admission journals exposed = %d, want 4", len(insp.Journals))
			}
			var wantDigest string
			for _, j := range insp.Journals {
				if j.Name == mode {
					if !j.Ahead || j.HeadSeq != 1 {
						t.Fatalf("%s journal not ahead: %+v", mode, j)
					}
					wantDigest = j.HeadDigest
				}
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("secondary-only admission recovery: %v", err)
			}
			insp, err = delegationadmission.InspectRecovery(dir, cp, f.key, nil)
			if err != nil || insp.NeedsRecovery {
				t.Fatalf("admission after recovery = %+v, %v", insp, err)
			}
			for _, j := range insp.Journals {
				if j.NeedsRecovery || j.Ahead || j.PartialTail {
					t.Fatalf("journal %s still needs recovery: %+v", j.Name, j)
				}
			}
			recs := adminRecords(t, f)
			if got := countKind(recs, "storage_recovery"); got != 1 {
				t.Fatalf("storage_recovery events = %d, want 1", got)
			}
			found := false
			for _, rec := range recs {
				if rec.Event.Kind == "storage_recovery" {
					found = rec.Event.DetailDigest == wantDigest
				}
			}
			if !found {
				t.Fatalf("storage_recovery event did not record secondary target %s", wantDigest)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending after secondary recovery = %d, %v", len(pending), err)
			}
		})
	}
}

func TestAdmissionRecoveryReplayEnforcesLocalReceiverAndProfile(t *testing.T) {
	t.Run("local receiver fence", func(t *testing.T) {
		f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
		auditDir, auditCP := storePaths(f.dir, labelReceiverAudit)
		audit, err := delegationaudit.Open(auditDir, auditCP, f.key)
		if err != nil {
			t.Fatal(err)
		}
		dir, cp := storePaths(f.dir, labelAdmission)
		oldCP, err := os.ReadFile(cp + ".fences")
		if err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		s, err := delegationadmission.Open(dir, cp, f.key, audit)
		if err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		now := time.Now().UTC()
		na := ids.Format(now.Add(time.Hour))
		clockNow, _ := ids.Parse(na)
		in := delegationadmission.AttestInput{
			Domain: "example.test", SubjectNode: "peer1", ReceiverNode: "peer2",
			RequestID: ids.UUIDv7(), MsgID: ids.UUIDv7(), RuleID: "rule-recv",
			ActionDigest: zeroDigest(), CredentialID: ids.UUIDv7(),
			CredentialIssuer: "hub1", CredentialDigest: zeroDigest(),
			CredentialNotAfter: na, AttestationRequestDigest: zeroDigest(), Reason: "revoked",
		}
		err = s.Attest(in, func() (delegationclock.TrustedTime, error) {
			return delegationclock.NewTrusted(clockNow.Add(time.Minute), time.Second)
		}, func(delegationadmission.AttestOutcome) error { return nil })
		if err != nil {
			_ = s.Close()
			_ = audit.Close()
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		if err := audit.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp+".fences", oldCP, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = RecoverAdmin(f.recoverOpts())
		if !errors.Is(err, ErrStorageIntegrityFailure) {
			t.Fatalf("recovery with wrong fence receiver = %v, want storage_integrity_failure", err)
		}
		if got := countKind(adminRecords(t, f), "storage_recovery"); got != 0 {
			t.Fatalf("wrong receiver recovery audited storage_recovery = %d, want 0", got)
		}
	})
	t.Run("profile first subject mismatch", func(t *testing.T) {
		f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
		auditDir, auditCP := storePaths(f.dir, labelReceiverAudit)
		audit, err := delegationaudit.Open(auditDir, auditCP, f.key)
		if err != nil {
			t.Fatal(err)
		}
		dir, cp := storePaths(f.dir, labelAdmission)
		oldCP, err := os.ReadFile(cp)
		if err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		at := ids.Format(time.Now().UTC())
		atTime, _ := ids.Parse(at)
		clock := func() (delegationclock.TrustedTime, error) {
			return delegationclock.NewTrusted(atTime.Add(time.Minute), 0)
		}
		s, err := delegationadmission.OpenWithOptions(dir, cp, f.key, audit,
			delegationadmission.WithClock(clock))
		if err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		rec := admissionRecordForTest(f, at)
		rec.SubjectNode = "node-s"
		rec.Audit = &delegationaudit.Event{
			EventTime: rec.Audit.EventTime, EventID: rec.Audit.EventID, ReceiverNode: rec.ReceiverNode,
			AuthenticatedNode: rec.OriginNode, AuthenticatedCaller: rec.Audit.AuthenticatedCaller,
			CallerKID: rec.Audit.CallerKID, Issuer: rec.Audit.Issuer, IssuerKID: rec.Audit.IssuerKID,
			RepresentedAgent: rec.Audit.RepresentedAgent, DestinationAgent: rec.Audit.DestinationAgent,
			Operation: rec.Audit.Operation, MessageKind: rec.Audit.MessageKind,
			RequestID: rec.Audit.RequestID, MsgID: rec.Audit.MsgID, ActionDigest: rec.Audit.ActionDigest,
			CredentialReference: rec.Audit.CredentialReference, RuleID: rec.Audit.RuleID,
			RosterSeq: rec.Audit.RosterSeq, RosterDigest: rec.Audit.RosterDigest,
			PolicySeq: rec.Audit.PolicySeq, PolicyDigest: rec.Audit.PolicyDigest,
			RevocationSequence: rec.Audit.RevocationSequence, FreshnessClass: rec.Audit.FreshnessClass,
			Decision: rec.Audit.Decision, Reason: rec.Audit.Reason, VerificationStage: rec.Audit.VerificationStage,
		}
		if _, created, err := s.Admit(rec, time.Time{}); err != nil || !created {
			_ = s.Close()
			_ = audit.Close()
			t.Fatalf("seed admission ahead = created %v err %v", created, err)
		}
		if err := s.Close(); err != nil {
			_ = audit.Close()
			t.Fatal(err)
		}
		if err := audit.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = RecoverAdmin(f.recoverOpts())
		if !errors.Is(err, ErrStorageIntegrityFailure) {
			t.Fatalf("recovery with profile:first subject mismatch = %v, want storage_integrity_failure", err)
		}
	})
}

func TestAdmissionRecoveryConflictingSecondaryPrefixRefuses(t *testing.T) {
	f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
	dir, cp := makeAdmissionAhead(t, f, "rejection")
	crash := errors.New("crash after admission recovery pending write")
	faultAfterPendingWrite = func(store string, ev *delegationadminaudit.Event) error {
		if store == labelAdmission {
			return crash
		}
		return nil
	}
	_, err := RecoverAdmin(f.recoverOpts())
	faultAfterPendingWrite = nil
	if !errors.Is(err, crash) {
		t.Fatalf("recovery before conflicting secondary = %v, want crash", err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || len(pending[0].Record.Locator.Journals) != 4 {
		t.Fatalf("admission pending record = %+v, %v", pending, err)
	}
	pendingID := pending[0].Record.EventID
	// Replace the rejection journal with a different valid seq 1 record while
	// keeping the signed old checkpoint (and therefore a conflicting prefix).
	rejJournal := filepath.Join(dir, "rejections.journal")
	oldRejCP, err := os.ReadFile(cp + ".rejections")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rejJournal, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	auditDir, auditCP := storePaths(f.dir, labelReceiverAudit)
	audit, err := delegationaudit.Open(auditDir, auditCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := delegationadmission.Open(dir, cp, f.key, audit)
	if err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	at := ids.Format(time.Now().UTC())
	reqID, msgID := ids.UUIDv7(), ids.UUIDv7()
	r := delegationadmission.Rejection{
		Domain: "example.test", OriginNode: "peer1", ReceiverNode: f.nodeID,
		RequestID: reqID, MsgID: msgID, ActionDigest: zeroDigest(), EnvelopeDigest: zeroDigest(),
		Reason: "policy_denied", At: at, Audit: admissionAuditEvent(f, "denial", reqID, msgID, zeroDigest(), at),
	}
	if _, _, err := s.Reject(r, time.Time{}); err != nil {
		_ = s.Close()
		_ = audit.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp+".rejections", oldRejCP, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("conflicting secondary prefix recovery = %v, want storage_integrity_failure", err)
	}
	pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Record.EventID != pendingID {
		t.Fatalf("pending after conflicting secondary prefix = %+v, %v", pending, err)
	}
}

func TestAdmissionRecoveryCrashesBetweenCheckpointPublications(t *testing.T) {
	for _, crashAfter := range []string{"admission", "rejection", "outcome", "fence"} {
		t.Run(crashAfter, func(t *testing.T) {
			f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
			dir, cp := makeAdmissionAhead(t, f, "admission", "rejection", "outcome", "fence")
			crash := errors.New("crash after " + crashAfter + " checkpoint")
			restore := delegationadmission.InjectFaultAfterJournalCheckpointPublication(func(name string) error {
				if name == crashAfter {
					return crash
				}
				return nil
			})
			_, err := RecoverAdmin(f.recoverOpts())
			restore()
			if !errors.Is(err, crash) {
				t.Fatalf("admission recovery = %v, want crash after %s checkpoint", err, crashAfter)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 1 || pending[0].Record.Locator.Store != labelAdmission ||
				len(pending[0].Record.Locator.Journals) != 4 {
				t.Fatalf("admission pending after checkpoint crash = %+v, %v", pending, err)
			}
			if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
				t.Fatalf("restart after %s checkpoint crash: %v", crashAfter, err)
			}
			insp, err := delegationadmission.InspectRecovery(dir, cp, f.key, nil)
			if err != nil || insp.NeedsRecovery {
				t.Fatalf("admission after checkpoint crash recovery = %+v, %v", insp, err)
			}
			if got := countKind(adminRecords(t, f), "storage_recovery"); got != 1 {
				t.Fatalf("storage_recovery events = %d, want 1", got)
			}
			pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending after checkpoint crash recovery = %d, %v", len(pending), err)
			}
		})
	}
}

func TestIssuancePendingRejectsDifferentCredentialSameRequest(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	reqID := ids.UUIDv7()
	credAID, credADigest := makeStatusAhead(t, f, true, reqID)
	makeIssuanceAhead(t, f, reqID)
	cfg := statusCfgForTest(t, f)
	rawB, digestB := newTestCredential(t, cfg, reqID)
	credB, err := credential.ParseV2(rawB)
	if err != nil {
		t.Fatal(err)
	}
	if credB.ID == credAID || digestB == credADigest {
		t.Fatal("test credentials are not distinct")
	}
	evID := writeIssuancePending(t, f, reqID, credB.ID, digestB)
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, ErrStorageIntegrityFailure) || !errors.Is(err, delegationprovisioning.ErrInconsistent) {
		t.Fatalf("mismatched registration recovery = %v, want inconsistent storage_integrity_failure", err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Record.EventID != evID {
		t.Fatalf("pending after mismatched registration = %+v, %v", pending, err)
	}
	if got := countKind(adminRecords(t, f), "credential_issuance"); got != 0 {
		t.Fatalf("credential_issuance events after mismatch = %d, want 0", got)
	}
	// A second attempt still refuses and retains the evidence.
	if _, err := RecoverAdmin(f.recoverOpts()); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("second mismatched registration recovery = %v", err)
	}
	pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Record.EventID != evID {
		t.Fatalf("pending after second mismatch = %+v, %v", pending, err)
	}
}

func TestIssuancePendingDiscardRefusesConflictingAuditEvidence(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	reqID := ids.UUIDv7()
	credID := ids.UUIDv7()
	credDigest := "sha256:" + strings.Repeat("b", 64)
	evID := writeIssuancePending(t, f, reqID, credID, credDigest)
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Record.EventID != evID {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	stream, err := delegationadminaudit.Open(
		filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	ev := *pending[0].Event
	ev.Kind = "credential_revocation"
	if _, err := stream.Append(ev); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("recovery with conflicting audit evidence = %v, want storage_integrity_failure", err)
	}
	after, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(after) != 1 || after[0].Record.EventID != evID || after[0].Digest != pending[0].Digest {
		t.Fatalf("pending after conflicting evidence = %+v, %v", after, err)
	}
}

func TestDependentStoreFollowUpRecordForRemainingAdvancement(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	dir, cp := storePaths(f.dir, labelStatus)
	oldCP, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	cfg := statusCfgForTest(t, f)
	s, err := delegationstatus.OpenStore(dir, cp, f.key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuleEnabled(false); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.SetRuleEnabled(true); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationstatus.InspectRecovery(dir, cp, f.key)
	if err != nil || !insp.Ahead || insp.HeadSeq < 3 || len(insp.PrefixDigests) < 3 {
		t.Fatalf("status ahead inspection = %+v, %v", insp, err)
	}
	fromCP, to2, to3 := insp.CheckpointDigest, insp.PrefixDigests[1], insp.PrefixDigests[2]
	journalBefore, err := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewStorageRecoveryEvent(f.nodeID, f.keyID, labelStatus,
		2, to2, ids.Now(), "startup_recovery")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorRecovery, Store: labelStatus,
		FromSeq: insp.CheckpointSeq, FromDigest: fromCP, ToSeq: 2, ToDigest: to2,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("follow-up recovery: %v", err)
	}
	recs := adminRecords(t, f)
	recoveries := 0
	seenNewTarget := false
	for _, r := range recs {
		if r.Event.Kind != "storage_recovery" {
			continue
		}
		recoveries++
		if r.Event.DetailDigest == to3 {
			seenNewTarget = true
		}
	}
	if recoveries != 2 || !seenNewTarget {
		t.Fatalf("storage_recovery events = %d, new target seen=%v; want 2 including %s", recoveries, seenNewTarget, to3)
	}
	after, err := delegationstatus.InspectRecovery(dir, cp, f.key)
	if err != nil || after.Ahead || after.CheckpointDigest != to3 || after.HeadDigest != to3 {
		t.Fatalf("status after follow-up = %+v, %v", after, err)
	}
	journalAfter, err := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if string(journalAfter) != string(journalBefore) {
		t.Fatal("follow-up recovery changed the business journal")
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after follow-up = %d, %v", len(pending), err)
	}
}

type followUpStatusSetup struct {
	f             *recFixture
	dir, cp       string
	loc           delegationwriteahead.Locator
	to2, to3      string
	journalBefore []byte
	originalPath  string
}

func setupFollowUpStatusPending(t *testing.T) *followUpStatusSetup {
	t.Helper()
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	dir, cp := storePaths(f.dir, labelStatus)
	oldCP, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	cfg := statusCfgForTest(t, f)
	s, err := delegationstatus.OpenStore(dir, cp, f.key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuleEnabled(false); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.SetRuleEnabled(true); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationstatus.InspectRecovery(dir, cp, f.key)
	if err != nil || !insp.Ahead || insp.HeadSeq < 3 || len(insp.PrefixDigests) < 3 {
		t.Fatalf("status ahead inspection = %+v, %v", insp, err)
	}
	fromCP, to2, to3 := insp.CheckpointDigest, insp.PrefixDigests[1], insp.PrefixDigests[2]
	journalBefore, err := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewStorageRecoveryEvent(f.nodeID, f.keyID, labelStatus,
		2, to2, ids.Now(), "startup_recovery")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorRecovery, Store: labelStatus,
		FromSeq: insp.CheckpointSeq, FromDigest: fromCP, ToSeq: 2, ToDigest: to2,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	return &followUpStatusSetup{
		f: f, dir: dir, cp: cp, loc: loc, to2: to2, to3: to3,
		journalBefore: journalBefore, originalPath: delegationwriteahead.Path(f.dir, rec.EventID),
	}
}

func assertFollowUpRecoveryComplete(t *testing.T, s *followUpStatusSetup) {
	t.Helper()
	recs := adminRecords(t, s.f)
	counts := map[string]int{}
	var order []string
	for _, r := range recs {
		if r.Event.Kind != "storage_recovery" {
			continue
		}
		counts[r.Event.DetailDigest]++
		order = append(order, r.Event.DetailDigest)
	}
	if len(order) != 2 || order[0] != s.to2 || order[1] != s.to3 {
		t.Fatalf("storage_recovery event order = %v, want [%s %s]", order, s.to2, s.to3)
	}
	if counts[s.to2] != 1 || counts[s.to3] != 1 {
		t.Fatalf("storage_recovery event counts = %v, want one for %s and one for %s", counts, s.to2, s.to3)
	}
	after, err := delegationstatus.InspectRecovery(s.dir, s.cp, s.f.key)
	if err != nil || after.Ahead || after.CheckpointDigest != s.to3 || after.HeadDigest != s.to3 {
		t.Fatalf("status after follow-up = %+v, %v", after, err)
	}
	journalAfter, err := os.ReadFile(filepath.Join(s.dir, "journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if string(journalAfter) != string(s.journalBefore) {
		t.Fatal("follow-up recovery changed the business journal")
	}
	pending, err := delegationwriteahead.ReadAll(s.f.dir, s.f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after follow-up = %d, %v", len(pending), err)
	}
}

func TestDependentStoreFollowUpCrashWindows(t *testing.T) {
	t.Run("after_followup_durable_before_original_removal", func(t *testing.T) {
		s := setupFollowUpStatusPending(t)
		crash := errors.New("crash after follow-up record durable")
		seenFollowDigest := ""
		faultAfterFollowUpPendingWrite = func(store string, ev *delegationadminaudit.Event) error {
			if store == labelStatus {
				seenFollowDigest = ev.DetailDigest
				return crash
			}
			return nil
		}
		_, err := RecoverAdmin(s.f.recoverOpts())
		faultAfterFollowUpPendingWrite = nil
		if !errors.Is(err, crash) {
			t.Fatalf("recover = %v, want crash after follow-up durable", err)
		}
		if seenFollowDigest != s.to3 {
			t.Fatalf("follow-up event digest = %q, want %q", seenFollowDigest, s.to3)
		}
		if _, err := os.Stat(s.originalPath); err != nil {
			t.Fatalf("original pending record removed before follow-up completion: %v", err)
		}
		pending, err := delegationwriteahead.ReadAll(s.f.dir, s.f.key)
		if err != nil || len(pending) != 2 {
			t.Fatalf("pending after follow-up crash = %d, %v; want original and follow-up", len(pending), err)
		}
		byTo := map[uint64]delegationwriteahead.Locator{}
		for _, p := range pending {
			if p.Record.Locator.Type != delegationwriteahead.LocatorRecovery || p.Record.Locator.Store != labelStatus {
				t.Fatalf("unexpected pending after follow-up crash: %+v", p.Record.Locator)
			}
			byTo[p.Record.Locator.ToSeq] = p.Record.Locator
		}
		loc2, ok2 := byTo[2]
		loc3, ok3 := byTo[3]
		if !ok2 || !ok3 || loc2.ToDigest != s.to2 || loc3.ToDigest != s.to3 ||
			loc3.FromSeq != loc2.ToSeq || loc3.FromDigest != loc2.ToDigest {
			t.Fatalf("follow-up pending chain = %+v / %+v", loc2, loc3)
		}
		if _, err := RecoverAdmin(s.f.recoverOpts()); err != nil {
			t.Fatalf("restart after follow-up crash: %v", err)
		}
		assertFollowUpRecoveryComplete(t, s)
	})

	t.Run("immediately_after_original_removal", func(t *testing.T) {
		s := setupFollowUpStatusPending(t)
		crash := errors.New("crash after original removal")
		faultAfterPendingRemoval = func(store string, ev *delegationadminaudit.Event) error {
			if store == labelStatus && ev.DetailDigest == s.to2 {
				return crash
			}
			return nil
		}
		_, err := RecoverAdmin(s.f.recoverOpts())
		faultAfterPendingRemoval = nil
		if !errors.Is(err, crash) {
			t.Fatalf("recover = %v, want crash immediately after original removal", err)
		}
		if _, err := os.Stat(s.originalPath); !os.IsNotExist(err) {
			t.Fatalf("original pending record still present after removal crash: %v", err)
		}
		pending, err := delegationwriteahead.ReadAll(s.f.dir, s.f.key)
		if err != nil || len(pending) != 1 || pending[0].Record.Locator.Store != labelStatus ||
			pending[0].Record.Locator.ToSeq != 3 || pending[0].Record.Locator.ToDigest != s.to3 ||
			pending[0].Record.Locator.FromSeq != s.loc.ToSeq || pending[0].Record.Locator.FromDigest != s.loc.ToDigest {
			t.Fatalf("pending after original removal crash = %+v, %v", pending, err)
		}
		recs := adminRecords(t, s.f)
		if got := countKind(recs, "storage_recovery"); got != 1 {
			t.Fatalf("storage_recovery events before restart = %d, want 1", got)
		}
		if _, err := RecoverAdmin(s.f.recoverOpts()); err != nil {
			t.Fatalf("restart after original removal crash: %v", err)
		}
		assertFollowUpRecoveryComplete(t, s)
	})
}

func TestClockInterruptedPreviousPublicationRecovery(t *testing.T) {
	f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
	clockDir, clockCP := storePaths(f.dir, labelClock)
	m, err := delegationclock.Open(clockDir, clockCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	var floorAt5, floorAt6, cpAt6 []byte
	for i := 0; ; i++ {
		s := delegationclock.Sample{
			Wall: time.Unix(1000+int64(i), 0).UTC(), Monotonic: time.Duration(i) * time.Second,
			Uncertainty: time.Second, Synchronized: true,
		}
		if _, oerr := m.Observe(s); oerr != nil && !errors.Is(oerr, delegationclock.ErrClockJump) {
			_ = m.Close()
			t.Fatalf("clock observe %d: %v", i, oerr)
		}
		seq, _, ierr := delegationclock.InspectGenesis(clockDir, clockCP, f.key)
		if ierr != nil {
			_ = m.Close()
			t.Fatalf("clock inspect after observe %d: %v", i, ierr)
		}
		if seq == 5 {
			floorAt5, err = os.ReadFile(clockDir)
			if err != nil {
				_ = m.Close()
				t.Fatal(err)
			}
		}
		if seq == 6 {
			floorAt6, err = os.ReadFile(clockDir)
			if err != nil {
				_ = m.Close()
				t.Fatal(err)
			}
			cpAt6, err = os.ReadFile(clockCP)
			if err != nil {
				_ = m.Close()
				t.Fatal(err)
			}
		}
		if seq >= 7 {
			break
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if len(floorAt5) == 0 || len(floorAt6) == 0 || len(cpAt6) == 0 {
		t.Fatal("did not capture clock states at seq 5, 6 and 7")
	}
	// State after advancing to 7 has .previous = floor 6. Restoring floor and
	// checkpoint to 6 yields the crash state between .previous publication and
	// publication of floor 7: checkpoint=floor=6 and .previous=6.
	if err := os.WriteFile(clockDir, floorAt6, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clockCP, cpAt6, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("recovery after interrupted .previous publication: %v", err)
	}
	insp, err := delegationclock.InspectRecovery(clockDir, clockCP, f.key)
	if err != nil || insp.Ahead || insp.HeadSeq != 6 || insp.CheckpointSeq != 6 {
		t.Fatalf("clock after interrupted write recovery = %+v, %v", insp, err)
	}
	// A pending recovery record must not treat the interrupted-write current
	// floor as predecessor evidence: its from must match authenticated
	// predecessor bytes, which are absent here.
	digestOf := func(raw []byte) string {
		sum := sha256.Sum256(raw)
		return "sha256:" + fmtHex(sum[:])
	}
	toDigest := digestOf(floorAt6)
	ev, err := delegationadminaudit.NewStorageRecoveryEvent(f.nodeID, f.keyID, labelClock,
		6, toDigest, ids.Now(), "startup_recovery")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	loc := delegationwriteahead.Locator{
		Type: delegationwriteahead.LocatorRecovery, Store: labelClock,
		FromSeq: 5, FromDigest: digestOf(floorAt5), ToSeq: 6, ToDigest: toDigest,
	}
	rec, recRaw, err := delegationwriteahead.NewRecord(raw, loc, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, f.dir)
	_, err = RecoverAdmin(f.recoverOpts())
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("clock pending record without predecessor evidence = %v, want storage_integrity_failure", err)
	}
	assertSnapshotEqual(t, before, snapshotTree(t, f.dir))
}

func TestPreflightAdminAuditTotalLossLeavesStorageByteIdentical(t *testing.T) {
	for _, nextMode := range []string{"promotable", "discardable"} {
		t.Run(nextMode, func(t *testing.T) {
			f := newRecFixture(t, "n1", delegationprovisioning.RoleSender)
			curPath := delegationprovisioning.ManifestPath(f.dir)
			nextPath := delegationprovisioning.ManifestNextPath(f.dir)
			origCur, err := os.ReadFile(curPath)
			if err != nil {
				t.Fatal(err)
			}
			switch nextMode {
			case "promotable":
				m, err := delegationprovisioning.Open(f.dir, f.nodeID, f.key)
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
			dir, cp := storePaths(f.dir, labelAdminAudit)
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(cp); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			before := snapshotTree(t, f.dir)
			_, err = RecoverAdmin(f.recoverOpts())
			if !errors.Is(err, ErrStorageIntegrityFailure) || !errors.Is(err, delegationprovisioning.ErrInconsistent) {
				t.Fatalf("recovery with total admin audit loss = %v, want inconsistent storage_integrity_failure", err)
			}
			assertSnapshotEqual(t, before, snapshotTree(t, f.dir))
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("manifest .next was not preserved: %v", err)
			}
		})
	}
}

func TestCheckOutstandingEvaluatesIntentAfterEvidence(t *testing.T) {
	conflict := false
	var order []string
	opts := Options{Hooks: P6Hooks{
		EvidenceReconciliation: func(*P6Context) (bool, error) {
			order = append(order, "E")
			conflict = true
			return false, nil
		},
		IntentOutstanding: func(*P6Context) (bool, error) {
			order = append(order, "intent")
			return conflict, nil
		},
	}}
	err := CheckOutstanding(opts, &P6Context{})
	if !errors.Is(err, ErrIntentUnresolved) {
		t.Fatalf("CheckOutstanding = %v, want intent_unresolved", err)
	}
	if len(order) != 2 || order[0] != "E" || order[1] != "intent" {
		t.Fatalf("hook order = %v, want E then intent", order)
	}
}

func TestP6LoopOrderAndPostEvidenceStability(t *testing.T) {
	var order []string
	pass := 0
	opts := Options{Hooks: P6Hooks{
		AutomaticMutations: func(*P6Context) (bool, error) {
			order = append(order, "auto")
			return false, nil
		},
		IntentReconciliation: func(ctx *P6Context) (bool, error) {
			order = append(order, "intent")
			return pass == 0, nil
		},
		EvidenceReconciliation: func(*P6Context) (bool, error) {
			order = append(order, "E")
			pass++
			return false, nil
		},
	}}
	st := &state{mode: delegationprovisioning.ModeNormal, result: &Result{}}
	if err := p6(&opts, st); err != nil {
		t.Fatal(err)
	}
	want := []string{"auto", "intent", "E", "auto", "intent", "E"}
	if len(order) != len(want) {
		t.Fatalf("P6 hook order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("P6 hook order = %v, want %v", order, want)
		}
	}
}

func TestRecoverAdminResolvesLargeProtectionPending(t *testing.T) {
	f := newRecFixture(t, "r", delegationprovisioning.RoleReceiver)
	protDir, protCP := storePaths(f.dir, labelProtection)
	s, err := delegationprotection.OpenStore(protDir, protCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	head, _, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	next := *head
	next.Revision++
	next.PrevDigest = digest
	next.IssuedAt = ids.Now()
	next.Sig = ""
	next.DefaultState = delegationprotection.Observe
	next.Rules = nil
	const names = "abcdefghijklmnopqrstuvwxyz0123456789"
	name := func(i int) string {
		return string([]byte{names[(i/len(names))%len(names)], names[i%len(names)]})
	}
	var raw []byte
	for i := 0; i < 200; i++ {
		next.Rules = append(next.Rules, delegationprotection.Rule{
			Operation: "send.text", MessageKind: "msg.text",
			RepresentedAgent: name(i / len(names)), DestinationAgent: name(i % len(names)),
			State: delegationprotection.Observe,
		})
		b, serr := delegationprotection.Sign(&next, f.key)
		if serr != nil {
			next.Rules = next.Rules[:len(next.Rules)-1]
			break
		}
		raw = b
	}
	if raw == nil || len(next.Rules) < 100 || len(raw) > delegationprotection.MaxChangeBytes {
		t.Fatalf("large protection change rules=%d raw=%d", len(next.Rules), len(raw))
	}
	nextDigest, err := next.Digest()
	if err != nil {
		t.Fatal(err)
	}
	adminDir, adminCP := storePaths(f.dir, labelAdminAudit)
	audit, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	crash := errors.New("crash after large journal commit")
	restore := delegationprotection.InjectFaultAfterJournalCommit(func(*delegationprotection.Change) error { return crash })
	res, err := s.ApplyAudited(audit, raw, "enable_observe")
	restore()
	if !errors.Is(err, crash) || res == nil || res.Notice == nil || !res.Notice.Applied {
		t.Fatalf("large apply = %+v, %v", res, err)
	}
	transitionCount := len(res.Events)
	if err := errors.Join(s.Close(), audit.Close()); err != nil {
		t.Fatal(err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || len(pending[0].Events) != transitionCount {
		t.Fatalf("pending after large crash = %d, %v", len(pending), err)
	}
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("RecoverAdmin large protection pending: %v", err)
	}
	pending, err = delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after RecoverAdmin = %d, %v", len(pending), err)
	}
	events := 0
	for _, rec := range adminRecords(t, f) {
		if rec.Event.DetailDigest == nextDigest && rec.Event.Kind == "protection_state_change" {
			events++
		}
	}
	if events != transitionCount {
		t.Fatalf("large protection audit events = %d, want %d", events, transitionCount)
	}
}
