package delegationpolicy

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
)

type auditFixture struct {
	f         fixture
	root      string
	policyDir string
	policyCP  string
	adminDir  string
	adminCP   string
	nodeKey   []byte
}

func newAuditFixture(t *testing.T) *auditFixture {
	t.Helper()
	root := privateTestDir(t)
	for _, d := range []string{filepath.Join(root, "protected"), filepath.Join(root, "state")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f := newFixture(t)
	nodeKey := testStoreKey()
	af := &auditFixture{
		f: f, root: root,
		policyDir: filepath.Join(root, "state", "delegation-policy"),
		policyCP:  filepath.Join(root, "protected", "delegation-policy.head"),
		adminDir:  filepath.Join(root, "state", "delegation-admin-audit"),
		adminCP:   filepath.Join(root, "protected", "delegation-admin-audit.head"),
		nodeKey:   nodeKey,
	}
	manifest := `[{"node_id":"node-a","key_id":"` + identity.Fingerprint(nodeKey.Public().(ed25519.PublicKey)) + `"}]`
	if err := os.WriteFile(filepath.Join(root, "protected", "provisioning.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return af
}

func (af *auditFixture) createStores(t *testing.T) (*Store, *delegationadminaudit.Stream) {
	t.Helper()
	s, err := CreateStore(af.policyDir, af.policyCP, testStoreKey(), af.f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Create(af.adminDir, af.adminCP, testStoreKey())
	if err != nil {
		t.Fatal(err)
	}
	return s, audit
}

func TestInstallAuditedAuditUnavailable(t *testing.T) {
	af := newAuditFixture(t)
	s, err := CreateStore(af.policyDir, af.policyCP, testStoreKey(), af.f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	raw := af.f.signed(t)
	if _, err := s.InstallAudited(nil, raw, "bootstrap"); err == nil {
		t.Fatal("InstallAudited accepted a nil audit stream")
	}
	audit, err := delegationadminaudit.Create(af.adminDir, af.adminCP, testStoreKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallAudited(audit, raw, "bootstrap"); err == nil {
		t.Fatal("InstallAudited accepted a closed audit stream")
	}
	insp, err := Inspect(af.policyDir, af.policyCP, testStoreKey(), af.f.policyPub)
	if err != nil || insp.Seq != 0 {
		t.Fatalf("policy was mutated after audit failure: %+v %v", insp, err)
	}
	pending, err := delegationwriteahead.ReadAll(af.root, testStoreKey())
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after audit failure = %d, %v", len(pending), err)
	}
}

func TestInstallAuditedOneEventAndReasonConflict(t *testing.T) {
	af := newAuditFixture(t)
	s, audit := af.createStores(t)
	defer audit.Close()
	raw := af.f.signed(t)
	p, err := s.InstallAudited(audit, raw, "bootstrap")
	if err != nil {
		t.Fatalf("install audited: %v", err)
	}
	records, err := audit.Records()
	if err != nil {
		t.Fatal(err)
	}
	wantEvents := 0
	var ev delegationadminaudit.Event
	for _, r := range records {
		if r.Event.Kind == "policy_installation" {
			wantEvents++
			ev = r.Event
		}
	}
	if wantEvents != 1 {
		t.Fatalf("policy_installation events = %d, want 1", wantEvents)
	}
	d, _ := p.Digest()
	wantID, err := delegationadminaudit.PolicyInstallationEventID(p.Domain, "node-a", uint64(p.Seq), p.IssuedAt, d)
	if err != nil || ev.EventID != wantID {
		t.Fatalf("event id = %s want %s (%v)", ev.EventID, wantID, err)
	}
	if ev.EventTime != p.IssuedAt || ev.PolicySeq != uint64(p.Seq) || ev.DetailDigest != d ||
		ev.ActorKID != identity.Fingerprint(testStoreKey().Public().(ed25519.PublicKey)) {
		t.Fatalf("event fields = %+v", ev)
	}
	// Exact rerun is a no-op.
	if _, err := s.InstallAudited(audit, raw, "bootstrap"); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	records, _ = audit.Records()
	n := 0
	for _, r := range records {
		if r.Event.Kind == "policy_installation" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("policy_installation events after rerun = %d, want 1", n)
	}
	// Same document with another reason conflicts.
	if _, err := s.InstallAudited(audit, raw, "operator_update"); !errors.Is(err, delegationadminaudit.ErrConflict) {
		t.Fatalf("reason conflict = %v, want ErrConflict", err)
	}
	records, _ = audit.Records()
	pol, integrity := 0, 0
	for _, r := range records {
		switch r.Event.Kind {
		case "policy_installation":
			pol++
		case "integrity_failure":
			integrity++
		}
	}
	if pol != 1 || integrity != 1 {
		t.Fatalf("events after reason conflict: policy=%d integrity=%d, want 1/1", pol, integrity)
	}
	// A repeated conflicting attempt does not duplicate the integrity event.
	if _, err := s.InstallAudited(audit, raw, "operator_update"); !errors.Is(err, delegationadminaudit.ErrConflict) {
		t.Fatalf("repeat reason conflict = %v", err)
	}
	records, _ = audit.Records()
	integrity = 0
	for _, r := range records {
		if r.Event.Kind == "integrity_failure" {
			integrity++
		}
	}
	if integrity != 1 {
		t.Fatalf("integrity events after repeated conflict = %d, want 1", integrity)
	}
	pending, err := delegationwriteahead.ReadAll(af.root, testStoreKey())
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after install = %d, %v", len(pending), err)
	}
}

func TestPolicyChainAuditUnauditedHead(t *testing.T) {
	af := newAuditFixture(t)
	s, audit := af.createStores(t)
	defer audit.Close()
	raws := chain(t, af.f, 3)
	if _, err := s.InstallAudited(audit, raws[0], "bootstrap"); err != nil {
		t.Fatal(err)
	}
	// Bypass InstallAudited for seq 2.
	if _, err := s.Install(raws[1], af.f.policyPub); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyPolicyChainAudit(audit); !errors.Is(err, ErrPredecessorUnaudited) {
		t.Fatalf("VerifyPolicyChainAudit = %v, want predecessor_unaudited", err)
	}
	if _, err := s.InstallAudited(audit, raws[2], "operator_update"); !errors.Is(err, ErrPredecessorUnaudited) {
		t.Fatalf("InstallAudited successor = %v, want predecessor_unaudited", err)
	}
	// Retrying the unaudited head itself with no event and no pending record
	// must refuse as storage_integrity_failure rather than manufacture a
	// pending record from the supplied reason.
	if _, err := s.InstallAudited(audit, raws[1], "operator_update"); !errors.Is(err, delegationwriteahead.ErrStorageIntegrityFailure) {
		t.Fatalf("InstallAudited unaudited head retry = %v, want storage_integrity_failure", err)
	}
	pending, err := delegationwriteahead.ReadAll(af.root, testStoreKey())
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after unaudited refusal = %d, %v", len(pending), err)
	}
	records, err := audit.Records()
	if err != nil {
		t.Fatal(err)
	}
	if got := countPolicyInstallEvents(records); got != 1 {
		t.Fatalf("policy_installation events after unaudited retries = %d, want 1", got)
	}
	// The head stayed at seq 2.
	head, err := s.VerifiedHead()
	if err != nil || head == nil || head.Seq != 2 {
		t.Fatalf("head = %+v, %v; want seq 2", head, err)
	}
}

func countPolicyInstallEvents(records []delegationadminaudit.Record) int {
	n := 0
	for _, r := range records {
		if r.Event.Kind == "policy_installation" {
			n++
		}
	}
	return n
}
