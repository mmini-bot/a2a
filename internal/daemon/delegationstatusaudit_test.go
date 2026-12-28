package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationstatusaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

func openProvisionedStatusNode(t *testing.T) (*provisioningNode, *Node, *ds.Store) {
	t.Helper()
	pn := newProvisioningNode(t, "n1")
	pn.provision(t, delegationprovisioning.RoleIssuer)
	if err := pn.check(); err != nil {
		t.Fatalf("provisioned check/P6: %v", err)
	}
	rule := pn.policy.Rules[1]
	pub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ds.Config{
		Domain: pn.policy.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: "n1", StatusKID: identity.Fingerprint(pub),
	}
	store, err := ds.OpenStore(filepath.Join(pn.dir, "state", "delegation-status"),
		filepath.Join(pn.dir, "protected", "delegation-status.head"), pn.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	n := &Node{
		dataDir: pn.dir, cfg: pn.cfg, keys: pn.keys,
		delegationPolicy: pn.policy, delegationStatus: store,
		statusRulePolicyAllowed: true,
	}
	return pn, n, store
}

func adminAuditRecords(t *testing.T, dir string, keys *identity.Keys) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(dir, "state", "delegation-admin-audit"),
		filepath.Join(dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatalf("inspect admin audit: %v", err)
	}
	return recs
}

func countAdminKind(recs []delegationadminaudit.Record, kind string) int {
	n := 0
	for i := range recs {
		if recs[i].Event.Kind == kind {
			n++
		}
	}
	return n
}

func lastAdminEvent(recs []delegationadminaudit.Record) delegationadminaudit.Event {
	if len(recs) == 0 {
		return delegationadminaudit.Event{}
	}
	return recs[len(recs)-1].Event
}

func callRevoke(n *Node, s *ds.Store, kind, value string) error {
	body, _ := json.Marshal(map[string]string{"kind": kind, "value": value})
	_, err := n.apiStatusRevoke(httptest.NewRequest("POST", "/", bytes.NewReader(body)), s)
	return err
}

func callRule(n *Node, s *ds.Store, enabled bool) error {
	body, _ := json.Marshal(map[string]bool{"enabled": enabled})
	_, err := n.apiStatusRule(httptest.NewRequest("POST", "/", bytes.NewReader(body)), s)
	return err
}

func TestStatusAPISignedAuditCoverage(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	// P6 startup applied SetHeads with one audited status_change event.
	recs := adminAuditRecords(t, pn.dir, pn.keys)
	if got := countAdminKind(recs, "status_change"); got != 1 {
		t.Fatalf("startup status_change events = %d, want 1", got)
	}
	if last := lastAdminEvent(recs); last.Reason != "set_heads" || last.PolicySeq != uint64(pn.policy.Seq) {
		t.Fatalf("startup event = %+v", last)
	}
	pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after P6 = %d, %v", len(pending), err)
	}
	assertPendingEmpty := func() {
		t.Helper()
		if p, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(p) != 0 {
			t.Fatalf("pending records = %+v, %v", p, err)
		}
	}
	// Revoke by id -> credential_revocation with status entry digest.
	credID := ids.UUIDv7()
	if err := callRevoke(n, store, "id", credID); err != nil {
		t.Fatal(err)
	}
	recs = adminAuditRecords(t, pn.dir, pn.keys)
	ev := lastAdminEvent(recs)
	if ev.Kind != "credential_revocation" || ev.CredentialID != credID || ev.DetailDigest == "" {
		t.Fatalf("credential_revocation event = %+v", ev)
	}
	insp, err := ds.InspectRecovery(filepath.Join(pn.dir, "state", "delegation-status"),
		filepath.Join(pn.dir, "protected", "delegation-status.head"), pn.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	foundDigest := false
	for _, d := range insp.PrefixDigests {
		if d == ev.DetailDigest {
			foundDigest = true
			break
		}
	}
	if !foundDigest {
		t.Fatalf("credential_revocation detail digest %s is not a status entry digest", ev.DetailDigest)
	}
	// Repeating the same revocation is a no-op and emits no event.
	before := len(recs)
	if err := callRevoke(n, store, "id", credID); err != nil {
		t.Fatal(err)
	}
	if after := len(adminAuditRecords(t, pn.dir, pn.keys)); after != before {
		t.Fatalf("no-op revocation added event: %d -> %d", before, after)
	}
	// KID revocation and agent disablement -> status_change entry digests.
	kid := "sha256:" + strings.Repeat("ab", 16)
	if err := callRevoke(n, store, "kid", kid); err != nil {
		t.Fatal(err)
	}
	recs = adminAuditRecords(t, pn.dir, pn.keys)
	if ev := lastAdminEvent(recs); ev.Kind != "status_change" || ev.Reason != "revoke_kid" || ev.DetailDigest == "" {
		t.Fatalf("kid revocation event = %+v", ev)
	}
	if err := callRevoke(n, store, "agent", "rep-n1"); err != nil {
		t.Fatal(err)
	}
	recs = adminAuditRecords(t, pn.dir, pn.keys)
	if ev := lastAdminEvent(recs); ev.Kind != "status_change" || ev.Reason != "disable_agent" {
		t.Fatalf("agent disablement event = %+v", ev)
	}
	// Rule toggles -> status_change.
	if err := callRule(n, store, false); err != nil {
		t.Fatal(err)
	}
	recs = adminAuditRecords(t, pn.dir, pn.keys)
	if ev := lastAdminEvent(recs); ev.Kind != "status_change" || ev.Reason != "set_rule" || ev.DetailDigest == "" {
		t.Fatalf("rule disable event = %+v", ev)
	}
	if err := callRule(n, store, true); err != nil {
		t.Fatal(err)
	}
	recs = adminAuditRecords(t, pn.dir, pn.keys)
	if ev := lastAdminEvent(recs); ev.Kind != "status_change" || ev.Reason != "set_rule" {
		t.Fatalf("rule enable event = %+v", ev)
	}
	assertPendingEmpty()
}

func TestStatusAPIAuditReaderFailureRefusesMutation(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	beforeSeq, err := store.RevocationSequence()
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(pn.dir, "protected", "delegation-admin-audit.head")
	raw, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := ids.UUIDv7()
	if err := callRevoke(n, store, "id", id); err == nil {
		t.Fatal("revocation succeeded with corrupt admin audit")
	}
	revoked, err := store.IsRevokedID(id)
	if err != nil || revoked {
		t.Fatalf("status mutated despite audit reader failure: revoked=%v err=%v", revoked, err)
	}
	afterSeq, err := store.RevocationSequence()
	if err != nil || afterSeq != beforeSeq {
		t.Fatalf("sequence changed on refused mutation: %d -> %d (%v)", beforeSeq, afterSeq, err)
	}
	if err := callRule(n, store, false); err == nil {
		t.Fatal("rule change succeeded with corrupt admin audit")
	}
	if enabled, err := store.RuleEnabled(); err != nil || !enabled {
		t.Fatalf("rule mutated despite audit reader failure: enabled=%v err=%v", enabled, err)
	}
	if err := os.WriteFile(cp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(p) != 0 {
		t.Fatalf("pending written on refused mutation: %+v %v", p, err)
	}
}

func TestStatusAPIAuditConflictAppendsIntegrityFailure(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	restore := delegationstatusaudit.InjectFaults(func(ev *delegationadminaudit.Event) error {
		s, err := delegationadminaudit.OpenNoRecovery(
			filepath.Join(pn.dir, "state", "delegation-admin-audit"),
			filepath.Join(pn.dir, "protected", "delegation-admin-audit.head"), pn.keys.Sign)
		if err != nil {
			return err
		}
		conflict := *ev
		conflict.Reason = "conflicting_status_event"
		_, err = s.Append(conflict)
		_ = s.Close()
		return err
	}, nil, nil)
	defer restore()
	kid := "sha256:" + strings.Repeat("cd", 16)
	if err := callRevoke(n, store, "kid", kid); err == nil {
		t.Fatal("conflicting status audit mutation succeeded")
	}
	recs := adminAuditRecords(t, pn.dir, pn.keys)
	found := false
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "audit_conflict" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit conflict did not append integrity_failure: %+v", recs)
	}
}

func TestStatusInterruptedMutationSameProcessRetries(t *testing.T) {
	cases := []struct {
		name string
		arm  func() func()
	}{
		{
			name: "after_pending_write",
			arm: func() func() {
				return delegationstatusaudit.InjectFaults(func(*delegationadminaudit.Event) error {
					return errors.New("interrupted before apply")
				}, nil, nil)
			},
		},
		{
			name: "after_apply",
			arm: func() func() {
				return delegationstatusaudit.InjectFaults(nil, func(*delegationadminaudit.Event) error {
					return errors.New("interrupted before audit append")
				}, nil)
			},
		},
		{
			name: "before_pending_removal",
			arm: func() func() {
				return delegationstatusaudit.InjectFaults(nil, nil, func(*delegationadminaudit.Event) error {
					return errors.New("interrupted before pending removal")
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pn, n, store := openProvisionedStatusNode(t)
			credID := ids.UUIDv7()
			restore := tc.arm()
			err := callRevoke(n, store, "id", credID)
			restore()
			if err == nil {
				t.Fatal("interrupted revoke succeeded")
			}
			pending, perr := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign)
			if perr != nil || len(pending) != 1 || pending[0].Event.Kind != "credential_revocation" {
				t.Fatalf("pending after interruption = %+v, %v", pending, perr)
			}
			pendingID := pending[0].Record.EventID
			if err := callRevoke(n, store, "id", credID); err != nil {
				t.Fatalf("same-process retry: %v", err)
			}
			if pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(pending) != 0 {
				t.Fatalf("pending after retry = %+v, %v", pending, err)
			}
			recs := adminAuditRecords(t, pn.dir, pn.keys)
			count, foundID := 0, false
			for _, r := range recs {
				if r.Event.Kind == "credential_revocation" {
					count++
					if r.Event.EventID == pendingID {
						foundID = true
					}
				}
			}
			if count != 1 || !foundID {
				t.Fatalf("credential_revocation events = %d foundID=%v, want 1 with %s", count, foundID, pendingID)
			}
			if err := callRevoke(n, store, "id", credID); err != nil {
				t.Fatalf("idempotent retry: %v", err)
			}
			if after := len(adminAuditRecords(t, pn.dir, pn.keys)); after != len(recs) {
				t.Fatalf("idempotent retry appended events: %d -> %d", len(recs), after)
			}
		})
	}
}

func TestStatusMutationCheckpointPublicationFailureKeepsPending(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	credID := ids.UUIDv7()
	var restoreSync func()
	restore := delegationstatusaudit.InjectFaults(func(*delegationadminaudit.Event) error {
		restoreSync = fsutil.InjectDirSyncFailure(filepath.Join(pn.dir, "protected"),
			errors.New("status checkpoint publication failure"))
		return nil
	}, nil, nil)
	err := callRevoke(n, store, "id", credID)
	restore()
	if restoreSync != nil {
		restoreSync()
	}
	if err == nil {
		t.Fatal("revoke with checkpoint failure succeeded")
	}
	pending, perr := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign)
	if perr != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorStatus {
		t.Fatalf("pending after checkpoint failure = %+v, %v", pending, perr)
	}
	// The live store closed after the storage failure; a same-process retry
	// must refuse and preserve pending evidence for recovery.
	if err := callRevoke(n, store, "id", credID); err == nil {
		t.Fatal("same-process retry after checkpoint failure succeeded")
	}
	if pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(pending) != 1 {
		t.Fatalf("pending after refused retry = %+v, %v", pending, err)
	}
	if got := countAdminKind(adminAuditRecords(t, pn.dir, pn.keys), "credential_revocation"); got != 0 {
		t.Fatalf("credential_revocation events = %d, want 0", got)
	}
}

func TestStatusAPIAuditJournalAheadRefusesMutation(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	dir := filepath.Join(pn.dir, "state", "delegation-admin-audit")
	cp := filepath.Join(pn.dir, "protected", "delegation-admin-audit.head")
	stream, err := delegationadminaudit.Open(dir, cp, pn.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewIntegrityFailureEvent("n1", pn.keys.KeyID(), "protected-delegation",
		"ahead_test", "sha256:"+strings.Repeat("b", 64), ids.Now(), "ahead")
	if err != nil {
		t.Fatal(err)
	}
	crash := errors.New("ahead crash")
	restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error { return crash })
	_, aerr := stream.Append(*ev)
	restore()
	if !errors.Is(aerr, crash) {
		t.Fatalf("ahead append = %v", aerr)
	}
	_ = stream.Close()
	inspectAhead := func() *delegationadminaudit.Inspection {
		insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, pn.keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		return insp
	}
	before := inspectAhead().HeadSeq
	id := ids.UUIDv7()
	if err := callRevoke(n, store, "id", id); err == nil {
		t.Fatal("revocation succeeded with audit journal ahead")
	}
	if revoked, err := store.IsRevokedID(id); err != nil || revoked {
		t.Fatalf("status mutated with audit ahead: revoked=%v err=%v", revoked, err)
	}
	if err := callRule(n, store, false); err == nil {
		t.Fatal("rule change succeeded with audit journal ahead")
	}
	if enabled, err := store.RuleEnabled(); err != nil || !enabled {
		t.Fatalf("rule mutated with audit ahead: enabled=%v err=%v", enabled, err)
	}
	if pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending written with audit ahead: %+v %v", pending, err)
	}
	if after := inspectAhead().HeadSeq; after != before {
		t.Fatalf("admin audit changed on refusal: %d -> %d", before, after)
	}
}

func TestStatusConcurrentAuditedRequestsSerialized(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	const count = 6
	errs := make(chan error, count)
	idsToRevoke := make([]string, count)
	for i := range idsToRevoke {
		idsToRevoke[i] = ids.UUIDv7()
	}
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		go func(id string) {
			<-start
			errs <- callRevoke(n, store, "id", id)
		}(idsToRevoke[i])
	}
	close(start)
	for i := 0; i < count; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent revoke: %v", err)
		}
	}
	for _, id := range idsToRevoke {
		if revoked, err := store.IsRevokedID(id); err != nil || !revoked {
			t.Fatalf("id %s not revoked: %v", id, err)
		}
	}
	if pending, err := delegationwriteahead.ReadAll(pn.dir, pn.keys.Sign); err != nil || len(pending) != 0 {
		t.Fatalf("pending after concurrent requests = %+v, %v", pending, err)
	}
	if got := countAdminKind(adminAuditRecords(t, pn.dir, pn.keys), "credential_revocation"); got != count {
		t.Fatalf("credential_revocation events = %d, want %d", got, count)
	}
}

func TestStatusAPIDisableAgentSubjectIsRequestedTarget(t *testing.T) {
	pn, n, store := openProvisionedStatusNode(t)
	target := "other-agent"
	if err := callRevoke(n, store, "agent", target); err != nil {
		t.Fatal(err)
	}
	ev := lastAdminEvent(adminAuditRecords(t, pn.dir, pn.keys))
	if ev.Kind != "status_change" || ev.Reason != "disable_agent" || ev.SubjectAgent != target {
		t.Fatalf("disable_agent event subject = %+v, want target %q", ev, target)
	}
	if ev.SubjectNode != "" {
		t.Fatalf("disable_agent subject node = %q, want empty", ev.SubjectNode)
	}
}

func TestProvisionedStatusLoaderReadOnlyVerification(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleIssuer)
	if err := n.check(); err != nil {
		t.Fatalf("recover/P6: %v", err)
	}
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.DelegationStatusEnabled = true
	n.cfg.DelegationStatusRuleID = "rule-issue"
	prot, err := loadProtection(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := loadDelegationPolicy(n.dir, n.cfg, n.keys)
	if err != nil {
		t.Fatal(err)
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
		t.Fatalf("load verified status: %v", err)
	}
	rule := policy.Rules[1]
	pub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ds.Config{Domain: policy.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: "n1", StatusKID: identity.Fingerprint(pub)}
	if err := status.Close(); err != nil {
		t.Fatal(err)
	}
	// Disagree with the policy heads directly; the loader must refuse and
	// leave both the store and the audit stream unchanged.
	s, err := ds.OpenStore(filepath.Join(n.dir, "state", "delegation-status"),
		filepath.Join(n.dir, "protected", "delegation-status.head"), n.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	heads, err := s.CopyHeads()
	if err != nil {
		t.Fatal(err)
	}
	heads.PolicySeq++
	if err := s.SetHeads(heads); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	beforeEvents := len(adminAuditRecords(t, n.dir, n.keys))
	if got, err := node.loadDelegationStatus(); err == nil || got != nil {
		t.Fatalf("loader accepted status heads disagreeing with policy: %v", err)
	} else if !strings.Contains(err.Error(), "disagree with policy heads") {
		t.Fatalf("loader error = %v", err)
	}
	if after := len(adminAuditRecords(t, n.dir, n.keys)); after != beforeEvents {
		t.Fatalf("loader wrote admin audit events: %d -> %d", beforeEvents, after)
	}
	s, err = ds.OpenStore(filepath.Join(n.dir, "state", "delegation-status"),
		filepath.Join(n.dir, "protected", "delegation-status.head"), n.keys.Sign, cfg)
	if err != nil {
		t.Fatal(err)
	}
	gotHeads, err := s.CopyHeads()
	_ = s.Close()
	if err != nil || gotHeads != heads {
		t.Fatalf("loader rewrote status heads: got %+v want %+v err %v", gotHeads, heads, err)
	}
}
