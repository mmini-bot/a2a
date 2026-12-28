package delegationrecovery

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/ids"
)

func installDisabledRuleSuccessor(t *testing.T, f *recFixture) {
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
	next.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	found := false
	for i := range next.Rules {
		if next.Rules[i].RuleID == "rule-issue" {
			next.Rules[i].Enabled = false
			found = true
		}
	}
	if !found {
		t.Fatal("missing rule-issue")
	}
	raw, err := delegationpolicy.Sign(&next, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	dir, cp := storePaths(f.dir, labelPolicy)
	ps, err := delegationpolicy.OpenStore(dir, cp, f.key, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	ps.SetNodeID(f.nodeID)
	adminDir, adminCP := storePaths(f.dir, labelAdminAudit)
	audit, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	_, ierr := ps.InstallAudited(audit, raw, "disable_rule")
	closeErr := errors.Join(ps.Close(), audit.Close())
	if ierr != nil || closeErr != nil {
		t.Fatalf("install disabled successor: %v %v", ierr, closeErr)
	}
}

func inspectStatusStore(t *testing.T, f *recFixture) delegationstatus.Heads {
	t.Helper()
	dir, cp := storePaths(f.dir, labelStatus)
	cfg := statusCfgForTest(t, f)
	s, err := delegationstatus.OpenStore(dir, cp, f.key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h, err := s.CopyHeads()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAutomaticMutationsNormalP6AndIdempotent(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	res, err := Run(f.recoverOpts())
	if err != nil {
		t.Fatalf("Run with automatic SetHeads: %v", err)
	}
	if res.P6Passes < 2 {
		t.Fatalf("P6 passes = %d, want repeat until stable", res.P6Passes)
	}
	recs := adminRecords(t, f)
	if got := countKind(recs, "status_change"); got != 1 {
		t.Fatalf("status_change events = %d, want 1: %+v", got, recs)
	}
	for _, r := range recs {
		if r.Event.Kind == "status_change" && (r.Event.Reason != "set_heads" || r.Event.PolicySeq != uint64(f.policy.Seq)) {
			t.Fatalf("automatic SetHeads event = %+v", r.Event)
		}
	}
	head, _ := f.policy.Digest()
	want := delegationstatus.Heads{RosterSeq: f.policy.RosterSeq, RosterDigest: f.policy.RosterDigest,
		PolicySeq: f.policy.Seq, PolicyDigest: head}
	if got := inspectStatusStore(t, f); got != want {
		t.Fatalf("status heads = %+v, want %+v", got, want)
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.key); err != nil || len(pending) != 0 {
		t.Fatalf("pending after automatic mutation = %+v, %v", pending, err)
	}
	before := len(adminRecords(t, f))
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if after := len(adminRecords(t, f)); after != before {
		t.Fatalf("repeated startup appended %d events", after-before)
	}
}

func TestAutomaticSetRuleEnabledFalsePP6(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatal(err)
	}
	installDisabledRuleSuccessor(t, f)
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("Run after policy disables rule: %v", err)
	}
	recs := adminRecords(t, f)
	setHeads, setRule := 0, 0
	for _, r := range recs {
		if r.Event.Kind != "status_change" {
			continue
		}
		switch r.Event.Reason {
		case "set_heads":
			setHeads++
		case "set_rule":
			setRule++
			if r.Event.PolicySeq != 2 {
				t.Fatalf("set_rule event policy seq = %d, want 2", r.Event.PolicySeq)
			}
		}
	}
	if setHeads != 2 || setRule != 1 {
		t.Fatalf("automatic events set_heads=%d set_rule=%d, want 2 and 1", setHeads, setRule)
	}
	dir, cp := storePaths(f.dir, labelStatus)
	s, err := delegationstatus.OpenStore(dir, cp, f.key, statusCfgForTest(t, f))
	if err != nil {
		t.Fatal(err)
	}
	enabled, rerr := s.RuleEnabled()
	heads, herr := s.CopyHeads()
	_ = s.Close()
	if rerr != nil || herr != nil || enabled || heads.PolicySeq != 2 {
		t.Fatalf("status after SetRuleEnabled(false): enabled=%v heads=%+v err=%v/%v", enabled, heads, rerr, herr)
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.key); err != nil || len(pending) != 0 {
		t.Fatalf("pending after SetRuleEnabled(false) = %+v, %v", pending, err)
	}
	before := len(adminRecords(t, f))
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("repeat Run: %v", err)
	}
	if after := len(adminRecords(t, f)); after != before {
		t.Fatalf("repeat Run appended %d events", after-before)
	}
}

func TestAutomaticSetHeadsCrashSafety(t *testing.T) {
	crash := errors.New("crash")
	cases := []struct {
		name               string
		arm                func()
		disarm             func()
		wantEventBefore    bool
		wantMutationBefore bool
	}{
		{
			name: "after_pending_write",
			arm: func() {
				faultAfterPendingWrite = func(store string, ev *delegationadminaudit.Event) error {
					if store == labelStatus {
						return crash
					}
					return nil
				}
			},
			disarm: func() { faultAfterPendingWrite = nil },
		},
		{
			name: "after_store_complete",
			arm: func() {
				faultAfterStoreComplete = func(store string) error {
					if store == labelStatus {
						return crash
					}
					return nil
				}
			},
			disarm:             func() { faultAfterStoreComplete = nil },
			wantMutationBefore: true,
		},
		{
			name: "after_event_append",
			arm: func() {
				faultAfterPendingEventAppend = func(kind string, ev *delegationadminaudit.Event) error {
					if kind == "status" {
						return crash
					}
					return nil
				}
			},
			disarm:          func() { faultAfterPendingEventAppend = nil },
			wantEventBefore: true, wantMutationBefore: true,
		},
		{
			name: "before_pending_removal",
			arm: func() {
				faultBeforePendingRemoval = func(store string, ev *delegationadminaudit.Event) error {
					if store == labelStatus {
						return crash
					}
					return nil
				}
			},
			disarm:          func() { faultBeforePendingRemoval = nil },
			wantEventBefore: true, wantMutationBefore: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
			tc.arm()
			_, err := Run(f.recoverOpts())
			tc.disarm()
			if !errors.Is(err, crash) {
				t.Fatalf("Run = %v, want crash", err)
			}
			pending, perr := delegationwriteahead.ReadAll(f.dir, f.key)
			if perr != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorStatus {
				t.Fatalf("pending after crash = %+v, %v", pending, perr)
			}
			eventID := pending[0].Record.EventID
			recs := adminRecords(t, f)
			gotBefore := countKind(recs, "status_change")
			if tc.wantEventBefore && gotBefore != 1 || !tc.wantEventBefore && gotBefore != 0 {
				t.Fatalf("events before resume = %d, want wantEventBefore=%v", gotBefore, tc.wantEventBefore)
			}
			// Resume: P4 resolves the pending record or P6 repeats cleanly.
			if _, err := Run(f.recoverOpts()); err != nil {
				t.Fatalf("resume Run: %v", err)
			}
			recs = adminRecords(t, f)
			if got := countKind(recs, "status_change"); got != 1 {
				t.Fatalf("status_change events after resume = %d, want 1", got)
			}
			evID := ""
			for _, r := range recs {
				if r.Event.Kind == "status_change" {
					evID = r.Event.EventID
				}
			}
			if evID != eventID {
				t.Fatalf("event id after resume = %s, want pending id %s", evID, eventID)
			}
			if pending, err := delegationwriteahead.ReadAll(f.dir, f.key); err != nil || len(pending) != 0 {
				t.Fatalf("pending after resume = %+v, %v", pending, err)
			}
			// Repeated startup is idempotent.
			before := len(adminRecords(t, f))
			if _, err := Run(f.recoverOpts()); err != nil {
				t.Fatal(err)
			}
			if after := len(adminRecords(t, f)); after != before {
				t.Fatalf("repeated startup appended %d events", after-before)
			}
		})
	}
}

func TestAutomaticSetRuleEnabledCrashSafety(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatal(err)
	}
	installDisabledRuleSuccessor(t, f)
	crash := errors.New("crash during SetRuleEnabled")
	calls := 0
	faultAfterStoreComplete = func(store string) error {
		if store == labelStatus {
			calls++
			if calls == 2 {
				return crash
			}
		}
		return nil
	}
	_, err := Run(f.recoverOpts())
	faultAfterStoreComplete = nil
	if !errors.Is(err, crash) {
		t.Fatalf("Run = %v, want crash", err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, f.key)
	if err != nil || len(pending) != 1 || pending[0].Event.Kind != "status_change" || pending[0].Event.Reason != "set_rule" {
		t.Fatalf("pending after SetRule crash = %+v, %v", pending, err)
	}
	// The mutation applied, but its event is not yet appended.
	recs := adminRecords(t, f)
	setRuleBefore := 0
	for _, r := range recs {
		if r.Event.Kind == "status_change" && r.Event.Reason == "set_rule" {
			setRuleBefore++
		}
	}
	if setRuleBefore != 0 {
		t.Fatalf("set_rule event appended before resume: %d", setRuleBefore)
	}
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("resume Run: %v", err)
	}
	recs = adminRecords(t, f)
	setRule, setHeads := 0, 0
	for _, r := range recs {
		if r.Event.Kind == "status_change" {
			switch r.Event.Reason {
			case "set_rule":
				setRule++
			case "set_heads":
				setHeads++
			}
		}
	}
	if setRule != 1 || setHeads != 2 {
		t.Fatalf("after resume set_rule=%d set_heads=%d, want 1 and 2", setRule, setHeads)
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.key); err != nil || len(pending) != 0 {
		t.Fatalf("pending after resume = %+v, %v", pending, err)
	}
}

func TestAutomaticMutationAuditConflictAppendsIntegrityFailure(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	faultAfterPendingWrite = func(store string, ev *delegationadminaudit.Event) error {
		if store != labelStatus {
			return nil
		}
		adminDir, adminCP := storePaths(f.dir, labelAdminAudit)
		audit, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
		if err != nil {
			return err
		}
		conflict := *ev
		conflict.Reason = "conflicting_auto_event"
		_, aerr := audit.Append(conflict)
		_ = audit.Close()
		return aerr
	}
	_, err := Run(f.recoverOpts())
	faultAfterPendingWrite = nil
	if !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("Run with audit conflict = %v, want storage_integrity_failure", err)
	}
	recs := adminRecords(t, f)
	found := false
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "audit_conflict" {
			found = true
		}
	}
	if !found {
		t.Fatalf("automatic audit conflict did not append integrity_failure: %+v", recs)
	}
}

func TestIssuancePendingResolvesWithDisabledRuleNoKeys(t *testing.T) {
	f := newRecFixture(t, "i", delegationprovisioning.RoleIssuer)
	installDisabledRuleSuccessor(t, f)
	reqID := ids.UUIDv7()
	makeIssuanceAhead(t, f, reqID)
	evID := writeIssuancePending(t, f, reqID, ids.UUIDv7(), zeroDigest())
	if _, err := RecoverAdmin(f.recoverOpts()); err != nil {
		t.Fatalf("RecoverAdmin with disabled policy rule: %v", err)
	}
	recs := adminRecords(t, f)
	cred, integrity, foundID := 0, 0, false
	for _, r := range recs {
		switch r.Event.Kind {
		case "credential_issuance":
			cred++
			if r.Event.EventID == evID {
				foundID = true
			}
		case "integrity_failure":
			if r.Event.Reason == "committed_unregistered" {
				integrity++
			}
		}
	}
	if cred != 1 || !foundID || integrity != 1 {
		t.Fatalf("pending issuance resolution with disabled rule: cred=%d id=%v integrity=%d", cred, foundID, integrity)
	}
	if pending, err := delegationwriteahead.ReadAll(f.dir, f.key); err != nil || len(pending) != 0 {
		t.Fatalf("pending after resolution = %+v, %v", pending, err)
	}
}

func TestAutomaticMutationsWith128ByteDomainAndRuleIDs(t *testing.T) {
	domain := strings.Repeat("d", 128)
	ruleID := strings.Repeat("r", 128)
	f := newRecFixtureWith(t, "i", func(p *delegationpolicy.Policy, cfg *config.Config) {
		p.Domain = domain
		p.Rules[1].RuleID = ruleID
		cfg.DelegationStatusRuleID = ruleID
		cfg.DelegationIssuerRuleID = ruleID
	}, delegationprovisioning.RoleIssuer)
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("Run with 128-byte domain and rule IDs: %v", err)
	}
	head, err := f.policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	want := delegationstatus.Heads{RosterSeq: f.policy.RosterSeq, RosterDigest: f.policy.RosterDigest,
		PolicySeq: f.policy.Seq, PolicyDigest: head}
	if got := inspectStatusStore(t, f); got != want {
		t.Fatalf("status heads = %+v, want %+v", got, want)
	}
	recs := adminRecords(t, f)
	found := false
	for _, r := range recs {
		if r.Event.Kind == "status_change" && r.Event.Reason == "set_heads" {
			found = true
			if r.Event.Domain != domain {
				t.Fatalf("status_change domain = %d bytes, want 128", len(r.Event.Domain))
			}
		}
	}
	if !found {
		t.Fatalf("missing set_heads event after long-ID P6: %+v", recs)
	}
	before := len(adminRecords(t, f))
	if _, err := Run(f.recoverOpts()); err != nil {
		t.Fatalf("repeat Run: %v", err)
	}
	if after := len(adminRecords(t, f)); after != before {
		t.Fatalf("repeat Run appended %d events", after-before)
	}
}
