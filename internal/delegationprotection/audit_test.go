package delegationprotection

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
)

func freshAuditStream(t *testing.T, priv ed25519.PrivateKey) (*delegationadminaudit.Stream, string, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "admin-state")
	cp := filepath.Join(root, "admin-protected", "admin.head")
	must(t, os.MkdirAll(dir, 0700))
	must(t, os.MkdirAll(filepath.Dir(cp), 0700))
	stream, err := delegationadminaudit.Create(dir, cp, priv)
	must(t, err)
	t.Cleanup(func() { stream.Close() })
	return stream, dir, cp
}

func freshWithInitial(t *testing.T, initial *Change) *Store {
	t.Helper()
	dir, cp := paths(t)
	s, err := CreateStore(dir, cp, key, signed(t, initial))
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestApplyAuditedUpgradeAndDowngrade(t *testing.T) {
	init := genesis()
	init.DefaultState = Disabled
	s := freshWithInitial(t, init)
	audit, auditDir, auditCP := freshAuditStream(t, key)

	// Upgrade: disabled -> observe records protection_state_change.
	c2 := next(t, init)
	c2.DefaultState = Observe
	raw2 := signed(t, c2)
	res2, err := s.ApplyAudited(audit, raw2, "enable_observation")
	must(t, err)
	if res2 == nil || res2.Notice == nil || !res2.Notice.Applied || !res2.Notice.Current || res2.Notice.Downgrade != nil {
		t.Fatalf("unexpected upgrade notice: %+v", res2)
	}
	if len(res2.Events) != 1 || len(res2.AuditRecords) != 1 {
		t.Fatalf("expected 1 upgrade audit record, got events=%d records=%d", len(res2.Events), len(res2.AuditRecords))
	}
	ev2 := res2.Events[0]
	if ev2.Kind != "protection_state_change" || ev2.FromState != "disabled" || ev2.ToState != "observe" ||
		ev2.ProtectionRevision != 2 || ev2.DetailDigest != res2.Notice.Digest ||
		ev2.ReceiverNode != c2.ReceiverNode || ev2.ActorKID != c2.KeyID || ev2.Domain != c2.Domain ||
		ev2.Reason != "enable_observation" {
		t.Fatalf("unexpected upgrade event: %+v", ev2)
	}

	// Upgrade: observe -> required-fresh records protection_state_change.
	c3 := next(t, c2)
	c3.DefaultState = RequiredFresh
	raw3 := signed(t, c3)
	res3, err := s.ApplyAudited(audit, raw3, "enable_enforcement")
	must(t, err)
	if res3.Notice.Downgrade != nil || len(res3.AuditRecords) != 1 || res3.Events[0].Kind != "protection_state_change" ||
		res3.Events[0].FromState != "observe" || res3.Events[0].ToState != "required-fresh" {
		t.Fatalf("unexpected enforcement upgrade: %+v", res3)
	}

	// Explicit downgrade: required-fresh -> observe records protection_downgrade.
	c4 := next(t, c3)
	c4.DefaultState = Observe
	raw4 := signed(t, c4)
	res4, err := s.ApplyAudited(audit, raw4, "explicit_downgrade")
	must(t, err)
	if res4.Notice.Downgrade == nil || len(res4.AuditRecords) != 1 {
		t.Fatalf("expected downgrade notice and 1 audit record: %+v", res4)
	}
	ev4 := res4.Events[0]
	if ev4.Kind != "protection_downgrade" || ev4.FromState != "required-fresh" || ev4.ToState != "observe" ||
		ev4.ProtectionRevision != 4 || ev4.DetailDigest != res4.Notice.Digest || ev4.Reason != "explicit_downgrade" {
		t.Fatalf("unexpected downgrade event: %+v", ev4)
	}

	// Reopen audit stream and verify head is durable at seq 3.
	must(t, audit.Close())
	reopened, err := delegationadminaudit.Open(auditDir, auditCP, key)
	must(t, err)
	defer reopened.Close()
	head, ok, err := reopened.Head()
	must(t, err)
	if !ok || head.Seq != 3 || head.Event.Kind != "protection_downgrade" || head.Event.ProtectionRevision != 4 {
		t.Fatalf("unexpected reopened audit head: ok=%v head=%+v", ok, head)
	}
}

func TestApplyAuditedMixedRuleAndUnavailableTransitions(t *testing.T) {
	init := genesis()
	init.DefaultState = RequiredBounded
	init.Rules = []Rule{
		{Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "alice", DestinationAgent: "bob", State: RequiredFresh},
		{Operation: "send.task", MessageKind: "msg.task", RepresentedAgent: "alice", DestinationAgent: "bob", State: RequiredFresh},
	}
	s := freshWithInitial(t, init)
	audit, _, _ := freshAuditStream(t, key)

	// In one revision:
	// - send.text alice->bob downgrades required-fresh -> observe (protection_downgrade)
	// - send.task alice->bob is removed, becoming unavailable under required-bounded default (fail-closed -> protection_state_change, NOT downgrade)
	// - send.task carol->dave enters from unavailable under required-bounded default to observe (protection_downgrade)
	c2 := next(t, init)
	c2.DefaultState = RequiredBounded
	c2.Rules = []Rule{
		{Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "alice", DestinationAgent: "bob", State: Observe},
		{Operation: "send.task", MessageKind: "msg.task", RepresentedAgent: "carol", DestinationAgent: "dave", State: Observe},
	}
	res, err := s.ApplyAudited(audit, signed(t, c2), "mixed_update")
	must(t, err)
	if len(res.Transitions) != 3 || len(res.Events) != 3 || len(res.AuditRecords) != 3 {
		t.Fatalf("expected 3 transitions and audit records, got %d/%d/%d", len(res.Transitions), len(res.Events), len(res.AuditRecords))
	}
	if res.Notice.Downgrade == nil || len(res.Notice.Downgrade.Changes) != 2 {
		t.Fatalf("expected 2 downgrades in notice, got %+v", res.Notice.Downgrade)
	}
	if res.Events[0].Kind != "protection_downgrade" || res.Events[0].FromState != "required-fresh" || res.Events[0].ToState != "observe" {
		t.Fatalf("event 0: %+v", res.Events[0])
	}
	if res.Events[1].Kind != "protection_state_change" || res.Events[1].FromState != "required-fresh" || res.Events[1].ToState != "required-bounded" {
		t.Fatalf("event 1 (fail-closed removal): %+v", res.Events[1])
	}
	if res.Events[2].Kind != "protection_downgrade" || res.Events[2].FromState != "required-bounded" || res.Events[2].ToState != "observe" {
		t.Fatalf("event 2 (from unavailable to observe): %+v", res.Events[2])
	}
	if res.Events[0].EventID == res.Events[1].EventID || res.Events[1].EventID == res.Events[2].EventID || res.Events[0].EventID == res.Events[2].EventID {
		t.Fatalf("duplicate event IDs: %+v", res.Events)
	}
}

func TestApplyAuditedFailClosedChecks(t *testing.T) {
	s := fresh(t)
	audit, _, _ := freshAuditStream(t, key)

	// Nil audit stream fails closed before mutating store.
	c2 := next(t, genesis())
	raw2 := signed(t, c2)
	if res, err := s.ApplyAudited(nil, raw2, "downgrade"); res != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil audit stream: %v, %v", res, err)
	}
	checkState(t, s, RequiredFresh)

	// Unauthorized signer fails closed with no audit record.
	_, attacker, err := ed25519.GenerateKey(nil)
	must(t, err)
	badSigner := next(t, genesis())
	badSigner.KeyID = identity.Fingerprint(attacker.Public().(ed25519.PublicKey))
	badRaw, err := Sign(badSigner, attacker)
	must(t, err)
	if res, err := s.ApplyAudited(audit, badRaw, "unauthorized"); res != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unauthorized signer: %v, %v", res, err)
	}
	checkState(t, s, RequiredFresh)

	// Invalid reason fails closed before mutating store.
	if res, err := s.ApplyAudited(audit, raw2, "INVALID-REASON!"); res != nil || !errors.Is(err, delegationadminaudit.ErrInvalid) {
		t.Fatalf("invalid reason: %v, %v", res, err)
	}
	checkState(t, s, RequiredFresh)

	// No-op change (no effective state transition) fails closed before mutating store.
	noop := next(t, genesis())
	noop.DefaultState = RequiredFresh
	if res, err := s.ApplyAudited(audit, signed(t, noop), "noop_change"); res != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("no-op change: %v, %v", res, err)
	}
	checkState(t, s, RequiredFresh)

	// Genesis revision (rev 1) cannot be applied as a state transition.
	if res, err := s.ApplyAudited(audit, signed(t, genesis()), "genesis_retry"); res != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("genesis apply: %v, %v", res, err)
	}

	// Verify audit stream is still empty (0 records).
	head, ok, err := audit.Head()
	must(t, err)
	if ok || head != nil {
		t.Fatalf("expected empty audit stream after rejected applies, got %+v", head)
	}

	// Closed audit stream fails closed before mutating store.
	must(t, audit.Close())
	if res, err := s.ApplyAudited(audit, raw2, "after_close"); res != nil || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed audit stream: %v, %v", res, err)
	}
	checkState(t, s, RequiredFresh)
}

func TestApplyAuditedRetryAndCrashBeforeAuditRecovery(t *testing.T) {
	s := fresh(t)
	audit, _, _ := freshAuditStream(t, key)

	c2 := next(t, genesis())
	raw2 := signed(t, c2)

	// Simulate a crash after protection journal commit but before admin audit append.
	notice, err := s.Apply(raw2)
	must(t, err)
	if !notice.Applied || notice.Downgrade == nil {
		t.Fatalf("unexpected direct apply notice: %+v", notice)
	}
	s2 := reopen(t, s, nil)

	// Retrying through ApplyAudited repairs the missing audit record.
	res, err := s2.ApplyAudited(audit, raw2, "explicit_downgrade")
	must(t, err)
	if res.Notice.Applied || !res.Notice.Current || res.Notice.Downgrade == nil || len(res.AuditRecords) != 1 {
		t.Fatalf("expected crash-before-audit recovery to append 1 record: %+v", res)
	}
	if res.AuditRecords[0].Event.Kind != "protection_downgrade" || res.AuditRecords[0].Seq != 1 {
		t.Fatalf("unexpected recovered audit record: %+v", res.AuditRecords[0])
	}

	// Repeating the exact same retry deduplicates without appending a second record.
	resDup, err := s2.ApplyAudited(audit, raw2, "explicit_downgrade")
	must(t, err)
	if resDup.Notice.Applied || !resDup.Notice.Current || len(resDup.AuditRecords) != 0 {
		t.Fatalf("expected deduplicated retry with 0 new records: %+v", resDup)
	}
	head, ok, err := audit.Head()
	must(t, err)
	if !ok || head.Seq != 1 {
		t.Fatalf("expected audit head seq 1 after deduplicated retry, got %+v", head)
	}

	// Retrying the same revision with a conflicting reason fails closed.
	if _, err := s2.ApplyAudited(audit, raw2, "different_reason"); !errors.Is(err, delegationadminaudit.ErrConflict) {
		t.Fatalf("expected ErrConflict on retry with different reason, got %v", err)
	}
}

func TestApplyAuditedAuditsWhenCheckpointPublishFails(t *testing.T) {
	s := fresh(t)
	audit, _, _ := freshAuditStream(t, key)

	c2 := next(t, genesis())
	raw2 := signed(t, c2)

	// Inject a checkpoint file sync failure so Apply commits to the journal
	// and returns a non-nil notice alongside a checkpoint error.
	func() {
		defer fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)()
		res, err := s.ApplyAudited(audit, raw2, "checkpoint_retry")
		want(t, err, failure)
		if res == nil || res.Notice == nil || !res.Notice.Applied {
			t.Fatalf("expected applied notice with checkpoint error, got res=%+v err=%v", res, err)
		}
		if len(res.AuditRecords) != 1 || res.AuditRecords[0].Event.Kind != "protection_downgrade" {
			t.Fatalf("expected durable audit record despite checkpoint error: %+v", res)
		}
	}()

	// Retry repairs protection checkpoint without duplicating the audit record.
	resRetry, err := s.ApplyAudited(audit, raw2, "checkpoint_retry")
	must(t, err)
	if resRetry.Notice.Applied || !resRetry.Notice.Current || len(resRetry.AuditRecords) != 0 {
		t.Fatalf("expected repaired retry with 0 duplicate audit records: %+v", resRetry)
	}
	head, ok, err := audit.Head()
	must(t, err)
	if !ok || head.Seq != 1 {
		t.Fatalf("expected single audit record after retry, got %+v", head)
	}
}

func TestApplyAuditedConflictAppendsIntegrityFailure(t *testing.T) {
	s := fresh(t)
	audit, auditDir, auditCP := freshAuditStream(t, key)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	digest, err := c2.Digest()
	must(t, err)
	if _, err := s.ApplyAudited(audit, raw, "explicit_downgrade"); err != nil {
		t.Fatal(err)
	}
	events, err := buildAuditEvents(genesis(), c2, digest, Transitions(genesis(), c2), "other_reason")
	must(t, err)
	wantDigest, err := events[0].Digest()
	must(t, err)
	if _, err := s.ApplyAudited(audit, raw, "other_reason"); !errors.Is(err, delegationadminaudit.ErrConflict) {
		t.Fatalf("conflicting apply = %v, want ErrConflict", err)
	}
	must(t, audit.Close())
	reopened, err := delegationadminaudit.Open(auditDir, auditCP, key)
	must(t, err)
	defer reopened.Close()
	recs, err := reopened.Records()
	must(t, err)
	if len(recs) != 2 || recs[0].Event.Kind != "protection_downgrade" ||
		recs[1].Event.Kind != "integrity_failure" || recs[1].Event.Reason != "audit_conflict" ||
		recs[1].Event.DetailDigest != wantDigest {
		t.Fatalf("audit stream after apply conflict = %+v", recs)
	}
}

func TestVerifyHeadAuditRequiresEveryTransition(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		initial := genesis()
		s := freshWithInitial(t, initial)
		audit, _, _ := freshAuditStream(t, key)
		must(t, s.VerifyHeadAudit(audit))
		c := next(t, initial)
		c.Rules = []Rule{rule(Disabled)}
		raw := signed(t, c)
		notice, err := s.Apply(raw)
		must(t, err)
		events, err := buildAuditEvents(initial, c, notice.Digest, Transitions(initial, c), "change_policy")
		must(t, err)
		if len(events) != 2 {
			t.Fatal("expected two transitions")
		}
		_, err = audit.Append(events[0])
		must(t, err)
		want(t, s.VerifyHeadAudit(audit), delegationadminaudit.ErrCorrupt)
		if conflict {
			events[1].Reason = "different_reason"
			_, err = audit.Append(events[1])
			must(t, err)
			want(t, s.VerifyHeadAudit(audit), delegationadminaudit.ErrCorrupt)
			continue
		}
		result, err := s.ApplyAudited(audit, raw, "change_policy")
		must(t, err)
		if len(result.AuditRecords) != 1 {
			t.Fatal("partial audit was not repaired exactly once")
		}
		must(t, s.VerifyHeadAudit(audit))
	}
}
