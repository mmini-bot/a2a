package delegationprotection

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

func pendingFixture(t *testing.T) (string, *Store, *delegationadminaudit.Stream) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	protDir := filepath.Join(root, "state", "protection")
	protCP := filepath.Join(root, "protected", "protection.head")
	adminDir := filepath.Join(root, "state", "delegation-admin-audit")
	adminCP := filepath.Join(root, "protected", "delegation-admin-audit.head")
	must(t, os.MkdirAll(protDir, 0o700))
	must(t, os.MkdirAll(adminDir, 0o700))
	must(t, os.MkdirAll(filepath.Dir(protCP), 0o700))
	s, err := CreateStore(protDir, protCP, key, signed(t, genesis()))
	must(t, err)
	a, err := delegationadminaudit.Create(adminDir, adminCP, key)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	return root, s, a
}

func openPendingFixtures(t *testing.T, root string) (*Store, *delegationadminaudit.Stream) {
	t.Helper()
	s, err := OpenStore(filepath.Join(root, "state", "protection"), filepath.Join(root, "protected", "protection.head"), key)
	must(t, err)
	a, err := delegationadminaudit.Open(filepath.Join(root, "state", "delegation-admin-audit"),
		filepath.Join(root, "protected", "delegation-admin-audit.head"), key)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	return s, a
}

func pendingProtectionRecords(t *testing.T, root string) []delegationwriteahead.Pending {
	t.Helper()
	all, err := delegationwriteahead.ReadAll(root, key)
	must(t, err)
	out := make([]delegationwriteahead.Pending, 0)
	for i := range all {
		if all[i].Record.Locator.Type == delegationwriteahead.LocatorProtection {
			out = append(out, all[i])
		}
	}
	return out
}

func auditRecordsForPendingTest(t *testing.T, root string) []delegationadminaudit.Record {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(root, "state", "delegation-admin-audit"),
		filepath.Join(root, "protected", "delegation-admin-audit.head"), key)
	must(t, err)
	return recs
}

func TestProtectionPendingCrashAfterJournalCommitBeforeAudit(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	digest, err := c2.Digest()
	must(t, err)
	crash := errors.New("crash after journal commit")
	triggered := false
	restore := InjectFaultAfterJournalCommit(func(*Change) error {
		triggered = true
		return crash
	})
	res, err := s.ApplyAudited(audit, raw, "explicit_downgrade")
	restore()
	if !errors.Is(err, crash) || !triggered || res == nil || res.Notice == nil || !res.Notice.Applied {
		t.Fatalf("apply = %+v, %v triggered=%v", res, err, triggered)
	}
	must(t, errors.Join(s.Close(), audit.Close()))

	pending := pendingProtectionRecords(t, root)
	if len(pending) != 1 || pending[0].Record.Locator.ProtectionRevision != 2 ||
		pending[0].Record.Locator.ProtectionDigest != digest {
		t.Fatalf("pending after crash = %+v", pending)
	}
	if recs := auditRecordsForPendingTest(t, root); len(recs) != 0 {
		t.Fatalf("audit records after crash = %d, want 0", len(recs))
	}

	resolved, rerr := ResolvePendingProtectionAudit(root, key, nil)
	must(t, rerr)
	if resolved != 1 || len(pendingProtectionRecords(t, root)) != 0 {
		t.Fatalf("resolved = %d pending = %d", resolved, len(pendingProtectionRecords(t, root)))
	}
	recs := auditRecordsForPendingTest(t, root)
	if len(recs) != 1 || recs[0].Event.Kind != "protection_downgrade" ||
		recs[0].Event.Reason != "explicit_downgrade" || recs[0].Event.DetailDigest != digest {
		t.Fatalf("audit after recovery = %+v", recs)
	}
	if resolved, err := ResolvePendingProtectionAudit(root, key, nil); err != nil || resolved != 0 {
		t.Fatalf("idempotent resolve = %d, %v", resolved, err)
	}
	s2, audit2 := openPendingFixtures(t, root)
	must(t, s2.VerifyHeadAudit(audit2))
	must(t, errors.Join(s2.Close(), audit2.Close()))
}

func TestProtectionPendingCrashAfterAuditAppendBeforeRemoval(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	digest, err := c2.Digest()
	must(t, err)
	crash := errors.New("crash after audit append")
	triggered := false
	restore := InjectFaultAfterAuditAppend(func(*Change) error {
		triggered = true
		return crash
	})
	res, err := s.ApplyAudited(audit, raw, "explicit_downgrade")
	restore()
	if !errors.Is(err, crash) || !triggered || res == nil || res.Notice == nil || !res.Notice.Applied {
		t.Fatalf("apply = %+v, %v triggered=%v", res, err, triggered)
	}
	must(t, errors.Join(s.Close(), audit.Close()))

	pending := pendingProtectionRecords(t, root)
	if len(pending) != 1 {
		t.Fatalf("pending after crash = %d, want 1", len(pending))
	}
	if recs := auditRecordsForPendingTest(t, root); len(recs) != 1 || recs[0].Event.DetailDigest != digest {
		t.Fatalf("audit records after crash = %+v", recs)
	}
	resolved, rerr := ResolvePendingProtectionAudit(root, key, nil)
	must(t, rerr)
	if resolved != 1 || len(pendingProtectionRecords(t, root)) != 0 {
		t.Fatalf("resolved = %d pending = %d", resolved, len(pendingProtectionRecords(t, root)))
	}
	if recs := auditRecordsForPendingTest(t, root); len(recs) != 1 {
		t.Fatalf("audit records after recovery = %d, want 1", len(recs))
	}
	s2, audit2 := openPendingFixtures(t, root)
	must(t, s2.VerifyHeadAudit(audit2))
	must(t, errors.Join(s2.Close(), audit2.Close()))
}

func TestProtectionPendingAbsentMutationDiscarded(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	restore := fsutil.InjectFileSyncFailure(filepath.Join(root, "state", "protection"), errors.New("sync failure"))
	res, err := s.ApplyAudited(audit, raw, "explicit_downgrade")
	restore()
	if err == nil || res != nil {
		t.Fatalf("failed journal apply = %+v, %v", res, err)
	}
	must(t, errors.Join(s.Close(), audit.Close()))
	if pending := pendingProtectionRecords(t, root); len(pending) != 1 {
		t.Fatalf("pending after failed journal commit = %d, want 1", len(pending))
	}
	insp, ierr := InspectRecovery(filepath.Join(root, "state", "protection"), filepath.Join(root, "protected", "protection.head"), key)
	must(t, ierr)
	if insp.HeadSeq != 1 || insp.Ahead {
		t.Fatalf("protection journal after failed apply = %+v", insp)
	}
	resolved, rerr := ResolvePendingProtectionAudit(root, key, nil)
	must(t, rerr)
	if resolved != 1 || len(pendingProtectionRecords(t, root)) != 0 {
		t.Fatalf("resolved = %d pending = %d", resolved, len(pendingProtectionRecords(t, root)))
	}
	if recs := auditRecordsForPendingTest(t, root); len(recs) != 0 {
		t.Fatalf("audit records after discard = %d, want 0", len(recs))
	}
}

func TestProtectionPendingRetryCompletesAuditOnce(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	digest, err := c2.Digest()
	must(t, err)
	crash := errors.New("crash")
	restore := InjectFaultAfterJournalCommit(func(*Change) error { return crash })
	_, err = s.ApplyAudited(audit, raw, "explicit_downgrade")
	restore()
	if !errors.Is(err, crash) {
		t.Fatalf("first apply = %v", err)
	}
	must(t, errors.Join(s.Close(), audit.Close()))

	s2, audit2 := openPendingFixtures(t, root)
	res, err := s2.ApplyAudited(audit2, raw, "explicit_downgrade")
	must(t, err)
	if res == nil || res.Notice == nil || res.Notice.Applied || !res.Notice.Current || res.Notice.Downgrade == nil {
		t.Fatalf("retry result = %+v", res)
	}
	if len(res.AuditRecords) != 1 || res.AuditRecords[0].Event.DetailDigest != digest {
		t.Fatalf("retry audit records = %+v", res.AuditRecords)
	}
	if len(pendingProtectionRecords(t, root)) != 0 {
		t.Fatal("pending record remains after retry")
	}
	res2, err := s2.ApplyAudited(audit2, raw, "explicit_downgrade")
	must(t, err)
	if res2 == nil || len(res2.AuditRecords) != 0 {
		t.Fatalf("second retry appended duplicate audit: %+v", res2)
	}
	if recs := auditRecordsForPendingTest(t, root); len(recs) != 1 {
		t.Fatalf("audit records = %d, want 1", len(recs))
	}
	must(t, s2.VerifyHeadAudit(audit2))
	must(t, errors.Join(s2.Close(), audit2.Close()))
}

func largeProtectionChange(t *testing.T, base *Change, offset int) (*Change, []byte) {
	t.Helper()
	const names = "abcdefghijklmnopqrstuvwxyz0123456789"
	name := func(i int) string {
		return string([]byte{names[(i/len(names))%len(names)], names[i%len(names)]})
	}
	c := next(t, base)
	c.DefaultState = Observe
	c.Rules = []Rule{}
	var raw []byte
	for i := 0; i < 200; i++ {
		idx := offset + i
		c.Rules = append(c.Rules, Rule{
			Operation: "send.text", MessageKind: "msg.text",
			RepresentedAgent: name(idx / len(names)), DestinationAgent: name(idx % len(names)),
			State: Observe,
		})
		b, err := Sign(c, key)
		if err != nil {
			c.Rules = c.Rules[:len(c.Rules)-1]
			break
		}
		raw = b
	}
	if raw == nil || len(c.Rules) < 100 {
		t.Fatalf("large protection change has only %d rules: %s", len(c.Rules), fmt.Sprint(raw != nil))
	}
	if len(raw) > MaxChangeBytes {
		t.Fatalf("large protection change is %d bytes", len(raw))
	}
	return c, raw
}

func TestProtectionPendingLargeTransitionCrashRecovery(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2, raw := largeProtectionChange(t, genesis(), 0)
	digest, err := c2.Digest()
	must(t, err)
	crash := errors.New("crash after large journal commit")
	restore := InjectFaultAfterJournalCommit(func(*Change) error { return crash })
	res, err := s.ApplyAudited(audit, raw, "explicit_downgrade")
	restore()
	if !errors.Is(err, crash) || res == nil || res.Notice == nil || !res.Notice.Applied {
		t.Fatalf("large apply = %+v, %v", res, err)
	}
	transitionCount := len(res.Events)
	if transitionCount < 100 {
		t.Fatalf("large transition count = %d", transitionCount)
	}
	must(t, errors.Join(s.Close(), audit.Close()))

	pending := pendingProtectionRecords(t, root)
	if len(pending) != 1 {
		t.Fatalf("pending after large crash = %d, want 1", len(pending))
	}
	pendingRaw, err := os.ReadFile(pending[0].Path)
	must(t, err)
	if len(pendingRaw) <= 64<<10 {
		t.Fatalf("large pending record is %d bytes, want above prior 64 KiB limit", len(pendingRaw))
	}
	if len(pending[0].Events) != transitionCount {
		t.Fatalf("pending events = %d, want %d", len(pending[0].Events), transitionCount)
	}

	resolved, rerr := ResolvePendingProtectionAudit(root, key, nil)
	must(t, rerr)
	if resolved != 1 || len(pendingProtectionRecords(t, root)) != 0 {
		t.Fatalf("resolved = %d pending = %d", resolved, len(pendingProtectionRecords(t, root)))
	}
	recs := auditRecordsForPendingTest(t, root)
	if len(recs) != transitionCount {
		t.Fatalf("large audit records = %d, want %d", len(recs), transitionCount)
	}
	for i := range recs {
		if recs[i].Event.DetailDigest != digest || recs[i].Event.Kind != "protection_downgrade" {
			t.Fatalf("large audit record %d = %+v", i, recs[i].Event)
		}
	}
	s2, audit2 := openPendingFixtures(t, root)
	must(t, s2.VerifyHeadAudit(audit2))
	must(t, errors.Join(s2.Close(), audit2.Close()))
}

func TestProtectionPendingConflictAppendsIntegrityFailure(t *testing.T) {
	root, s, audit := pendingFixture(t)
	c2 := next(t, genesis())
	raw := signed(t, c2)
	digest, err := c2.Digest()
	must(t, err)
	if _, err := s.ApplyAudited(audit, raw, "explicit_downgrade"); err != nil {
		t.Fatal(err)
	}
	must(t, errors.Join(s.Close(), audit.Close()))

	events, err := buildAuditEvents(genesis(), c2, digest, Transitions(genesis(), c2), "other_reason")
	must(t, err)
	desired, raws, err := desiredProtectionEvents(events)
	must(t, err)
	loc := delegationwriteahead.Locator{
		Type:               delegationwriteahead.LocatorProtection,
		ProtectionRevision: c2.Revision, ProtectionDigest: digest,
	}
	rec, recRaw, err := delegationwriteahead.NewRecordWithEvents(raws, loc, key)
	must(t, err)
	must(t, delegationwriteahead.Write(root, rec.EventID, recRaw))

	resolved, rerr := ResolvePendingProtectionAudit(root, key, nil)
	want(t, rerr, delegationadminaudit.ErrConflict)
	if resolved != 0 {
		t.Fatalf("conflicted resolve = %d, want 0", resolved)
	}
	recs := auditRecordsForPendingTest(t, root)
	if len(recs) != 2 || recs[0].Event.Kind != "protection_downgrade" ||
		recs[1].Event.Kind != "integrity_failure" || recs[1].Event.Reason != "audit_conflict" ||
		recs[1].Event.DetailDigest != desired[0].digest {
		t.Fatalf("audit stream after pending conflict = %+v", recs)
	}
	if len(pendingProtectionRecords(t, root)) != 1 {
		t.Fatal("conflicted pending record was removed before resolution")
	}
}
