package delegation

// Record-side ledger damage: the grant half is covered elsewhere, and these
// mirror the same cases for records. A record the journal commits whose file
// cannot be listed or read, or that was moved out of records/, must be reported
// as damaged or uncommitted and must not be loaded as authority.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// recGapFixture is one ledger with a committed grant and a committed record,
// plus everything needed to reopen it the way a later process would.
type recGapFixture struct {
	keys    *testKeys
	sink    *auditSink
	dataDir string
	dir     string
	grantID string
	recID   string
}

// recGapLedger commits one grant and then one record resting on it.
func recGapLedger(t *testing.T) *recGapFixture {
	t.Helper()
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	dataDir := t.TempDir()
	l, err := Open(dataDir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	l.SetClearance(testClearance)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	raw := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	recID, err := delegate(t, l, raw)
	if err != nil {
		t.Fatalf("delegation: %v", err)
	}
	return &recGapFixture{keys: keys, sink: sink, dataDir: dataDir, dir: l.dir, grantID: grantID, recID: recID}
}

// reopen opens the same data dir with the same keys and sink.
func (f *recGapFixture) reopen(t *testing.T) *Ledger {
	t.Helper()
	got, err := Open(f.dataDir, f.keys.lookup, f.sink.sink)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	return got
}

func recGapGrantPath(f *recGapFixture, id string) string {
	return filepath.Join(f.dir, "grants", strings.TrimPrefix(id, "sha256:")+".json")
}

func recGapRecordPath(f *recGapFixture, id string) string {
	return filepath.Join(f.dir, "records", strings.TrimPrefix(id, "sha256:")+".json")
}

// recGapFindProblem reports whether problems holds one for id whose message
// contains substr. An empty kind matches either kind.
func recGapFindProblem(problems []DocProblem, kind, id, substr string) bool {
	for _, p := range problems {
		if (kind == "" || p.Kind == kind) && p.ID == id && strings.Contains(p.Problem, substr) {
			return true
		}
	}
	return false
}

// recGapSkipPermission leaves the permission tests out where mode bits are not
// enforced this way (Windows) or the caller ignores them (root).
func recGapSkipPermission(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not enforced the same way on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores the permission bits this test removes")
	}
}

// A committed record whose file cannot be read is reported as damaged, is not
// loaded, and has no chain to walk.
func TestLedgerDamageRecordFileUnreadable(t *testing.T) {
	recGapSkipPermission(t)
	f := recGapLedger(t)
	path := recGapRecordPath(f, f.recID)
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	got := f.reopen(t)
	// Where the directory scan already reported this id as unreadable, a dedupe
	// drops the second finding from the commit check, so accept either wording.
	damaged := got.Damaged()
	if !recGapFindProblem(damaged, JournalRecord, f.recID, "cannot be read") &&
		!recGapFindProblem(damaged, JournalRecord, f.recID, "missing or unreadable") {
		t.Fatalf("an unreadable record is not reported as damaged: %+v", damaged)
	}
	if _, ok := got.RecordRaw(f.recID); ok {
		t.Fatalf("an unreadable record was loaded as authority")
	}
	if _, err := got.ChainOf(f.recID); err == nil {
		t.Fatalf("a chain was reconstructed from an unreadable record")
	}
}

// A records directory that cannot be listed is reported as damaged, and the
// committed record it should have shown is not loaded.
func TestLedgerDamageRecordsDirUnlistable(t *testing.T) {
	recGapSkipPermission(t)
	f := recGapLedger(t)
	dir := filepath.Join(f.dir, "records")
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	got := f.reopen(t)
	if !recGapFindProblem(got.Damaged(), JournalRecord, f.recID, "missing or unreadable") {
		t.Fatalf("a records directory that cannot be listed is not reported as damaged: %+v", got.Damaged())
	}
	if _, ok := got.RecordRaw(f.recID); ok {
		t.Fatalf("a record in a directory that cannot be listed was loaded as authority")
	}
}

// A committed record moved from records/ into grants/ is reported as an
// uncommitted stray where it now sits, and as damage to the committed record
// whose file is gone from records/.
func TestLedgerDamageRecordInWrongDirectory(t *testing.T) {
	f := recGapLedger(t)
	from := recGapRecordPath(f, f.recID)
	to := recGapGrantPath(f, f.recID)
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}

	got := f.reopen(t)
	// The stray is classified by the directory it now sits in, so its kind is
	// the directory's kind; the id is still the record's own.
	if !recGapFindProblem(got.Uncommitted(), "", f.recID, "journal does not commit this document") {
		t.Fatalf("a record moved into grants/ is not reported as uncommitted: %+v", got.Uncommitted())
	}
	if _, ok := got.GrantRaw(f.recID); ok {
		t.Fatalf("a record moved into grants/ was loaded as a grant")
	}
	if !recGapFindProblem(got.Damaged(), JournalRecord, f.recID, "missing or unreadable") {
		t.Fatalf("a record moved out of records/ is not reported as damaged: %+v", got.Damaged())
	}
	if _, ok := got.RecordRaw(f.recID); ok {
		t.Fatalf("a record moved out of records/ was loaded as authority")
	}
}
