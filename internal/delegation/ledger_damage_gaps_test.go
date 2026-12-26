package delegation

// ARCH-514: test gaps in ledger damage detection.
//
// These cases cover four ways a committed document can disagree with the
// directory that holds it: a record overwritten after commit, a committed
// grant stored under the wrong kind directory, an unlistable grants directory,
// and a committed document whose bytes cannot be canonicalised.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// gapLedger opens a ledger in a known temp directory and returns both the
// ledger and the directory so a test can tamper with the files underneath it.
func gapLedger(t *testing.T, keys *testKeys, sink *auditSink) (*Ledger, string) {
	t.Helper()
	dir := t.TempDir()
	l, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	l.SetRosterFacts(rosterFor(keys, 1))
	l.SetClearance(testClearance)
	return l, dir
}

func gapGrantPath(l *Ledger, id string) string {
	return filepath.Join(l.dir, "grants", strings.TrimPrefix(id, "sha256:")+".json")
}

func gapRecordPath(l *Ledger, id string) string {
	return filepath.Join(l.dir, "records", strings.TrimPrefix(id, "sha256:")+".json")
}

// gapFindProblem reports whether problems contains a finding for the given kind
// and id whose sentence includes substr.
func gapFindProblem(problems []DocProblem, kind, id, substr string) bool {
	for _, p := range problems {
		if p.Kind == kind && p.ID == id && strings.Contains(p.Problem, substr) {
			return true
		}
	}
	return false
}

// A committed record whose file is overwritten with different content no longer
// hashes to its name. Open must report the hash mismatch and must not load it.
func TestLedgerDamageGapRecordFileOverwritten(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, dir := gapLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	recID, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{
		Grant: grantID, Worker: "worker", Slice: recordSlice()}))
	if err != nil {
		t.Fatalf("delegation: %v", err)
	}

	path := gapRecordPath(l, recID)
	if err := os.WriteFile(path, []byte(`{"v":1,"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatalf("Open after record overwrite: %v", err)
	}
	damaged := reopened.Damaged()
	if !gapFindProblem(damaged, JournalRecord, recID, "no longer hashes to its name") {
		t.Fatalf("overwritten committed record is not reported as a hash mismatch: %+v", damaged)
	}
	if _, ok := reopened.RecordRaw(recID); ok {
		t.Fatal("an overwritten committed record was loaded as authority")
	}
	if _, err := reopened.ChainOf(recID); err == nil {
		t.Fatal("ChainOf returned an overwritten committed record")
	}
}

// A committed grant whose document file sits under records/ instead of grants/
// is reported as uncommitted there, and the missing grants/ file is damage.
func TestLedgerDamageGapGrantInWrongDirectory(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, dir := gapLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	from := gapGrantPath(l, grantID)
	to := gapRecordPath(l, grantID)
	if err := os.Rename(from, to); err != nil {
		t.Fatalf("move grant file into records/: %v", err)
	}

	reopened, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatalf("Open after moving committed grant: %v", err)
	}
	if !gapFindProblem(reopened.Uncommitted(), JournalRecord, grantID, "journal does not commit this document") {
		t.Fatalf("grant file under records/ is not listed as uncommitted: %+v", reopened.Uncommitted())
	}
	if !gapFindProblem(reopened.Damaged(), JournalGrant, grantID, "missing or unreadable") {
		t.Fatalf("missing grants/ file is not reported as damage: %+v", reopened.Damaged())
	}
	if _, ok := reopened.GrantRaw(grantID); ok {
		t.Fatal("a committed grant stored under records/ was loaded as authority")
	}
	if got := reopened.Grants(); len(got) != 0 {
		t.Fatalf("Grants() returned %v, want none", got)
	}
}

// An unlistable grants/ directory must not break Open: the committed grant is
// reported as missing or unreadable and is not loaded.
func TestLedgerDamageGapGrantsDirUnlistable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod is not enforced on directory permissions on Windows")
	}
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, dir := gapLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	grantsDir := filepath.Join(l.dir, "grants")
	if err := os.Chmod(grantsDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(grantsDir, 0o700) })

	reopened, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatalf("Open with unlistable grants directory returned an error: %v", err)
	}
	if !gapFindProblem(reopened.Damaged(), JournalGrant, grantID, "missing or unreadable") {
		t.Fatalf("grant behind an unlistable directory is not reported as damage: %+v", reopened.Damaged())
	}
	if _, ok := reopened.GrantRaw(grantID); ok {
		t.Fatal("a grant behind an unlistable directory was loaded as authority")
	}
}

// A committed document whose bytes cannot be canonicalised makes idOf fail;
// Open reports the hash mismatch with no hash and does not load it.
func TestLedgerDamageGapDocumentCannotBeHashed(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, dir := gapLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")

	path := gapGrantPath(l, grantID)
	if err := os.WriteFile(path, []byte(`[1,2,3]`), 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatalf("Open after uncanonicalisable document: %v", err)
	}
	damaged := reopened.Damaged()
	if !gapFindProblem(damaged, JournalGrant, grantID, "no longer hashes to its name") {
		t.Fatalf("uncanonicalisable committed document is not reported as a hash mismatch: %+v", damaged)
	}
	if !gapFindProblem(damaged, JournalGrant, grantID, "(none)") {
		t.Fatalf("hash mismatch does not report (none) for the failed hash: %+v", damaged)
	}
	if _, ok := reopened.GrantRaw(grantID); ok {
		t.Fatal("an uncanonicalisable committed document was loaded as authority")
	}
}
