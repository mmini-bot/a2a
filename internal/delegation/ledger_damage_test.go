package delegation

// The ledger's damage detection: a document the journal commits whose file is
// missing, unreadable, or no longer hashes to the id it is named by is never
// loaded as authority. It is reported by Damaged() with its kind, id, file and
// a problem that says what is wrong. InspectJournal distinguishes these same
// findings by entry and reports that the ledger does not verify. Damage and
// stray documents are separate findings, and both getters return copies.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// grantDocPath is the file a committed grant document is written to: the name
// is the hash alone, without the "sha256:" prefix a reference carries.
func grantDocPath(l *Ledger, id string) string {
	return filepath.Join(l.dir, "grants", strings.TrimPrefix(id, "sha256:")+".json")
}

// recordDocPath is the file a committed record document is written to.
func recordDocPath(l *Ledger, id string) string {
	return filepath.Join(l.dir, "records", strings.TrimPrefix(id, "sha256:")+".json")
}

// strayGrantDoc signs a well-formed grant that was never offered to the ledger
// and returns its bytes and id. The signature is real; the order is not.
func strayGrantDoc(t *testing.T, keys *testKeys, purpose string) ([]byte, string) {
	t.Helper()
	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: purpose, Dataset: testDataset,
		Slice: grantSlice(), RosterSeq: 1, ExpiresAt: inHour(), Redelegate: true, Allow: []string{"worker"}}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	id, err := idOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, id
}

// A committed grant whose file was deleted is damage: a reopened ledger and the
// read-only operator's reader both list only the surviving grant, neither loads
// the deleted one, and Damaged names its kind, id and file. The journal report
// on the same directory lists the entry as missing and does not verify.
func TestLedgerDamageDeletedGrantIsReportedNotLoaded(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "steward2", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	survivor := grantTo(t, l, keys, "keeper", "steward", "worker")
	deleted := grantTo(t, l, keys, "keeper", "steward2", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	if err := os.Remove(grantDocPath(l, deleted)); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"a reopened ledger", "the operator's reader"} {
		var got *Ledger
		var err error
		if name == "a reopened ledger" {
			got, err = Open(dataDir, keys.lookup, sink.sink)
		} else {
			got, err = OpenReadOnly(dataDir)
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g := got.Grants(); len(g) != 1 || g[0] != survivor {
			t.Fatalf("%s: the ledger holds %v, want only the surviving grant %s", name, g, survivor)
		}
		if _, ok := got.GrantRaw(deleted); ok {
			t.Fatalf("%s: a grant whose file is gone was loaded as authority", name)
		}
		d := got.Damaged()
		if len(d) != 1 {
			t.Fatalf("%s: Damaged reports %+v, want the one deleted grant", name, d)
		}
		if d[0].Kind != JournalGrant || d[0].ID != deleted || d[0].File != grantDocPath(l, deleted) {
			t.Fatalf("%s: the damaged document is reported as %+v, want kind %q id %s file %s",
				name, d[0], JournalGrant, deleted, grantDocPath(l, deleted))
		}
		if !strings.Contains(d[0].Problem, "the file is missing") {
			t.Fatalf("%s: the problem does not say the file is missing: %q", name, d[0].Problem)
		}
		if u := got.Uncommitted(); len(u) != 0 {
			t.Fatalf("%s: the missing document is reported as a stray: %+v", name, u)
		}
	}

	rep, err := InspectJournal(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var seq uint64
	for _, e := range l.Journal().Entries() {
		if e.ID == deleted {
			seq = e.Seq
		}
	}
	want := fmt.Sprintf("entry %d (%s)", seq, deleted)
	if len(rep.Missing) != 1 || rep.Missing[0] != want {
		t.Fatalf("the report lists %v as missing, want %q", rep.Missing, want)
	}
	if rep.Intact || !rep.Broken || len(rep.Mismatched) != 0 || len(rep.Unreadable) != 0 {
		t.Fatalf("a deleted document should only be reported as missing: %+v", rep)
	}
	if s := rep.Sentence(); !strings.Contains(s, "DOES NOT VERIFY") || !strings.Contains(s, deleted) {
		t.Fatalf("the operator's sentence does not report the missing document: %q", s)
	}
}

// A committed record whose file was deleted is damage of the other kind: the
// record is not held by RecordRaw, its chain cannot be walked, and Damaged
// names it as a delegation document. The grant beside it is still loaded.
func TestLedgerDamageDeletedRecordIsReportedNotLoaded(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	recID, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()}))
	if err != nil {
		t.Fatalf("delegation: %v", err)
	}
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	if err := os.Remove(recordDocPath(l, recID)); err != nil {
		t.Fatal(err)
	}

	got, err := OpenReadOnly(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.RecordRaw(recID); ok {
		t.Fatalf("a record whose file is gone was loaded as authority")
	}
	if _, err := got.ChainOf(recID); err == nil {
		t.Fatalf("the chain was rebuilt from a record the ledger does not hold")
	}
	if _, ok := got.GrantRaw(grantID); !ok {
		t.Fatalf("the intact grant was not loaded beside the damaged record")
	}
	d := got.Damaged()
	if len(d) != 1 {
		t.Fatalf("Damaged reports %+v, want the one deleted record", d)
	}
	if d[0].Kind != JournalRecord || d[0].ID != recID || d[0].File != recordDocPath(l, recID) {
		t.Fatalf("the damaged record is reported as %+v, want kind %q id %s file %s",
			d[0], JournalRecord, recID, recordDocPath(l, recID))
	}
	if !strings.Contains(d[0].Problem, "the file is missing") {
		t.Fatalf("the problem does not say the file is missing: %q", d[0].Problem)
	}
}

// A committed grant whose file was overwritten with other bytes is damage: the
// file name is the hash of the document, so different bytes are a different
// document. The altered bytes are not loaded under either id, the overwritten
// document is not in Grants, and a record that rests on it is refused the way
// the package refuses an unknown grant.
func TestLedgerDamageOverwrittenGrantDoesNotHashToItsName(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	// Well-formed, correctly signed bytes that are not the committed document:
	// a real grant the ledger was never offered, written over the file.
	otherRaw, otherID := strayGrantDoc(t, keys, "written over a committed document")
	if otherID == grantID {
		t.Fatalf("the fixture produced the same id for two different grants")
	}
	if err := os.WriteFile(grantDocPath(l, grantID), otherRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := OpenReadOnly(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.GrantRaw(grantID); ok {
		t.Fatalf("a document whose file no longer hashes to its name was loaded as authority")
	}
	if _, ok := got.GrantRaw(otherID); ok {
		t.Fatalf("the altered bytes were loaded under their own id: the journal never committed them")
	}
	if g := got.Grants(); len(g) != 0 {
		t.Fatalf("the ledger holds %v, want no grant", g)
	}
	if u := got.Uncommitted(); len(u) != 0 {
		t.Fatalf("a file the journal names is reported as a stray: %+v", u)
	}
	d := got.Damaged()
	if len(d) != 1 {
		t.Fatalf("Damaged reports %+v, want one finding for the overwritten grant", d)
	}
	p := d[0]
	if p.Kind != JournalGrant || p.ID != grantID || p.File != grantDocPath(l, grantID) ||
		!strings.Contains(p.Problem, "no longer hashes to its name") || !strings.Contains(p.Problem, shortHash(otherID)) {
		t.Fatalf("the overwritten grant is reported as %+v, want it named as not hashing to its name", p)
	}
	if strings.Contains(p.Problem, "missing") {
		t.Fatalf("a file that is present and overwritten is reported as missing: %q", p.Problem)
	}

	rep, err := InspectJournal(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Broken || len(rep.Missing) != 0 || len(rep.Unreadable) != 0 ||
		len(rep.Mismatched) != 1 || rep.Mismatched[0] != "entry 1 ("+grantID+")" {
		t.Fatalf("expected only a hash mismatch for the overwritten grant: %+v", rep)
	}

	// The authority path refuses a record resting on the overwritten grant as
	// it refuses an unknown grant.
	reopened, err := Open(dataDir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	rec := signedRecord(t, keys, "steward", &Record{Grant: grantID, Worker: "worker", Slice: recordSlice()})
	if _, err := delegate(t, reopened, rec); Refused(err) != ReasonUnknownGrant {
		t.Fatalf("a record resting on the overwritten grant was refused %q (%v), want %q",
			Refused(err), err, ReasonUnknownGrant)
	}
}

// A committed document whose file cannot be read is damage: the loader reports
// that the file cannot be read rather than believing or silently dropping it.
func TestLedgerDamageUnreadableDocumentIsReported(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))
	path := grantDocPath(l, grantID)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("the document remains readable with mode 000")
	} else if !os.IsPermission(err) {
		t.Fatal(err)
	}

	got, err := OpenReadOnly(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.GrantRaw(grantID); ok {
		t.Fatalf("a document whose file cannot be read was loaded as authority")
	}
	d := got.Damaged()
	if len(d) != 1 {
		t.Fatalf("Damaged reports %+v, want one finding for the unreadable grant", d)
	}
	p := d[0]
	if !strings.Contains(p.Problem, "cannot be read") || p.Kind != JournalGrant || p.ID != grantID || p.File != path {
		t.Fatalf("the unreadable document is reported as %+v, want kind %q id %s file %s and a problem that says it cannot be read",
			p, JournalGrant, grantID, path)
	}
	if strings.Contains(p.Problem, "missing") {
		t.Fatalf("a file that is present and unreadable is reported as missing: %q", p.Problem)
	}

	rep, err := InspectJournal(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Broken || len(rep.Missing) != 0 || len(rep.Mismatched) != 0 ||
		len(rep.Unreadable) != 1 || rep.Unreadable[0] != "entry 1 ("+grantID+")" {
		t.Fatalf("expected only an unreadable grant: %+v", rep)
	}
}

func TestInspectJournalExecuteOnlyRecordsDirectory(t *testing.T) {
	f := recGapLedger(t)
	dir := filepath.Join(f.dir, "records")
	if err := os.Chmod(dir, 0o100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("the records directory remains listable with mode 0100")
	} else if !os.IsPermission(err) {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(recGapRecordPath(f, f.recID)); err != nil {
		t.Fatalf("the record must still be readable by name: %v", err)
	}

	rep, err := InspectJournal(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || !rep.Broken || len(rep.Missing) != 0 || len(rep.Mismatched) != 0 ||
		len(rep.Unreadable) != 1 || rep.Unreadable[0] != "entry 2 ("+f.recID+")" {
		t.Fatalf("expected only the record in the unlistable directory to be unreadable: %+v", rep)
	}
	reader, err := OpenReadOnly(f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if d := reader.Damaged(); len(d) != 1 || d[0].Kind != JournalRecord || d[0].ID != f.recID {
		t.Fatalf("reader and inspection disagree on the damaged record: %+v", d)
	}
}

// Damage and a stray are two findings, not one: a deleted committed file and an
// uncommitted file written into grants/ are reported by their own getters, and
// the operator's sentence names both without calling the stray damage.
func TestLedgerDamageCoexistsWithAStray(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "steward2", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantTo(t, l, keys, "keeper", "steward", "worker")
	deleted := grantTo(t, l, keys, "keeper", "steward2", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	if err := os.Remove(grantDocPath(l, deleted)); err != nil {
		t.Fatal(err)
	}
	strayRaw, strayID := strayGrantDoc(t, keys, "unrecorded")
	if err := os.WriteFile(grantDocPath(l, strayID), strayRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	strayFile := "grants/" + strings.TrimPrefix(strayID, "sha256:") + ".json"

	got, err := Open(dataDir, keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Damaged(); len(d) != 1 || d[0].Kind != JournalGrant || d[0].ID != deleted {
		t.Fatalf("Damaged reports %+v, want only the deleted committed grant %s", d, deleted)
	}
	if u := got.Uncommitted(); len(u) != 1 || u[0].Kind != JournalGrant || u[0].ID != strayID {
		t.Fatalf("Uncommitted reports %+v, want only the stray grant %s", u, strayID)
	}

	rep, err := InspectJournal(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact {
		t.Fatalf("a missing committed document still reads intact: %+v", rep)
	}
	if len(rep.Uncommitted) != 1 || rep.Uncommitted[0] != strayFile {
		t.Fatalf("the report lists %v as uncommitted, want only %s", rep.Uncommitted, strayFile)
	}
	if rep.Problem == "" || strings.Contains(rep.Problem, strayFile) {
		t.Fatalf("the problem names the stray as damage: %q", rep.Problem)
	}
	s := rep.Sentence()
	if !strings.Contains(s, "DOES NOT VERIFY") || !strings.Contains(s, "stray document") ||
		!strings.Contains(s, deleted) || !strings.Contains(s, strayFile) {
		t.Fatalf("the operator's sentence does not report both findings: %q", s)
	}
}

// Damaged and Uncommitted hand back copies: a caller that edits the slice it
// was given changes its own copy only, and the next call returns the same
// findings unchanged.
func TestLedgerDamageGettersReturnCopies(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, _ := factsLedger(t, keys, sink)
	grantID := grantTo(t, l, keys, "keeper", "steward", "worker")
	dataDir := filepath.Dir(filepath.Dir(l.dir))

	if err := os.Remove(grantDocPath(l, grantID)); err != nil {
		t.Fatal(err)
	}
	strayRaw, strayID := strayGrantDoc(t, keys, "unrecorded")
	if err := os.WriteFile(grantDocPath(l, strayID), strayRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := OpenReadOnly(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	d1, u1 := got.Damaged(), got.Uncommitted()
	if len(d1) != 1 || len(u1) != 1 {
		t.Fatalf("Damaged reports %d and Uncommitted reports %d, want one finding from each", len(d1), len(u1))
	}
	wantD, wantU := d1[0], u1[0]

	// Rewrite the returned elements and extend the slices: the ledger's own
	// findings must not move.
	d1[0] = DocProblem{Kind: "tampered", ID: "sha256:other", File: "elsewhere", Problem: "tampered"}
	u1[0] = DocProblem{Kind: "tampered", ID: "sha256:other", File: "elsewhere", Problem: "tampered"}
	_ = append(d1, DocProblem{ID: "sha256:appended"})
	_ = append(u1, DocProblem{ID: "sha256:appended"})

	d2, u2 := got.Damaged(), got.Uncommitted()
	if len(d2) != 1 || d2[0] != wantD {
		t.Fatalf("Damaged changed after its result was edited: %+v, want %+v", d2, wantD)
	}
	if len(u2) != 1 || u2[0] != wantU {
		t.Fatalf("Uncommitted changed after its result was edited: %+v, want %+v", u2, wantU)
	}
}

func TestInspectJournalCanonicalHashAndReadOnlyCheckpoint(t *testing.T) {
	f := recGapLedger(t)
	path := recGapRecordPath(f, f.recID)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// The signature and JSON formatting are outside the document ID.
	delete(doc, "sig")
	formatted, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, formatted, 0o600); err != nil {
		t.Fatal(err)
	}

	log, head := journalPaths(f.dir)
	// A checkpoint at the start of this journal is valid but behind its tip.
	checkpoint := []byte(`{"entries":0,"tip":""}`)
	if err := os.WriteFile(head, checkpoint, 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines = append(lines, '{')
	if err := os.WriteFile(log, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectJournal(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Intact || !rep.UncommittedTail || rep.Head != 0 || rep.HeadTip != "" ||
		rep.Entries != 2 || len(rep.Sequence) != 2 || rep.Tip != rep.Sequence[1].Hash {
		t.Fatalf("canonical document and verified journal should be intact: %+v", rep)
	}
	if s := rep.Sentence(); !strings.Contains(s, "ignored because it never committed") || strings.Contains(s, "dropped") {
		t.Fatalf("inspection should explain why it ignored the partial line: %q", s)
	}
	for file, want := range map[string][]byte{log: lines, head: checkpoint, path: formatted} {
		got, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("inspection changed %s: %v", filepath.Base(file), err)
		}
	}

	if err := os.WriteFile(path, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err = InspectJournal(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Intact || len(rep.Mismatched) != 1 || !strings.Contains(rep.Mismatched[0], f.recID) {
		t.Fatalf("a non-object cannot hash to the committed record ID: %+v", rep)
	}
}
