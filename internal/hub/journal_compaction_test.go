package hub

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestJournalCompactionKeepsLiveRecordsAndTombstones(t *testing.T) {
	defer fsutil.InjectNoDirSync()()
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.journal == nil {
		t.Fatal("journal not active on journal-only platform")
	}
	m.journal.compactAt = 1 // force compaction after every append
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	raw1 := sealed(t, "m1", "node-a", "node-b", "YQ", now.Add(time.Hour))
	raw2 := sealed(t, "m2", "node-a", "node-b", "Yg", now.Add(time.Hour))
	raw3 := sealed(t, "m3", "node-a", "node-b", "Yw", now.Add(time.Hour))
	for _, raw := range [][]byte{raw1, raw2, raw3} {
		if err := m.Put(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	path2 := m.file("node-a", "node-b", "m2")
	view2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Ack("node-b", []Ref{{From: "node-a", MsgID: "m2"}}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(m.file("node-a", "node-b", "m1"))
	if err != nil || len(body) == 0 {
		t.Fatalf("m1 view read: %v", err)
	}
	jbody, err := os.ReadFile(dir + "/journal.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(jbody)), "\n")
	if len(lines) != 3 {
		t.Fatalf("compacted journal has %d lines, want 3 (two live puts + one tombstone): %s", len(lines), jbody)
	}
	if !strings.Contains(string(jbody), `"op":"put"`) || !strings.Contains(string(jbody), `"op":"delete"`) {
		t.Fatalf("compacted journal missing put/delete entries: %s", jbody)
	}
	// Simulate a crash that brought the deleted view back.
	if err := os.WriteFile(path2, view2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m2.List("node-b", now)
	if err != nil || len(got) != 2 {
		t.Fatalf("after reopen: %d records, %v, want 2", len(got), err)
	}
	for _, raw := range got {
		if strings.Contains(string(raw), "m2") {
			t.Fatal("deleted record was resurrected after compaction")
		}
	}
}

func TestJournalCompactionFailureKeepsOldJournal(t *testing.T) {
	defer fsutil.InjectNoDirSync()()
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m.journal.compactAt = 1
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	raw1 := sealed(t, "m1", "node-a", "node-b", "YQ", now.Add(time.Hour))
	if err := m.Put(raw1, now); err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectRenameFailures(1, errors.New("compaction rename blocked"))
	raw2 := sealed(t, "m2", "node-a", "node-b", "Yg", now.Add(time.Hour))
	err = m.Put(raw2, now)
	restore()
	if err != nil {
		t.Fatalf("append after failed compaction returned error: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m2.List("node-b", now)
	if err != nil || len(got) != 2 {
		t.Fatalf("after compaction failure reopen: %d records, %v, want 2", len(got), err)
	}
}
