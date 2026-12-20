package hub

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestMailboxJournalReplaysPutAndDeleteAfterViewLoss(t *testing.T) {
	defer fsutil.InjectNoDirSync()()
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	raw := sealed(t, "m-journal", "node-a", "node-b", "YQ", now.Add(time.Hour))
	if err := m.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-journal")
	view, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := m2.List("node-b", now)
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], raw) {
		t.Fatalf("journal did not replay put: len=%d err=%v", len(got), err)
	}
	if err := m2.Ack("node-b", []Ref{{From: "node-a", MsgID: "m-journal"}}); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash that undid the unlink: the view file is back, but the
	// journal's delete must remain authoritative.
	if err := os.WriteFile(path, view, 0o600); err != nil {
		t.Fatal(err)
	}
	m3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = m3.List("node-b", now)
	if err != nil || len(got) != 0 {
		t.Fatalf("journal did not replay delete: len=%d err=%v", len(got), err)
	}
}
