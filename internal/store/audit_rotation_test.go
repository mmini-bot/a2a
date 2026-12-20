package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestAuditRotationRetainsCompressedArchive(t *testing.T) {
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": "m-archive"}); err != nil {
		t.Fatal(err)
	}
	st.auditMu.Lock()
	err = st.rotateAuditLocked(time.Now(), 1, time.Hour)
	st.auditMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(st.auditLog); !os.IsNotExist(err) {
		t.Fatalf("audit.log still exists after rotation: %v", err)
	}
	names, _ := auditArchiveNames(filepath.Join(dataDir, "log"))
	if len(names) != 1 {
		t.Fatalf("archives = %v, want 1", names)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "log", names[0]+".jsonl.gz")); err != nil {
		t.Fatalf("compressed archive missing: %v", err)
	}
	if err := st.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": "m-current"}); err != nil {
		t.Fatal(err)
	}
	idsGot, err := EnqueuedIDs(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(idsGot) != 2 || idsGot[0] != "m-archive" || idsGot[1] != "m-current" {
		t.Fatalf("EnqueuedIDs = %v, want archive then current", idsGot)
	}
	lines, err := AuditLines(dataDir, "m-archive")
	if err != nil || len(lines) != 1 {
		t.Fatalf("AuditLines archive = %d lines, %v", len(lines), err)
	}
}

func TestAuditRotationByAgeAndPrune(t *testing.T) {
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Audit(map[string]any{"side": "sender", "event": "enqueue", "msg_id": "old"}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-AuditRetainAge - time.Hour)
	if err := os.Chtimes(st.auditLog, old, old); err != nil {
		t.Fatal(err)
	}
	st.auditMu.Lock()
	err = st.rotateAuditLocked(time.Now(), AuditRotateBytes, AuditRetainAge)
	st.auditMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	names, _ := auditArchiveNames(filepath.Join(dataDir, "log"))
	if len(names) != 1 {
		t.Fatalf("age rotation archives = %v, want 1", names)
	}
	// Rotate more times than the bound; the oldest archives are pruned.
	base := time.Now().Add(2 * time.Second)
	for i := 0; i < AuditMaxArchives+2; i++ {
		if err := st.Audit(map[string]any{"event": "enqueue", "msg_id": "m-" + string(rune('a'+i))}); err != nil {
			t.Fatal(err)
		}
		st.auditMu.Lock()
		err = st.rotateAuditLocked(base.Add(time.Duration(i)*time.Second), 1, time.Hour)
		st.auditMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	names, _ = auditArchiveNames(filepath.Join(dataDir, "log"))
	if len(names) > AuditMaxArchives {
		t.Fatalf("archives = %d, want <= %d", len(names), AuditMaxArchives)
	}
}

func TestEnqueuedIDsExcludesPurgedOutbox(t *testing.T) {
	dataDir := t.TempDir()
	st, err := Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	old := now.Add(-OutboxRetention - time.Hour)
	if err := st.PutOut(&OutRecord{
		MsgID: "m-purged", Peer: "b", Kind: envelope.KindText,
		CreatedAt: ids.Format(old), Deadline: old.Add(time.Hour), PayloadHash: "p",
		State: envelope.Done, History: []Transition{{At: ids.Format(old), State: string(envelope.Done)}},
		Envelope: []byte(`"x"`),
	}); err != nil {
		t.Fatal(err)
	}
	before, err := EnqueuedIDs(dataDir)
	if err != nil || len(before) != 1 || before[0] != "m-purged" {
		t.Fatalf("before purge EnqueuedIDs = %v, %v", before, err)
	}
	res := st.Purge(now)
	if res.Outbox != 1 {
		t.Fatalf("purged outbox = %d, want 1", res.Outbox)
	}
	after, err := EnqueuedIDs(dataDir)
	if err != nil || len(after) != 0 {
		t.Fatalf("after purge EnqueuedIDs = %v, %v", after, err)
	}
	lines, err := AuditLines(dataDir, "m-purged")
	if err != nil || len(lines) < 2 {
		t.Fatalf("audit lines after purge = %d, %v", len(lines), err)
	}
}
