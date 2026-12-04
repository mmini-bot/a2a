package fsutil

// Batch thirty: Windows has no rename that can replace a file another process
// holds open, so a write that replaces a run record or a readiness signal can
// fail with a sharing violation for a moment and then succeed. The retry is
// what makes those records replaceable there; on this host a rename over an
// open file succeeds, so the failure has to be stated through the seam.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shortenRetryDelay(t *testing.T) {
	t.Helper()
	old := renameRetryDelay
	renameRetryDelay = time.Millisecond
	t.Cleanup(func() { renameRetryDelay = old })
}

func TestWriteFileAtomicRetriesARenameBlockedByAnOpenFile(t *testing.T) {
	shortenRetryDelay(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := InjectRenameFailures(3, errors.New("sharing violation"))
	defer restore()
	if _, err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic after three failed renames: %v; the retry is what makes a Windows record replaceable", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new" {
		t.Fatalf("the file = %q (%v); want the new content", b, err)
	}
}

func TestWriteFileAtomicGivesUpAndKeepsTheOldFile(t *testing.T) {
	shortenRetryDelay(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "instance.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := InjectRenameFailures(1000, errors.New("sharing violation"))
	defer restore()
	_, err := WriteFileAtomic(path, []byte("new"), 0o600)
	if err == nil {
		t.Fatal("WriteFileAtomic succeeded against a rename that never worked")
	}
	if !strings.Contains(err.Error(), "sharing violation") {
		t.Errorf("the error = %v; it must carry the reason the rename failed", err)
	}
	if b, rerr := os.ReadFile(path); rerr != nil || string(b) != "old" {
		t.Fatalf("the file = %q (%v); a failed write must leave the old one in place", b, rerr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("the temporary file %s was left behind by a failed rename", e.Name())
		}
	}
}
