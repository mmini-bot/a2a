//go:build windows

package fsutil

// Windows cannot sync a directory at all (see syncdir_windows.go). The write
// helpers must say so after the file is in place - DurabilityJournalOnly, not
// an error and not nil-with-full-promise. These tests assert the documented
// result, not that the bytes are missing: the bytes are on disk.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomicReportsThatTheDirectoryCannotBeSynced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	d, err := WriteFileAtomic(path, []byte("new"), 0o600)
	if err != nil {
		t.Fatalf("WriteFileAtomic returned %v on Windows; a platform that cannot sync a directory is not a failed write", err)
	}
	if d != DurabilityJournalOnly {
		t.Fatalf("WriteFileAtomic reported %q on Windows; want journal-only, because the rename is in place but its durability cannot be proven here", d)
	}
	if got, rerr := os.ReadFile(path); rerr != nil || string(got) != "new" {
		t.Errorf("the file should be in place even though its durability is unproven: %q, %v", got, rerr)
	}

	path = filepath.Join(dir, "created.json")
	d, err = CreateFileExclusive(path, []byte("first"), 0o600)
	if err != nil {
		t.Fatalf("CreateFileExclusive returned %v on Windows; want no error", err)
	}
	if d != DurabilityJournalOnly {
		t.Errorf("CreateFileExclusive reported %q on Windows; want journal-only", d)
	}
	if got, rerr := os.ReadFile(path); rerr != nil || string(got) != "first" {
		t.Errorf("the created file should be in place: %q, %v", got, rerr)
	}
	if _, err := CreateFileExclusive(path, []byte("second"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Errorf("creating the same path twice returned %v; want an error matching os.ErrExist", err)
	}
}

// SyncDir is the seam itself: on this platform it must not pretend, and it must
// not turn the platform's limit into the caller's failure either.
func TestSyncDirReportsUnsupported(t *testing.T) {
	d, err := SyncDir(t.TempDir())
	if err != nil {
		t.Fatalf("SyncDir returned %v on Windows; want no error", err)
	}
	if d != DurabilityJournalOnly {
		t.Fatalf("SyncDir reported %q on Windows; want journal-only", d)
	}
	if PlatformDurability() != DurabilityJournalOnly {
		t.Fatalf("PlatformDurability() = %q on Windows; want journal-only", PlatformDurability())
	}
}
