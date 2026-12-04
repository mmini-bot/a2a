package fsutil

// Batch thirty-one: the durability vocabulary.
//
// A platform that cannot sync a directory used to turn every durable write
// into an error, so every command that writes failed there - `a2a init` first
// of all. The rule now: such a platform writes anyway, keeps the file, and
// says which promise it got (DurabilityJournalOnly) instead of failing. A
// platform that can sync a directory is unchanged: a failed sync is still a
// failed write.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A fake platform with no directory sync: every durable write lands and
// reports the degraded verdict, never an error.
func TestAPlatformWithoutDirSyncReportsJournalOnly(t *testing.T) {
	restore := InjectNoDirSync()
	defer restore()

	if got := PlatformDurability(); got != DurabilityJournalOnly {
		t.Fatalf("PlatformDurability() = %q on a platform that cannot sync a directory; want journal-only", got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "record.json")
	d, err := WriteFileAtomic(path, []byte("new"), 0o600)
	if err != nil {
		t.Fatalf("WriteFileAtomic returned %v; a directory that cannot be synced is not a failed write", err)
	}
	if d != DurabilityJournalOnly {
		t.Errorf("WriteFileAtomic reported %q; want journal-only", d)
	}
	if got, rerr := os.ReadFile(path); rerr != nil || string(got) != "new" {
		t.Fatalf("the file is not in place: %q (%v); the write must be kept", got, rerr)
	}

	d, err = WriteJSONAtomic(filepath.Join(dir, "state.json"), map[string]int{"a": 1}, 0o600)
	if err != nil || d != DurabilityJournalOnly {
		t.Errorf("WriteJSONAtomic = (%q, %v); want (journal-only, nil)", d, err)
	}

	once := filepath.Join(dir, "once")
	d, err = CreateFileExclusive(once, []byte("first"), 0o600)
	if err != nil || d != DurabilityJournalOnly {
		t.Errorf("CreateFileExclusive = (%q, %v); want (journal-only, nil)", d, err)
	}
	if _, err := CreateFileExclusive(once, []byte("second"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Errorf("a second CreateFileExclusive on the same path returned %v; want os.ErrExist - exclusivity is not a durability question", err)
	}

	d, err = SyncDir(dir)
	if err != nil || d != DurabilityJournalOnly {
		t.Errorf("SyncDir = (%q, %v); want (journal-only, nil)", d, err)
	}

	// A directory this platform creates can never be settled, so the write
	// must not leave it in the ledger of directories a later write owes.
	nested := filepath.Join(dir, "a", "b", "c.json")
	if _, err := WriteFileAtomic(nested, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic into a new directory: %v", err)
	}
	key := pathKey(filepath.Join(dir, "a", "b"))
	unsettledMu.Lock()
	tracked := unsettled[key]
	unsettledMu.Unlock()
	if tracked {
		t.Errorf("%s was tracked as an unsettled directory on a platform where no sync can settle it", key)
	}

	restore()
	if got := PlatformDurability(); got != DurabilityFull {
		t.Fatalf("PlatformDurability() = %q after the fake platform was restored; want full on this host", got)
	}
}
