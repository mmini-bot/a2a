//go:build !windows

package fsutil

// The other half of batch thirty-one: the tolerant path is about the platform,
// not about every failure. On a platform that HAS a directory sync, a failed
// sync is still a failed write (and the sync failure seams - openDir, and the
// tests in fsutil_test.go - live only on those platforms).

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// On a platform WITH a directory sync, a failed sync is still an error: the
// tolerant wrapper must not swallow a real failure (the behaviour batch ten
// established, kept).
func TestAFailedDirectorySyncOnASyncingPlatformIsStillAnError(t *testing.T) {
	if got := PlatformDurability(); got != DurabilityFull {
		t.Fatalf("this host reports %q durability, so a directory sync cannot be made to fail here: the test would prove nothing", got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "record.json")
	restore := InjectDirSyncFailure(dir, errSimulated)
	d, err := WriteFileAtomic(path, []byte("new"), 0o600)
	restore()
	if err == nil {
		t.Fatalf("WriteFileAtomic returned (%q, nil) after its directory sync failed: a tolerant wrapper swallowed a real failure", d)
	}
	if !errors.Is(err, errSimulated) {
		t.Fatalf("WriteFileAtomic returned %v; want the injected sync failure", err)
	}
	if d == DurabilityJournalOnly {
		t.Errorf("a failed sync was reported as the journal-only verdict; that verdict is the platform's, not a failure's")
	}
	if got, rerr := os.ReadFile(path); rerr != nil || string(got) != "new" {
		t.Errorf("the renamed file stays in place after a failed sync, as before: %q (%v)", got, rerr)
	}
	noTempFiles(t, dir)
}
