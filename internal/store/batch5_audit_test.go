package store

// Batch 5, item 3 (round one 18): an audit line is written durably or the
// caller is told it was not. A line the store reports as written must be on
// disk, and a line it cannot sync must come back as an error, not as silence.
//
// Expected to fail on the code before the fix: Audit returned nothing and
// ignored both the open and the write error, so a line that was "written" could
// be gone after a crash and nobody knew.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestAuditReportsALineItCouldNotSync(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectFileSyncFailure(filepath.Join(dir, "log"), errors.New("simulated: the disk did not take the audit line"))
	err = st.Audit(map[string]any{"side": "test", "event": "probe"})
	restore()
	if err == nil {
		t.Errorf("an audit line whose sync failed was reported as written")
	}
}

func TestAuditReportsALogItCannotOpen(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A directory where the log file goes: OpenFile cannot open it.
	if err := os.RemoveAll(filepath.Join(dir, "log", "audit.log")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "log", "audit.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := st.Audit(map[string]any{"side": "test", "event": "probe"}); err == nil {
		t.Errorf("an audit line that could not be written was reported as written")
	}
}
