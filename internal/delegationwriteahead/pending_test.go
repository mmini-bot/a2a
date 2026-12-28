package delegationwriteahead

import (
	"errors"
	"os"
	"testing"

	"github.com/mmini-bot/a2a/internal/ids"
)

func TestWriteRejectsOversizedRecordBeforeCreatingFile(t *testing.T) {
	dir := t.TempDir()
	eventID := ids.UUIDv7()
	raw := make([]byte, maxPendingBytes+1)
	if err := Write(dir, eventID, raw); !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("oversized write = %v, want storage_integrity_failure", err)
	}
	if _, err := os.Lstat(Path(dir, eventID)); !os.IsNotExist(err) {
		t.Fatalf("oversized pending record was created: %v", err)
	}
	if _, err := os.Lstat(AdminPendingDir(dir)); !os.IsNotExist(err) {
		t.Fatalf("oversized write created pending directory: %v", err)
	}
}
