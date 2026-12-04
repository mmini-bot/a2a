package store

// Batch 5, item 3: a state file that cannot be read is a reported fault, not a
// reason to refuse to start. The file is left where it is (it may be the only
// copy of a message) and the store records that it could not use it.
//
// Expected to fail on the code before the fix: open() returned the read error,
// so the daemon refused to start.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMalformedStateFileIsReportedNotFatal(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "state", "outbox", "broken.json")
	if err := os.MkdirAll(filepath.Dir(bad), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("{ this is not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(dir)
	if err != nil {
		t.Fatalf("start-up refused because one state file is malformed: %v", err)
	}
	if _, err := os.Stat(bad); err != nil {
		t.Errorf("the malformed file was removed: %v", err)
	}
	lines, err := AuditLines(dir, "state_unreadable")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(lines) == 0 {
		t.Errorf("no audit line records that a state file could not be read")
	} else if !strings.Contains(string(lines[0]), "broken.json") {
		t.Errorf("the audit line does not name the file: %s", lines[0])
	}
}
