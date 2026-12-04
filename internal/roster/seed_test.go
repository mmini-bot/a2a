package roster

// A v1 data directory: the state a node that has been running an older binary
// already holds. Since batch eleven a node with no roster refuses a v1 roster,
// so a test that needs to be a v1 node can no longer install one - it has to
// already have one, exactly as a real v1 deployment does.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// seedStore writes raw as the current roster of an existing deployment under
// dir and opens the store over it. The history file is written as well, because
// a store that holds a version always holds its history too.
func seedStore(t *testing.T, dir string, kr Keyring, raw []byte) *Store {
	t.Helper()
	r, err := Parse(raw)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	rd := filepath.Join(dir, "roster")
	if err := os.MkdirAll(filepath.Join(rd, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "history", fmt.Sprintf("%06d.json", r.Seq)), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "current.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatalf("seed: opening the store over the seeded roster: %v", err)
	}
	if s.Seq() != r.Seq {
		t.Fatalf("seed: the store opened on seq %d, want %d", s.Seq(), r.Seq)
	}
	return s
}
