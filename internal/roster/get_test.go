package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"testing"
)

// historyFileExists reports whether a history file for seq is on disk,
// authenticated or not. Tests that ask "was this version written?" use it:
// Get only answers "is this version authenticated?".
func historyFileExists(s *Store, seq uint64) bool {
	_, err := os.Stat(s.histPath(seq))
	return err == nil
}

// Get must return a version only if it is authenticated: signed by the pinned
// coordinator and chained by prev hash to the current roster. A file in the
// history directory proves nothing by being there.
//
// Expected to fail on the code before the fix: Get read the file and returned
// whatever was in it.
func TestGetReturnsOnlyAuthenticatedVersions(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	for _, seq := range []uint64{11, 12} {
		if ok, err := s.Install(c.at(seq), nil); !ok || err != nil {
			t.Fatalf("setup: seq %d: %v %v", seq, ok, err)
		}
	}
	for _, seq := range []uint64{10, 11, 12} {
		if b, err := s.Get(seq); err != nil || string(b) != string(c.at(seq)) {
			t.Fatalf("setup: Get(%d) of an intact history failed: %v", seq, err)
		}
	}

	// A version signed by another key, planted beyond current.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	stray, err := SignV1(&Roster{Nodes: []Node{{ID: "z"}}}, other, c.at(12), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.histPath(13), stray, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(13); err == nil {
		t.Errorf("Get(13) returned a version the coordinator never signed")
	}

	// A coordinator-signed rival replaces seq 11: it follows seq 10 but is
	// not the parent of seq 12, so seq 11 and everything below it no longer
	// chain to current.
	if err := os.WriteFile(s.histPath(11), c.alt(t, 10, "rival"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(11); err == nil {
		t.Errorf("Get(11) returned a version that does not chain to current")
	}
	if _, err := s.Get(10); err == nil {
		t.Errorf("Get(10) returned a version below a break in the chain")
	}
	if b, err := s.Get(12); err != nil || string(b) != string(c.at(12)) {
		t.Errorf("Get(12), the current version, failed: %v", err)
	}
}
