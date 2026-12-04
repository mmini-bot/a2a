package roster

// Batch eleven, item 1: one signature must not be able to change membership on
// a node that holds no roster.
//
// verifySignature accepts a v1 roster if the pinned captain key signed it, and
// checkTransition accepted such a roster while the base was "v1 or absent". On
// a fresh node - the third machine, before it has installed anything - that
// means a single captain signature installs membership, including another
// node's signing key, TLS pin and endpoints.
//
// The rule is now: a v1 roster is accepted only when the roster this node
// already holds is v1. The exception exists to keep a running v1 deployment
// moving; a node with no history has no such deployment to keep running.

import (
	"strings"
	"testing"
)

// On an empty data directory a captain-signed v1 roster is refused, and the
// refusal says why.
func TestEmptyDataDirectoryRefusesAV1Roster(t *testing.T) {
	k := newV2Keys(t)
	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if s.Seq() != 0 {
		t.Fatalf("the fixture store already holds seq %d", s.Seq())
	}
	v1 := signV1(t, k, baseRoster("b"), nil)
	ok, err := s.Install(v1, nil)
	if err == nil || ok {
		t.Fatalf("a fresh node installed a v1 roster signed by one key: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(err.Error(), "no roster") || !strings.Contains(err.Error(), "two keys") {
		t.Errorf("refusal = %v; want it to say the node holds no roster and that two keys are needed", err)
	}
	if s.Seq() != 0 {
		t.Errorf("the refused roster moved the store to seq %d", s.Seq())
	}
	if _, raw := s.Current(); raw != nil {
		t.Error("the refused roster became current")
	}
}

// The exception survives where it is for: a node that already holds a v1
// roster keeps accepting v1 successors, so an existing deployment still moves.
func TestAV1DataDirectoryAcceptsAV1Successor(t *testing.T) {
	k := newV2Keys(t)
	v1 := signV1(t, k, baseRoster("b"), nil)
	s := seedStore(t, t.TempDir(), k.kr, v1)
	if s.Seq() != 1 {
		t.Fatalf("the seeded store is on seq %d, want 1", s.Seq())
	}
	next := signV1(t, k, baseRoster("c"), v1)
	ok, err := s.Install(next, nil)
	if err != nil || !ok {
		t.Fatalf("a v1 successor on a v1 node was refused: ok=%v err=%v", ok, err)
	}
	if s.Seq() != 2 {
		t.Fatalf("current is seq %d after the successor, want 2", s.Seq())
	}
}

// The same fresh node installs a v2 roster: two signatures is what a node with
// no history must be given.
func TestEmptyDataDirectoryAcceptsAV2Roster(t *testing.T) {
	k := newV2Keys(t)
	s, err := OpenStore(t.TempDir(), k.kr)
	if err != nil {
		t.Fatal(err)
	}
	raw := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	ok, err := s.Install(raw, nil)
	if err != nil || !ok {
		t.Fatalf("a fresh node refused a v2 roster signed by the routine pair: ok=%v err=%v", ok, err)
	}
	if s.Seq() != 1 {
		t.Fatalf("current is seq %d, want 1", s.Seq())
	}
}
