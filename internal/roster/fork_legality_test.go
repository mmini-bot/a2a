// Batch fourteen, item 1: fork evidence belongs to candidates that could
// legally be the next version.
//
// A candidate that does not authenticate, or that is not a legitimate
// successor (a v1 document offered to a node that holds v2, a roster at the
// wrong epoch), must be refused as the problem it has and must leave the fork
// state alone. Otherwise anyone who can hand a node a well-formed file - no
// key material required - can stop every future roster install: a denial of
// service that costs nothing. The order is: authenticate, check the signer
// policy for that epoch, check the sequence relationship, and only then
// compare hashes.

package roster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func noForkMarker(t *testing.T, s *Store) {
	t.Helper()
	if f := s.Fork(); f != nil {
		t.Fatalf("a fork was recorded: seq %d tips %v", f.Seq, f.Hashes)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "fork.json")); err == nil {
		t.Fatal("roster/fork.json exists although no fork was raised")
	}
}

// The exact sequence from the live run: a node holding a valid v2 roster at
// seq N is offered a one-signature (v1) document at the same sequence. It is
// refused as a version problem, no fork marker is written, and the next valid
// roster installs normally.
func TestV1CandidateOnAV2NodeLeavesNoFork(t *testing.T) {
	k := newV2Keys(t)
	held := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), k.kr, held)

	// Signed by the pinned captain key, so it authenticates as a v1 document:
	// this is what `roster sign` produced when it silently downgraded a v2
	// document signed with one key.
	v1, err := SignV1(baseRoster("c"), k.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(v1, nil); err == nil {
		t.Fatal("a v1 roster was accepted by a node holding v2")
	} else if !strings.Contains(err.Error(), "v1 roster") {
		t.Fatalf("refusal = %v; want it to name the v1 document as the problem", err)
	}
	noForkMarker(t, s)
	if s.Seq() != 1 {
		t.Fatalf("the node moved to seq %d", s.Seq())
	}

	next := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, held)
	if ok, err := s.Install(next, nil); !ok || err != nil {
		t.Fatalf("the next valid roster was refused: ok=%v err=%v", ok, err)
	}
	if s.Seq() != 2 {
		t.Fatalf("after the valid roster the node is at seq %d, want 2", s.Seq())
	}
}

// The same rule when the document was never authenticated: a v1 file signed by
// a key this node does not pin. It fails authentication, so it is refused
// there, and the fork state is untouched.
func TestUnauthenticatedCandidateLeavesNoFork(t *testing.T) {
	k := newV2Keys(t)
	other := newV2Keys(t)
	held := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), k.kr, held)

	stranger, err := SignV1(baseRoster("z"), other.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(stranger, nil); err == nil {
		t.Fatal("a roster signed by a key this node does not pin was accepted")
	}
	noForkMarker(t, s)

	next := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, held)
	if ok, err := s.Install(next, nil); !ok || err != nil {
		t.Fatalf("the next valid roster was refused: ok=%v err=%v", ok, err)
	}
}

// A legal competing v2 roster at the same seq is still fork evidence: the
// refusal of an illegal candidate must not disarm the hard stop.
func TestLegalCompetingV2RosterStillRaisesAFork(t *testing.T) {
	k := newV2Keys(t)
	held := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), k.kr, held)

	branch := signV2(t, k, baseRoster("other"), []string{KeyCaptain, KeyMate}, nil)
	if _, err := s.Install(branch, nil); err == nil {
		t.Fatal("a competing roster at the same seq was accepted")
	}
	if s.Fork() == nil {
		t.Fatal("a competing v2 roster at the same seq raised no fork")
	}
}

// Carriage is held to the same rules: a carried v1 document at or below the
// current seq must not raise a fork either, and a carried document that does
// not authenticate must not be compared at all.
func TestSegmentCarryingAnIllegalVersionLeavesNoFork(t *testing.T) {
	k := newV2Keys(t)
	other := newV2Keys(t)
	held := signV2(t, k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), k.kr, held)

	v1, err := SignV1(baseRoster("c"), k.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallSegment([][]byte{v1}); err == nil {
		t.Fatal("a carried v1 version was accepted by a node holding v2")
	}
	noForkMarker(t, s)

	stranger, err := SignV1(baseRoster("z"), other.cap, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InstallSegment([][]byte{stranger}); err == nil {
		t.Fatal("a carried version that does not authenticate was accepted")
	}
	noForkMarker(t, s)

	next := signV2(t, k, baseRoster("d"), []string{KeyCaptain, KeyMate}, held)
	if n, err := s.InstallSegment([][]byte{next}); err != nil || n != 1 {
		t.Fatalf("the next valid carried version: n=%d err=%v", n, err)
	}
}
