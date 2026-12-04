package roster

// Batch twenty-one, block 3: rotation.
//
// Four findings about the window a key is rotated out through, and about what a
// node writes down when a rotation happens:
//
//  10. the rotation decision was made once, when the document was verified, and
//      not again at the commit that publishes it: a fetch in between could
//      outlive the window;
//  11. a catch-up verified intermediate versions for their signatures only, so
//      a rotation that happened between the node's version and the offered one
//      was never recorded - and the old key stayed accepted;
//  12. the retirement was written after the roster became current, so a
//      publication could succeed and lose it;
//  13. a key_rotation_start in the future read as "no time has passed" and
//      extended the window, and a pin state the node could not write down was
//      skipped quietly.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Item 10: the window is measured again at the commit, under the lock that
// publishes. A fetch that takes the clock past the window refuses the document
// even though verification passed.
func TestTheRotationWindowIsMeasuredAgainAtCommit(t *testing.T) {
	f := newRotationFixture(t)
	clock := f.now
	kr := f.k.kr
	kr.CaptainNext = f.newPub
	kr.RotationStart = f.now.Add(-RotationWindow + 2*time.Minute)
	kr.Now = func() time.Time { return clock }

	held := signV2(t, f.k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), kr, held)
	mid := signV2(t, f.k, baseRoster("c"), []string{KeyCaptain, KeyMate}, held)
	cand := signV2(t, f.k, baseRoster("d"), []string{KeyCaptain, KeyMate}, mid)

	ok, err := s.Install(cand, func(seq uint64) ([]byte, error) {
		clock = clock.Add(time.Hour) // the window runs out while the chain is fetched
		return mid, nil
	})
	if ok || err == nil || !strings.Contains(err.Error(), "rotating away from") {
		t.Fatalf("a document verified inside the window and published after it = (%v, %v); want the window measured again at the commit", ok, err)
	}
	if s.Seq() != 1 {
		t.Fatalf("the refused document moved the node to seq %d", s.Seq())
	}
}

// Item 11: every version in a catch-up is run through the rotation accounting,
// so a rotation that happened in between is recorded at the sequence it
// happened - and a version above a retirement signed by the key it retired is a
// refusal, not a silent skip.
func TestACatchUpAccountsForTheRotationItPassesThrough(t *testing.T) {
	f := newRotationFixture(t)
	kr := f.keyring(f.now.Add(-time.Hour))
	held := signV2(t, f.k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	succ := []Signer{f.capN, {KeyID: KeyMate, Key: f.k.mate}}

	// seq 2 is signed by the successor: the rotation happens there, and the run
	// continues with the successor.
	s := seedStore(t, t.TempDir(), kr, held)
	mid := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}, succ, held)
	next := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "d"}}}, succ, mid)
	if ok, err := s.Install(next, func(seq uint64) ([]byte, error) { return mid, nil }); !ok || err != nil {
		t.Fatalf("the catch-up through a rotation: ok=%v err=%v", ok, err)
	}
	recs := s.Rotations()
	if len(recs) != 1 || recs[0].KeyID != KeyCaptain || recs[0].Seq != 2 {
		t.Fatalf("rotation records = %+v; want one for the captain at seq 2, where the successor signed", recs)
	}

	// The same run, but the version above the rotation is signed by the key the
	// rotation retired: the chain and its own accounting disagree.
	s2 := seedStore(t, t.TempDir(), kr, held)
	mid2 := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}}, succ, held)
	old := []Signer{{KeyID: KeyCaptain, Key: f.k.cap}, {KeyID: KeyMate, Key: f.k.mate}}
	bad := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "e"}}}, old, mid2)
	ok, err := s2.Install(bad, func(seq uint64) ([]byte, error) { return mid2, nil })
	if ok || err == nil || !strings.Contains(err.Error(), "retired at seq 2") {
		t.Fatalf("a run that rotates the captain at seq 2 and signs seq 3 with the old key = (%v, %v); want a refusal naming the retirement", ok, err)
	}
	if s2.Seq() != 1 {
		t.Fatalf("the refused run moved the node to seq %d", s2.Seq())
	}
}

// Item 12: retirement is durable before the roster it belongs to is published.
// A node that cannot write the record publishes nothing and keeps accepting the
// old key - it does not become current with a rotation it never wrote down.
func TestAPublicationWhoseRetirementCannotBeWrittenDoesNotHappen(t *testing.T) {
	f := newRotationFixture(t)
	kr := f.keyring(f.now.Add(-time.Hour))
	held := signV2(t, f.k, baseRoster("b"), []string{KeyCaptain, KeyMate}, nil)
	s := seedStore(t, t.TempDir(), kr, held)
	raw := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "c"}}},
		[]Signer{f.capN, {KeyID: KeyMate, Key: f.k.mate}}, held)

	restore := failWritesTo("rotation.json")
	ok, err := s.Install(raw, nil)
	restore()
	if ok || err == nil || !strings.Contains(err.Error(), "rotation.json") {
		t.Fatalf("a roster whose retirement could not be recorded = (%v, %v); want no publication and a refusal naming rotation.json", ok, err)
	}
	if s.Seq() != 1 {
		t.Fatalf("the roster became current (seq %d) although its retirement was lost", s.Seq())
	}
	if _, serr := os.Stat(s.histPath(2)); !os.IsNotExist(serr) {
		t.Fatalf("the history file of the refused publication is on disk (stat err %v)", serr)
	}
	if _, serr := os.Stat(filepath.Join(s.dir, "rotation.json")); !os.IsNotExist(serr) {
		t.Fatalf("roster/rotation.json exists although writing it was made to fail (stat err %v)", serr)
	}
	if got := len(s.Rotations()); got != 0 {
		t.Fatalf("the store holds %d rotation record(s) after a refused publication", got)
	}

	// With the file writable the same roster installs and retires the key.
	if ok, err := s.Install(raw, nil); !ok || err != nil {
		t.Fatalf("the same roster with rotation.json writable: ok=%v err=%v", ok, err)
	}
	if got := len(s.Rotations()); got != 1 {
		t.Fatalf("after the publication %d rotation records, want 1", got)
	}
}

// Item 13a: a start time in the future is not a long window. Reading it as
// "no time has passed" would extend the old key's signing for as long as the
// clock disagrees with the config.
func TestAFutureRotationStartIsNotAnExtension(t *testing.T) {
	f := newRotationFixture(t)
	raw := mustSign(t, &Roster{Nodes: []Node{{ID: "a"}, {ID: "b"}}},
		[]Signer{{KeyID: KeyCaptain, Key: f.k.cap}, {KeyID: KeyMate, Key: f.k.mate}}, nil)
	kr := f.keyring(f.now.Add(2 * time.Hour))
	if _, err := Verify(raw, kr); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("a roster under the old key with key_rotation_start two hours ahead = %v; want a refusal naming the skew", err)
	}
}

// Item 13b: a pin state the node cannot write down blocks the rotation instead
// of proceeding quietly. Here the successor is pinned but the key it replaces is
// not, so the record could not name what was retired.
func TestARotationThatCannotBeRecordedIsRefused(t *testing.T) {
	f := newRotationFixture(t)
	kr := Keyring{
		CaptainNext:   f.newPub,
		Mate:          f.k.kr.Mate,
		RotationStart: f.now.Add(-time.Hour),
		Now:           func() time.Time { return f.now },
	}
	s, err := OpenStore(t.TempDir(), kr)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustSign(t, baseRoster("b"), []Signer{f.capN, {KeyID: KeyMate, Key: f.k.mate}}, nil)
	ok, ierr := s.Install(raw, nil)
	if ok || ierr == nil || !strings.Contains(ierr.Error(), "pins incomplete") {
		t.Fatalf("a roster under a successor whose predecessor is not pinned = (%v, %v); want a refusal saying the rotation cannot be recorded", ok, ierr)
	}
	if s.Seq() != 0 {
		t.Fatalf("the refused roster became current at seq %d", s.Seq())
	}
}

// mustSign signs r with the given keys on top of prev, failing the test on error.
func mustSign(t *testing.T, r *Roster, signers []Signer, prev []byte) []byte {
	t.Helper()
	raw, err := Sign(r, signers, prev, nil)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	return raw
}
