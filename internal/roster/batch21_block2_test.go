package roster

// Batch twenty-one, block 2: evidence of a fork.
//
// Five findings about what a node records when it sees two documents at one
// place, and what it does with the record afterwards:
//
//   5. fork legality compared a same-sequence candidate against the document
//      the node happened to hold at that sequence (not the base the candidate
//      names), and read a base below the head off disk without verifying it;
//   6. the two install paths implemented the fork comparison separately, and
//      compared against the history copy rather than the document the node
//      stands on, so the same document could be a fork on one path and not the
//      other;
//   7. the marker kept two hashes and lost the competing document's position
//      and bytes, so a later reader could not adjudicate without the file;
//   8. a resolution record cleared a marker, or explained a history break,
//      without being bound to the fork it resolved or the break it explained;
//   9. a baseline became authoritative on "the install said yes", before the
//      version it names was read back.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// installChain builds a store from the given versions in order.
func installChain(t *testing.T, kr Keyring, versions ...[]byte) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir(), kr)
	if err != nil {
		t.Fatal(err)
	}
	return installInto(t, s, versions...)
}

// installInto installs the given versions into an existing store, in order.
func installInto(t *testing.T, s *Store, versions ...[]byte) *Store {
	t.Helper()
	for i, v := range versions {
		if ok, err := s.Install(v, nil); !ok || err != nil {
			t.Fatalf("installing version %d: ok=%v err=%v", i+1, ok, err)
		}
	}
	return s
}

// Item 5: the base a candidate is compared against is the base it names - the
// authenticated version this node holds at cand.Seq-1. A candidate built on
// another base, or on a base this node holds but cannot authenticate, is refused
// as itself and leaves no fork marker.
func TestForkLegalityComparesAgainstTheBaseTheCandidateNames(t *testing.T) {
	k := newV2Keys(t)
	root := signV2(t, k, baseRoster("root"), []string{KeyCaptain, KeyMate}, nil)
	held := signV2(t, k, baseRoster("held"), []string{KeyCaptain, KeyMate}, root)
	s := installChain(t, k.kr, root, held)

	// A candidate at the current seq built on a different parent: same seq,
	// same epoch, different base. It is not a version of this chain.
	otherRoot := signV2(t, k, baseRoster("other-root"), []string{KeyCaptain, KeyMate}, nil)
	cand := signV2(t, k, baseRoster("cand"), []string{KeyCaptain, KeyMate}, otherRoot)
	ok, err := s.Install(cand, nil)
	if ok || err == nil {
		t.Fatalf("a candidate built on another base was accepted: ok=%v err=%v", ok, err)
	}
	if errors.Is(err, ErrFork) {
		t.Errorf("refusal = %v; a candidate that names a base this node does not hold is not fork evidence", err)
	}
	if !strings.Contains(err.Error(), "predecessor") {
		t.Errorf("refusal = %v; want it to name the base the candidate claims", err)
	}
	noForkMarker(t, s)

	// A base below the head that is present but does not authenticate: a file
	// planted at seq 2 signed by another key, with a candidate built on it.
	s2 := installChain(t, k.kr, root, held)
	next := signV2(t, k, baseRoster("next"), []string{KeyCaptain, KeyMate}, held)
	if ok, err := s2.Install(next, nil); !ok || err != nil {
		t.Fatalf("the third version: %v %v", ok, err)
	}
	stranger := newV2Keys(t)
	planted := signV2(t, stranger, baseRoster("planted"), []string{KeyCaptain, KeyMate}, root)
	if err := os.WriteFile(s2.histPath(2), planted, 0o644); err != nil {
		t.Fatal(err)
	}
	built := signV2(t, k, baseRoster("built-on-planted"), []string{KeyCaptain, KeyMate}, planted)
	ok, err = s2.Install(built, nil)
	if ok || err == nil {
		t.Fatalf("a candidate built on an unauthenticated base was accepted: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(err.Error(), "cannot be authenticated") {
		t.Errorf("refusal = %v; want it to say the base does not authenticate", err)
	}
	noForkMarker(t, s2)
}

// Item 6: one entry point. The document a node holds is the document in
// current.json, and offering it again is a no-op on every path - even when the
// history copy at that sequence disagrees. A competing document raises the same
// record whichever road it arrives by.
func TestTheDocumentThisNodeHoldsIsNotAForkOnEitherPath(t *testing.T) {
	k := newV2Keys(t)
	root := signV2(t, k, baseRoster("root"), []string{KeyCaptain, KeyMate}, nil)
	held := signV2(t, k, baseRoster("held"), []string{KeyCaptain, KeyMate}, root)
	otherCopy := signV2(t, k, baseRoster("other-copy"), []string{KeyCaptain, KeyMate}, root)

	// A copy at the current seq that is not the current document.
	tamper := func(s *Store) {
		if err := os.WriteFile(s.histPath(2), otherCopy, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s1 := installChain(t, k.kr, root, held)
	tamper(s1)
	_, heldRaw := s1.Current()
	if ok, err := s1.Install(heldRaw, nil); ok || err != nil {
		t.Fatalf("re-offering the document this node holds = (%v, %v); want a no-op", ok, err)
	}
	noForkMarker(t, s1)

	s2 := installChain(t, k.kr, root, held)
	tamper(s2)
	if n, err := s2.InstallSegment([][]byte{heldRaw}); n != 0 || err != nil {
		t.Fatalf("carrying the document this node holds = (%d, %v); want a no-op", n, err)
	}
	noForkMarker(t, s2)

	// A genuinely competing document: both paths refuse it as a fork, and both
	// record the same two tips.
	s3 := installChain(t, k.kr, root, held)
	_, err3 := s3.Install(otherCopy, nil)
	s4 := installChain(t, k.kr, root, held)
	_, err4 := s4.InstallSegment([][]byte{otherCopy})
	if !errors.Is(err3, ErrFork) || !errors.Is(err4, ErrFork) {
		t.Fatalf("a competing document: install = %v, carriage = %v; want ErrFork from both", err3, err4)
	}
	if s3.Fork() == nil || s4.Fork() == nil {
		t.Fatal("one of the two paths raised no record")
	}
	if strings.Join(s3.Fork().Hashes, ",") != strings.Join(s4.Fork().Hashes, ",") {
		t.Fatalf("the two paths recorded different tips: %v and %v", s3.Fork().Hashes, s4.Fork().Hashes)
	}
}

// Item 7: the marker carries the competing document - its sequence, its identity
// and its signed bytes - so a later reader can adjudicate without the file. A
// record whose bytes no longer authenticate is a refused start.
func TestTheForkMarkerCarriesTheCompetitor(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	s := forkStore(t, c, c.a, c.b)
	f := s.Fork()
	if f == nil {
		t.Fatal("the fixture raised no fork")
	}
	hb := mustHash(c.b)
	if f.CompetitorSeq != 2 || f.CompetitorHash != hb || !bytes.Equal(f.Competitor, c.b) {
		t.Fatalf("the marker names seq %d, hash %s and %d bytes; want seq 2, %s and the competitor itself",
			f.CompetitorSeq, f.CompetitorHash, len(f.Competitor), hb)
	}
	got, err := f.Adjudicate(kr)
	if err != nil {
		t.Fatalf("adjudicating from the record alone: %v", err)
	}
	if got.Seq != 2 || mustHash(f.Competitor) != hb {
		t.Fatalf("the adjudicated document is seq %d hash %s, want seq 2 %s", got.Seq, mustHash(f.Competitor), hb)
	}

	// The record survives a restart with its evidence.
	dir := filepath.Dir(s.dir)
	reopened, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatalf("reopening the store over its fork record: %v", err)
	}
	if f2 := reopened.Fork(); f2 == nil || !bytes.Equal(f2.Competitor, c.b) {
		t.Fatalf("the reopened marker lost the competing document: %+v", f2)
	}

	// Damaged evidence: the record no longer proves the fork, so the start is
	// refused naming the file rather than stepping over it.
	path := filepath.Join(s.dir, "fork.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["competitor"] = base64.StdEncoding.EncodeToString([]byte("this is not a roster"))
	if err := os.WriteFile(path, mustMarshal(t, m), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, kr); err == nil || !strings.Contains(err.Error(), "fork.json") {
		t.Fatalf("a marker whose evidence is damaged opened: %v; want a refusal naming fork.json", err)
	}
}

// Item 8a: a resolution clears a marker only when it is the record of that
// fork. A record that names the same roster but another fork leaves the marker
// standing, and the start says why.
func TestAResolutionClearsOnlyTheForkItResolves(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	dir := t.TempDir()
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	installInto(t, s, c.parent, c.a)

	// Raise the fork, then resolve it while the marker's removal fails, so the
	// node is left resolved-and-marked with a real record on disk.
	if _, err := s.Install(c.b, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("the second branch: %v, want ErrFork", err)
	}
	ha, hb := mustHash(c.a), mustHash(c.b)
	res := c.next(t, c.a, "merged", []string{ha, hb}, 0)
	restore := failRemovalsOf("fork.json")
	ok, ierr := s.Install(res, nil)
	restore()
	if !ok || !errors.Is(ierr, ErrNotDurable) {
		t.Fatalf("the resolution = (%v, %v); want it in effect with the marker left behind", ok, ierr)
	}

	// The record now claims to end a fork at seq 1, which is not this one.
	path := filepath.Join(s.dir, "fork-resolved.json")
	var f resolutionsFile
	if err := fsutil.ReadJSON(path, &f); err != nil {
		t.Fatal(err)
	}
	f.Resolutions[len(f.Resolutions)-1].Seq = 1
	if _, err := fsutil.WriteJSONAtomic(path, f, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, kr); err == nil || !strings.Contains(err.Error(), "not the fork") {
		t.Fatalf("a resolution record for another fork cleared the marker: %v", err)
	}
}

// Item 8b: a resolution explains the break it is the resolution of, and no
// other. A record whose epoch disagrees with the roster that ended the fork
// leaves the break unexplained.
func TestAResolutionExplainsOnlyTheBreakItEnds(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	dir := t.TempDir()
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	// The node stands on branch b; the resolution continues branch a, so the
	// stored version at seq 2 is the tip the chain jumps away from - the break
	// the record has to explain.
	installInto(t, s, c.parent, c.b)
	if _, err := s.Install(c.a, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("the second branch: %v, want ErrFork", err)
	}
	ha, hb := mustHash(c.a), mustHash(c.b)
	res := c.next(t, c.a, "merged", []string{ha, hb}, 0)
	if ok, err := s.Install(res, nil); !ok || err != nil {
		t.Fatalf("the resolution: ok=%v err=%v", ok, err)
	}
	// The jump is accounted for.
	_, problems, err := s.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if u := unexplained(problems); len(u) > 0 {
		t.Fatalf("the resolved fork is unexplained after the resolution: %+v", u)
	}

	// The record now says the fork was recorded at an epoch nothing in the
	// chain carries: it explains a different event, so it explains nothing.
	path := filepath.Join(s.dir, "fork-resolved.json")
	var f resolutionsFile
	if err := fsutil.ReadJSON(path, &f); err != nil {
		t.Fatal(err)
	}
	f.Resolutions[len(f.Resolutions)-1].Epoch = 9
	if _, err := fsutil.WriteJSONAtomic(path, f, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	_, problems, err = reopened.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range problems {
		if p.Seq == 2 && !p.Explained {
			found = true
		}
	}
	if !found {
		t.Fatalf("a record for another break still explained this one: %+v", problems)
	}
}

// Item 9: a baseline is authoritative only after the version it names is read
// back from the store with the identity that was signed. When the readback does
// not confirm it, no baseline record is written.
func TestABaselineIsAuthoritativeOnlyAfterTheReadback(t *testing.T) {
	k := newV2Keys(t)
	raws := brokenChain(t, k, 8, 7)
	s, dir := seedHistory(t, k.kr, raws)

	// As soon as current.json is replaced, the baseline roster's history file
	// disappears: the install reports success, the readback cannot confirm it.
	real := writeFile
	sabotage := true
	writeFile = func(path string, b []byte, perm os.FileMode) (fsutil.Durability, error) {
		d, err := real(path, b, perm)
		if sabotage && strings.HasSuffix(path, "current.json") {
			os.Remove(filepath.Join(dir, "roster", "history", "000009.json"))
		}
		return d, err
	}
	_, err := s.Rebaseline(k.signers(KeyCaptain, KeyMate), "the signed form changed in this build")
	sabotage = false
	writeFile = real
	if err == nil || !strings.Contains(err.Error(), "read back") {
		t.Fatalf("rebaseline = %v; want a refusal because the version could not be read back", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "roster", "baseline.json")); serr == nil {
		t.Fatal("a baseline record was written although its version was not read back")
	}

	// The same re-baseline, unobstructed, names both hashes and they agree.
	s2, _ := seedHistory(t, k.kr, brokenChain(t, k, 8, 7))
	bl, err := s2.Rebaseline(k.signers(KeyCaptain, KeyMate), "the signed form changed in this build")
	if err != nil {
		t.Fatalf("the control re-baseline: %v", err)
	}
	if bl.InstalledHash == "" || bl.ReadbackHash != bl.InstalledHash {
		t.Fatalf("the record names installed %q and read back %q; want both, and equal", bl.InstalledHash, bl.ReadbackHash)
	}
}
