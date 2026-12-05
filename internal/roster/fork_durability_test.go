package roster

// Batch eleven, item 3: the fork stop must not vanish, and must not survive a
// resolution it did not need.
//
// Three failure points in one state transition:
//   - the marker write in plan discarded its error, so a node that could not
//     record the fork went on as if it had never seen one;
//   - on open, a missing or unreadable marker silently resumed ordinary
//     installs - a marker this process cannot read is a marker it must not
//     step over;
//   - publishResolutionLocked wrote current.json before removing the marker, so
//     a failure there left a node that had resolved and still refused.
//
// The rule: fail closed, and reconcile on open.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// failWritesTo makes every write to a path with the given suffix fail until the
// returned function is called. The seam exists because a root-owned test cannot
// make a file unwritable on demand.
func failWritesTo(pathSuffix string) (restore func()) {
	real := writeJSON
	writeJSON = func(path string, v any, perm os.FileMode) (fsutil.Durability, error) {
		if strings.HasSuffix(path, pathSuffix) {
			return fsutil.DurabilityFull, errors.New("simulated failure writing " + path)
		}
		return real(path, v, perm)
	}
	return func() { writeJSON = real }
}

// failRemovalsOf makes every removal of a path with the given suffix fail until
// the returned function is called.
func failRemovalsOf(pathSuffix string) (restore func()) {
	real := removeFile
	removeFile = func(path string) error {
		if strings.HasSuffix(path, pathSuffix) {
			return errors.New("simulated failure removing " + path)
		}
		return real(path)
	}
	return func() { removeFile = real }
}

// A node that cannot write the fork marker refuses the roster that raised the
// fork: an install it cannot record is an install it must not pretend it never
// saw. The fork stays in memory, so the node keeps refusing until it can
// record it.
func TestAForkMarkerThatCannotBeWrittenRefusesTheRoster(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	dir := t.TempDir()
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(c.a, nil); !ok || err != nil {
		t.Fatalf("branch a: %v %v", ok, err)
	}

	restore := failWritesTo("fork.json")
	ok, err := s.Install(c.b, nil)
	restore()
	if ok || err == nil {
		t.Fatalf("the second branch was installed although its fork could not be recorded: ok=%v err=%v", ok, err)
	}
	if !errors.Is(err, ErrFork) {
		t.Errorf("refusal = %v; want it to be a fork refusal", err)
	}
	if !strings.Contains(err.Error(), "fork.json") {
		t.Errorf("the refusal does not name the file it could not write: %v", err)
	}
	if s.Seq() != 2 {
		t.Errorf("current moved to seq %d", s.Seq())
	}
	if s.Fork() == nil {
		t.Fatal("the node forgot the fork it had just seen because it could not write it down")
	}
	if _, err := os.Stat(filepath.Join(dir, "roster", "fork.json")); err == nil {
		t.Error("a fork record exists on disk although writing it was made to fail")
	}

	// The standing fork still stops a roster that hides it.
	if ok, err := s.Install(c.next(t, c.a, "plain", nil, 0), nil); ok || !errors.Is(err, ErrFork) {
		t.Fatalf("a roster hiding the unwritten fork was accepted: ok=%v err=%v", ok, err)
	}
}

// A fork marker that cannot be read is a refused start naming the file: the
// node must not resume ordinary installs as if the file were not there.
func TestAnUnreadableForkMarkerRefusesTheStart(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	dir := t.TempDir()
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(c.a, nil); !ok || err != nil {
		t.Fatalf("branch a: %v %v", ok, err)
	}
	if _, err := s.Install(c.b, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("second branch: %v, want ErrFork", err)
	}
	marker := filepath.Join(dir, "roster", "fork.json")
	if err := os.WriteFile(marker, []byte("{not a fork record"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, kr); err == nil {
		t.Fatal("the store started with a fork marker it could not read")
	} else if !strings.Contains(err.Error(), "fork.json") {
		t.Errorf("refusal = %v; want it to name roster/fork.json", err)
	}
	if _, err := OpenStoreReadOnly(dir, kr); err == nil {
		t.Fatal("the read-only open stepped over a fork marker it could not read")
	} else if !strings.Contains(err.Error(), "fork.json") {
		t.Errorf("read-only refusal = %v; want it to name roster/fork.json", err)
	}
}

// A resolution whose marker removal fails is in effect (the roster is
// current), and the next open completes the removal without the resolution
// being offered again.
func TestAResolutionWhoseMarkerRemovalFailsCompletesOnTheNextOpen(t *testing.T) {
	c := newForkChain(t)
	kr := Keyring{Captain: c.pub, Mate: c.matePub}
	dir := t.TempDir()
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(c.parent, nil); !ok || err != nil {
		t.Fatalf("parent: %v %v", ok, err)
	}
	if ok, err := s.Install(c.a, nil); !ok || err != nil {
		t.Fatalf("branch a: %v %v", ok, err)
	}
	if _, err := s.Install(c.b, nil); !errors.Is(err, ErrFork) {
		t.Fatalf("second branch: %v, want ErrFork", err)
	}
	ha, _ := Hash(c.a)
	hb, _ := Hash(c.b)
	res := c.next(t, c.a, "merged", []string{ha, hb}, 0)

	restore := failRemovalsOf("fork.json")
	ok, err := s.Install(res, nil)
	restore()
	if !ok {
		t.Fatalf("the resolution was not in effect although everything but the marker's removal succeeded: err=%v", err)
	}
	if !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Install = true, %v; want it to report that the removal did not complete", err)
	}
	cur, _ := s.Current()
	if cur == nil || cur.Seq != 3 {
		t.Fatalf("current is not the resolving roster: %+v", cur)
	}
	if _, err := os.Stat(filepath.Join(dir, "roster", "fork.json")); err != nil {
		t.Fatalf("the fixture did not leave the marker in place: %v", err)
	}

	// A restart completes the removal: the current roster is the one the
	// resolution record names, so the marker is stale.
	s2, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatalf("the store refused to start although the marker it held was stale: %v", err)
	}
	if f := s2.Fork(); f != nil {
		t.Fatalf("the node still stands on a fork it resolved: %+v", f)
	}
	if _, err := os.Stat(filepath.Join(dir, "roster", "fork.json")); !os.IsNotExist(err) {
		t.Fatalf("the stale marker is still on disk after the restart (stat err %v)", err)
	}
	// And the chain moves again without the resolution being submitted again.
	if ok, err := s2.Install(c.next(t, res, "after", nil, 0), nil); !ok || err != nil {
		t.Fatalf("the roster after the resolution: ok=%v err=%v", ok, err)
	}
}
