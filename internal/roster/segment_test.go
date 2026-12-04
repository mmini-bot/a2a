package roster

import (
	"errors"
	"strings"
	"testing"
)

// InstallSegment takes a carried run of versions all or nothing, checks every
// signature and prev-hash link, and applies the fork comparison to a carried
// version at or below current exactly as a direct install does (batch eleven,
// item 5): a carried copy of the version this node holds is nothing to do, and
// a carried version that differs from it is fork evidence, not data to ignore.
func TestInstallSegmentIsAllOrNothingAndNeverRaisesAFork(t *testing.T) {
	c := newChain(t, 12)

	t.Run("a good segment installs in order", func(t *testing.T) {
		s := storeAt(t, c, 10)
		n, err := s.InstallSegment([][]byte{c.at(11), c.at(12)})
		if err != nil || n != 2 || s.Seq() != 12 {
			t.Fatalf("got %d, %v, current %d; want 2, nil, 12", n, err, s.Seq())
		}
		assertHistoryConsistent(t, s, 10)
	})

	t.Run("a segment with a wrong link installs nothing", func(t *testing.T) {
		s := storeAt(t, c, 10)
		wrong := c.alt(t, 10, "elsewhere") // genuine and signed, but not seq 12's parent
		if n, err := s.InstallSegment([][]byte{wrong, c.at(12)}); err == nil || n != 0 {
			t.Fatalf("got %d, %v; want a refusal", n, err)
		}
		if s.Seq() != 10 {
			t.Errorf("current moved to %d", s.Seq())
		}
		for _, seq := range []uint64{11, 12} {
			if historyFileExists(s, seq) {
				t.Errorf("seq %d was written by a refused segment", seq)
			}
		}
	})

	t.Run("a gap installs nothing", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if n, err := s.InstallSegment([][]byte{c.at(12)}); err == nil || n != 0 || s.Seq() != 10 {
			t.Fatalf("got %d, %v, current %d; want a refusal and seq 10", n, err, s.Seq())
		}
	})

	t.Run("a segment signed by someone else installs nothing", func(t *testing.T) {
		s := storeAt(t, c, 10)
		other := newChain(t, 12)
		if n, err := s.InstallSegment([][]byte{other.at(11), other.at(12)}); err == nil || n != 0 || s.Seq() != 10 {
			t.Fatalf("got %d, %v, current %d; want a refusal and seq 10", n, err, s.Seq())
		}
	})

	t.Run("a competing version at or below current is recorded as a fork", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("setup: %v %v", ok, err)
		}
		rival := c.alt(t, 10, "rival") // a different, validly signed seq 11
		n, err := s.InstallSegment([][]byte{rival, c.at(12)})
		if n != 0 || !errors.Is(err, ErrFork) {
			t.Fatalf("got %d, %v; want a fork refusal", n, err)
		}
		if s.Seq() != 11 {
			t.Errorf("a refused segment moved current to %d", s.Seq())
		}
		if historyFileExists(s, 12) {
			t.Error("seq 12 was written by the refused segment")
		}
		f := s.Fork()
		if f == nil {
			t.Fatal("a carried competing version raised no fork record")
		}
		if !containsStr(f.Hashes, mustHash(rival)) || !containsStr(f.Hashes, mustHash(c.at(11))) {
			t.Fatalf("the fork record %v does not name both tips", f.Hashes)
		}
		assertHistoryConsistent(t, s, 10)
	})

	t.Run("a carried version does not clear a recorded fork by hiding it", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("setup: %v %v", ok, err)
		}
		rival := c.alt(t, 10, "rival")
		if _, err := s.Install(rival, nil); !errors.Is(err, ErrFork) {
			t.Fatalf("setup: want ErrFork, got %v", err)
		}
		// Carrying the version we already have changes nothing, fork included.
		if n, err := s.InstallSegment([][]byte{c.at(11)}); n != 0 || err != nil || s.Fork() == nil {
			t.Fatalf("re-carrying seq 11: got %d, %v, fork recorded %v; want 0, nil, true", n, err, s.Fork() != nil)
		}
		// A carried version that simply continues the held branch is exactly
		// what a fork makes unsafe: it picks a side silently, so it is
		// refused like an offered one. Only a resolving roster ends the fork
		// (a v1 roster carries neither epoch nor supersedes, so here there is
		// none to carry).
		n, err := s.InstallSegment([][]byte{c.at(12)})
		if n != 0 || !errors.Is(err, ErrFork) {
			t.Fatalf("carrying seq 12: got %d, %v; want a fork refusal", n, err)
		}
		if s.Seq() != 11 || s.Fork() == nil {
			t.Errorf("current %d, fork recorded %v; want 11 and the fork still recorded", s.Seq(), s.Fork() != nil)
		}
		it, _ := Hash(c.at(11))
		ir, _ := Hash(rival)
		if !strings.Contains(err.Error(), it) || !strings.Contains(err.Error(), ir) {
			t.Errorf("the refusal does not name both tips: %v", err)
		}
	})
}
