package roster

import (
	"errors"
	"testing"
)

// InstallSegment takes a carried run of versions all or nothing, checks every
// signature and prev-hash link, and never applies the fork rules to versions
// at or below current.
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

	t.Run("versions at or below current are ignored and raise no fork", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("setup: %v %v", ok, err)
		}
		rival := c.alt(t, 10, "rival") // a different, validly signed seq 11
		n, err := s.InstallSegment([][]byte{rival, c.at(12)})
		if err != nil || n != 1 || s.Seq() != 12 {
			t.Fatalf("got %d, %v, current %d; want 1, nil, 12", n, err, s.Seq())
		}
		if s.Fork() != nil {
			t.Error("a carried version below current raised a fork record")
		}
		assertHistoryConsistent(t, s, 10)
	})

	t.Run("a recorded fork is cleared only by a newer version, as with Install", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("setup: %v %v", ok, err)
		}
		if _, err := s.Install(c.alt(t, 10, "rival"), nil); !errors.Is(err, ErrFork) {
			t.Fatalf("setup: want ErrFork, got %v", err)
		}
		// Carrying the version we already have changes nothing, fork included.
		if n, err := s.InstallSegment([][]byte{c.at(11)}); n != 0 || err != nil || s.Fork() == nil {
			t.Fatalf("re-carrying seq 11: got %d, %v, fork recorded %v; want 0, nil, true", n, err, s.Fork() != nil)
		}
		// A genuine version above the fork replaces it.
		if n, err := s.InstallSegment([][]byte{c.at(12)}); n != 1 || err != nil || s.Seq() != 12 || s.Fork() != nil {
			t.Fatalf("carrying seq 12: got %d, %v, current %d, fork recorded %v; want 1, nil, 12, false",
				n, err, s.Seq(), s.Fork() != nil)
		}
	})
}
