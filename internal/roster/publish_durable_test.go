//go:build !windows

// Directory syncs are only made (and can only fail) where a directory can be
// synced; see internal/fsutil/syncdir_windows.go.

package roster

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

var errSimulated = errors.New("simulated failure from the operating system")

// assertDiskAgreesWithMemory checks the store the way a restart would see it:
// current.json names a version whose history file is present, and a store
// opened fresh from the same directory is at the same version as s.
func assertDiskAgreesWithMemory(t *testing.T, s *Store, c *chain) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.dir, "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	onDisk, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(onDisk.Seq); err != nil {
		t.Errorf("current.json on disk names seq %d, whose history file is missing", onDisk.Seq)
	}
	fresh, err := OpenStore(filepath.Dir(s.dir), Keyring{Captain: c.pub})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Seq() != s.Seq() {
		t.Errorf("the running store is at seq %d but a restart would load seq %d", s.Seq(), fresh.Seq())
	}
}

// current.json is renamed into place, then the sync of its directory fails.
// The new version is in effect: Install reports that (true) and that it is
// not proven durable (ErrNotDurable), and memory and disk agree.
//
// Expected to fail on the code before the fix: publishLocked undid the history
// files and kept the old roster in memory, while current.json on disk already
// named the new version.
func TestPublishWhoseCurrentRenameLandedStaysConsistent(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	restore := fsutil.InjectDirSyncFailure(s.dir, errSimulated)
	ok, err := s.Install(c.at(11), nil)
	restore()
	if !ok || !errors.Is(err, ErrNotDurable) || !errors.Is(err, errSimulated) {
		t.Errorf("Install = %v, %v; want true and an error carrying both ErrNotDurable and the sync failure", ok, err)
	}
	if s.Seq() != 11 {
		t.Errorf("the running store is at seq %d, want 11 (the version on disk)", s.Seq())
	}
	assertDiskAgreesWithMemory(t, s, c)
}

// The same for a carried segment: the count says what became history, the
// error says the last version is not proven durable.
//
// Expected to fail on the code before the fix, for the same reason.
func TestPublishOfASegmentWhoseCurrentRenameLandedStaysConsistent(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	restore := fsutil.InjectDirSyncFailure(s.dir, errSimulated)
	n, err := s.InstallSegment([][]byte{c.at(11), c.at(12)})
	restore()
	if n != 2 || !errors.Is(err, ErrNotDurable) {
		t.Errorf("InstallSegment = %d, %v; want 2 and ErrNotDurable", n, err)
	}
	if s.Seq() != 12 {
		t.Errorf("the running store is at seq %d, want 12", s.Seq())
	}
	assertDiskAgreesWithMemory(t, s, c)
}

// A failure before current.json is renamed, here in the first history write
// (its rename lands, its directory sync fails), removes every file the call
// created and changes nothing else.
//
// Expected to fail on the code before the fix: a history file was added to
// the list to undo only after its write returned nil, so this one stayed.
func TestPublishThatFailsEarlyLeavesNothingBehind(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	restore := fsutil.InjectDirSyncFailure(filepath.Join(s.dir, "history"), errSimulated)
	ok, err := s.Install(c.at(11), nil)
	restore()
	if ok || err == nil || errors.Is(err, ErrNotDurable) {
		t.Fatalf("Install = %v, %v; want false and an error that is not ErrNotDurable", ok, err)
	}
	if historyFileExists(s, 11) {
		t.Errorf("the history file of the failed install was left behind")
	}
	if _, gerr := s.Get(10); gerr != nil {
		t.Errorf("a history file that was already there was removed: %v", gerr)
	}
	if s.Seq() != 10 {
		t.Errorf("current moved to %d", s.Seq())
	}
	assertDiskAgreesWithMemory(t, s, c)
}

// When current.json was not replaced (here its own write fails before the
// rename, so the readback shows the old bytes), the install did not happen:
// Install returns false and a plain error, nothing it created is left, and
// memory and disk still agree on the old version.
//
// Expected to PASS on the code before the fix; it keeps the clean failure.
func TestPublishWhoseCurrentWasNotReplacedFailsCleanly(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	restore := fsutil.InjectFileSyncFailure(s.dir, errSimulated)
	ok, err := s.Install(c.at(11), nil)
	restore()
	if ok || !errors.Is(err, errSimulated) || errors.Is(err, ErrNotDurable) {
		t.Fatalf("Install = %v, %v; want false and the plain write error, not ErrNotDurable", ok, err)
	}
	if historyFileExists(s, 11) {
		t.Errorf("the history file of the failed install was left behind")
	}
	if s.Seq() != 10 {
		t.Errorf("current moved to %d", s.Seq())
	}
	assertDiskAgreesWithMemory(t, s, c)
}
