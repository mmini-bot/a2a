package fsutil

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// seamMu guards openDir and syncFile, so a test in another package can swap it while other
// goroutines of a daemon under test may be writing files.
var seamMu sync.RWMutex

// platform is what a durable write rests on: whether a directory can be synced
// here at all, and the call that does it. One value, so a write and
// PlatformDurability can never disagree about the platform they are on.
type platform struct {
	syncDirSupported bool
	sync             func(string) error
}

// dirSyncPlatform is the operating system's own answer, and the seam a test
// replaces to stand in for one that cannot sync a directory. Nothing in
// production writes it.
var dirSyncPlatform = platformDirSync()

// currentPlatform returns the platform through the seam.
func currentPlatform() platform {
	seamMu.RLock()
	defer seamMu.RUnlock()
	return dirSyncPlatform
}

// syncDir makes the entries of dir durable through the current platform.
func syncDir(dir string) error { return currentPlatform().sync(dir) }

// InjectNoDirSync makes this process behave like a platform that cannot sync a
// directory: PlatformDurability says journal-only, every durable write lands
// and reports DurabilityJournalOnly instead of an error, and the store keeps
// its per-peer journal. It is how a host that can sync a directory tests the
// Windows promise; nothing in production calls it. Restore it before the test
// returns, and do not leave a daemon of the test running while it is armed.
func InjectNoDirSync() (restore func()) {
	seamMu.Lock()
	prev := dirSyncPlatform
	dirSyncPlatform = platform{syncDirSupported: false, sync: func(string) error { return ErrDirSyncUnsupported }}
	seamMu.Unlock()
	return func() {
		seamMu.Lock()
		dirSyncPlatform = prev
		seamMu.Unlock()
	}
}

// currentOpenDir returns the function syncDir uses to open a directory.
func currentOpenDir() func(string) (dirHandle, error) {
	seamMu.RLock()
	defer seamMu.RUnlock()
	return openDir
}

// InjectDirSyncFailure makes every sync of the directory dir fail with err
// until the returned function is called. It is for tests in other packages:
// it reaches the one window this package cannot produce on demand, a file
// already renamed into place whose directory sync then fails, through the
// production code path. Nothing in production calls it. It has no effect on
// Windows, where directories are not synced.
func InjectDirSyncFailure(dir string, err error) (restore func()) {
	want := filepath.Clean(dir)
	seamMu.Lock()
	prev := openDir
	openDir = func(name string) (dirHandle, error) {
		if filepath.Clean(name) == want {
			return failingDir{err: err}, nil
		}
		return prev(name)
	}
	seamMu.Unlock()
	return func() {
		seamMu.Lock()
		openDir = prev
		seamMu.Unlock()
	}
}

// currentSyncFile returns the function WriteFileAtomic uses to sync a file.
func currentSyncFile() func(*os.File) error {
	seamMu.RLock()
	defer seamMu.RUnlock()
	return syncFile
}

// InjectFileSyncFailure makes the sync of every temporary file written into
// the directory dir fail with err until the returned function is called. A
// write that fails there fails before its rename, so the file it was meant to
// replace is untouched. Like InjectDirSyncFailure it is for tests in other
// packages and nothing in production calls it.
func InjectFileSyncFailure(dir string, err error) (restore func()) {
	want := filepath.Clean(dir)
	seamMu.Lock()
	prev := syncFile
	syncFile = func(f *os.File) error {
		if filepath.Dir(filepath.Clean(f.Name())) == want {
			return err
		}
		return prev(f)
	}
	seamMu.Unlock()
	return func() {
		seamMu.Lock()
		syncFile = prev
		seamMu.Unlock()
	}
}

// failingDir is an open directory whose sync fails.
type failingDir struct{ err error }

func (d failingDir) Sync() error  { return d.err }
func (d failingDir) Close() error { return nil }

// renameFile is the rename WriteFileAtomic uses. It is a variable, like the
// sync seams above, so a test can produce the one failure a Unix host cannot:
// a rename that fails because another process holds the target open (Windows'
// sharing violation) and then succeeds on a retry.
var renameFile = os.Rename

// renameRetryDelay is how long renameOver waits before its first retry. A test
// shrinks it; production uses the value below, which makes twelve attempts
// span about 1.7 s - enough for a reader to close a file, short enough not to
// hang a status command.
var renameRetryDelay = 20 * time.Millisecond

func currentRename() func(string, string) error {
	seamMu.RLock()
	defer seamMu.RUnlock()
	return renameFile
}

// InjectRenameFailures makes the next n renames fail with err, after which the
// real rename is used again. It exists for the retry loop: on any host but
// Windows a rename over an open file succeeds, so the failure has to be
// stated. Nothing in production calls it.
func InjectRenameFailures(n int, err error) (restore func()) {
	seamMu.Lock()
	prev := renameFile
	left := n
	renameFile = func(oldpath, newpath string) error {
		if left > 0 {
			left--
			return err
		}
		return prev(oldpath, newpath)
	}
	seamMu.Unlock()
	return func() {
		seamMu.Lock()
		renameFile = prev
		seamMu.Unlock()
	}
}
