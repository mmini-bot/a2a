package fsutil

import (
	"os"
	"path/filepath"
	"sync"
)

// seamMu guards openDir and syncFile, so a test in another package can swap it while other
// goroutines of a daemon under test may be writing files.
var seamMu sync.RWMutex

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
