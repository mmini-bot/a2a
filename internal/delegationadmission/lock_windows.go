//go:build windows

package delegationadmission

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockStore takes an exclusive blocking lock on path and returns the release.
// Windows has no flock; LockFileEx on the first byte is the equivalent, and
// the lock is held until the handle is closed.
func lockStore(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		var rel windows.Overlapped
		_ = windows.UnlockFileEx(h, 0, 1, 0, &rel)
		f.Close()
	}, nil
}
