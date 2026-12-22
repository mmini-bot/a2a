//go:build !windows

package delegationissuance

import (
	"os"
	"syscall"
)

// lockStore takes an exclusive blocking lock on path and returns the release.
// The lock serializes the whole check-then-write of an operation across goroutines
// and across processes (the store file descriptor is per open, so a second
// attempt in the same process waits like any other).
func lockStore(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
