//go:build !windows && !darwin

package config

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func volumeID(dir string) (string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("no device id")
	}
	return fmt.Sprintf("dev:%d", uint64(st.Dev)), nil
}

// Lock is the daemon's single-instance lock.
type Lock struct{ f *os.File }

// AcquireLock takes an exclusive, non-blocking lock on path.
// ErrLocked means another daemon already holds this data directory. It is not
// a refused configuration: nothing is wrong with the files, so the running
// daemon keeps its restart marker, ready.json and refusal record, and the CLI
// does not classify contention as exit 78.
var ErrLocked = errors.New("another a2a daemon holds the lock on this data directory")

func AcquireLock(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, ErrLocked
	}
	return &Lock{f: f}, nil
}

// LockHeld reports whether another process holds the lock on path. It opens
// the lock file without creating it and releases the probe immediately when
// the lock is free; a missing lock file means no daemon holds the directory.
func LockHeld(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return true, nil
		}
		return false, err
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false, nil
}

// Release drops the lock.
func (l *Lock) Release() { l.f.Close() }
