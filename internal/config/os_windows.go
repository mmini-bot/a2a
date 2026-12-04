//go:build windows

package config

import (
	"errors"
	"fmt"
	"syscall"
)

func volumeID(dir string) (string, error) {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	h, err := syscall.CreateFile(p, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return "", err
	}
	return fmt.Sprintf("vol:%08x", info.VolumeSerialNumber), nil
}

// Lock is the daemon's single-instance lock.
type Lock struct{ h syscall.Handle }

// AcquireLock opens path with no sharing, which Windows enforces until close.
// ErrLocked means another daemon already holds this data directory. It is a
// configuration error (exit 78), but not a refused configuration: nothing is
// wrong with the files, so a restart marker is left alone (batch twenty-nine).
var ErrLocked = errors.New("another a2a daemon holds the lock on this data directory")

func AcquireLock(path string) (*Lock, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, ErrLocked
	}
	return &Lock{h: h}, nil
}

// Release drops the lock.
func (l *Lock) Release() { syscall.CloseHandle(l.h) }
