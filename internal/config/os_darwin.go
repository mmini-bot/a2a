//go:build darwin

package config

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// volumeID identifies the mounted volume by its UUID. APFS device numbers
// (st_dev) can change across a reboot, so they are not a stable identity.
func volumeID(dir string) (string, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return "", err
	}
	n := 0
	for n < len(st.Mntonname) && st.Mntonname[n] != 0 {
		n++
	}
	b := make([]byte, 0, n)
	for _, c := range st.Mntonname[:n] {
		b = append(b, byte(c))
	}
	mount := string(b)
	if mount == "" {
		return "", errors.New("no mount point for data directory")
	}
	out, err := exec.Command("diskutil", "info", "-plist", mount).Output()
	if err != nil {
		return "", fmt.Errorf("diskutil info %s: %w", mount, err)
	}
	uuid := plistString(out, "VolumeUUID")
	if uuid == "" {
		uuid = plistString(out, "DiskUUID")
	}
	if uuid == "" {
		return "", errors.New("no volume UUID")
	}
	return "uuid:" + strings.ToLower(uuid), nil
}

// plistString returns the first string value following a key in a plist XML
// document, without taking a dependency on a plist package.
func plistString(data []byte, key string) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	lastKey := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &t) == nil {
					lastKey = k
				}
			case "string":
				var v string
				if dec.DecodeElement(&v, &t) == nil && lastKey == key {
					return v
				}
			}
		}
	}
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
