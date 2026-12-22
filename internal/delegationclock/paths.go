package delegationclock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// realPath resolves the longest existing prefix before adding missing components.
func realPath(path string) (string, error) {
	prefix := path
	for {
		_, err := os.Lstat(prefix)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(prefix) == prefix {
			return "", err
		}
		prefix = filepath.Dir(prefix)
	}
	real, err := filepath.EvalSymlinks(prefix)
	if err != nil {
		return "", err
	}
	tail, err := filepath.Rel(prefix, path)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, tail), nil
}

func canonical(path string) (string, error) {
	if path == "" {
		return "", ErrInvalid
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, err := realPath(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

func checkMode(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	want := os.FileMode(0600)
	if dir {
		want = 0700
	}
	if (dir && !fi.IsDir()) || (!dir && !fi.Mode().IsRegular()) ||
		(runtime.GOOS != "windows" && fi.Mode().Perm() != want) {
		return fmt.Errorf("%w: unsafe type or permissions on %s", ErrInvalid, path)
	}
	return nil
}

// rejectAncestor checks resolved names and filesystem identities. For missing
// directories conservatively reject case aliases before publishing the lock.
func rejectAncestor(dir, child string) error {
	info, err := os.Stat(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for p := child; ; p = filepath.Dir(p) {
		if dir == p || (info == nil && strings.EqualFold(dir, p)) {
			return ErrCheckpoint
		}
		if info != nil {
			fi, err := os.Stat(p)
			if err == nil && os.SameFile(info, fi) {
				return ErrCheckpoint
			}
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

func (m *Monitor) location(create bool) error {
	dir, parent := filepath.Dir(m.path), filepath.Dir(m.cpPath)
	for _, d := range []string{dir, parent} {
		real, err := realPath(d)
		if err != nil || real != d {
			return ErrCheckpoint
		}
	}
	// Disjoint parents also exclude the floor and its .lock and .previous siblings.
	if err := rejectAncestor(dir, parent); err != nil {
		return err
	}
	if err := rejectAncestor(parent, dir); err != nil {
		return err
	}
	if err := checkMode(dir, true); err != nil && !(create && os.IsNotExist(err)) {
		return err
	}
	if err := checkMode(parent, true); err != nil && !(create && os.IsNotExist(err)) {
		return fmt.Errorf("%w: %w", ErrCheckpoint, err)
	}
	return nil
}

func (m *Monitor) lock(create bool) (func(), error) {
	lock := m.path + ".lock"
	if create {
		if err := m.location(true); err != nil {
			return nil, err
		}
		if _, err := fsutil.CreateFileExclusive(lock, nil, 0600); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	if err := checkMode(lock, false); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	unlock, err := lockStore(lock)
	if err != nil {
		return nil, err
	}
	if err = m.location(create); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}
