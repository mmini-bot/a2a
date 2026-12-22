package delegationadminaudit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func checkFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !privateMode(info, 0600) {
		return fmt.Errorf("%w: unsafe file %s", ErrInvalid, path)
	}
	return nil
}

func privateMode(fi os.FileInfo, want os.FileMode) bool {
	return runtime.GOOS == "windows" || fi.Mode().Perm() == want
}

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

// The stored paths are canonical. Resolve both again because an ancestor
// may have been replaced since the handle was opened.
func (s *Stream) checkCheckpointLocation(allowMissing bool) error {
	if err := checkDirectory(filepath.Dir(s.path), allowMissing); err != nil {
		return err
	}
	parent, err := realPath(s.originalParent)
	if err != nil || parent != filepath.Dir(s.path) {
		return ErrInvalid
	}
	path, err := realPath(s.path)
	if err != nil || path != s.path {
		return ErrInvalid
	}
	if real, err := realPath(s.dir); err != nil || real != s.dir {
		return ErrInvalid
	}
	if err := rejectAncestor(s.dir, parent); err != nil {
		return err
	}
	if err := rejectAncestor(parent, s.dir); err != nil {
		return err
	}
	info, err := os.Stat(parent)
	if allowMissing && os.IsNotExist(err) && s.checkpointParent == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if s.checkpointParent != nil && !os.SameFile(s.checkpointParent, info) {
		return ErrInvalid
	}
	s.checkpointParent = info
	return nil
}

func checkDirectory(path string, allowMissing bool) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if allowMissing {
			return nil
		}
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || !privateMode(fi, 0700) {
		return fmt.Errorf("%w: unsafe directory %s", ErrInvalid, path)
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
		if strings.EqualFold(dir, p) {
			return ErrInvalid
		}
		if info != nil {
			fi, err := os.Stat(p)
			if err == nil && os.SameFile(info, fi) {
				return ErrInvalid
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

// Reject a replaced lock, a hard link to either data file or a redirected
// journal directory before relying on the cached state.
func (s *Stream) checkFiles() error {
	if dir, err := realPath(s.originalDir); err != nil || dir != s.dir {
		return ErrInvalid
	}
	lock, err := os.Stat(s.lockPath)
	if err != nil || !os.SameFile(lock, s.lockInfo) {
		return ErrInvalid
	}
	journal, err := s.file.Stat()
	if err != nil {
		return err
	}

	cp, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if os.SameFile(lock, journal) || os.SameFile(lock, cp) || os.SameFile(cp, journal) {
		return ErrInvalid
	}
	return nil
}
