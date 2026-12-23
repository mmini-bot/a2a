package delegationstatus

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type checkpoint struct {
	Version int    `json:"v"`
	Count   uint64 `json:"count"`
	Digest  string `json:"digest"`
}

func (s *Store) checkpointBytes() ([]byte, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(fi, s.checkpointInfo) || fi.Size() > 4096 {
		return nil, ErrCorrupt
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *Store) readCheckpoint() (checkpoint, error) {
	var cp checkpoint
	raw, err := s.checkpointBytes()
	if err != nil {
		return cp, err
	}
	if verify(s.priv.Public().(ed25519.PublicKey), checkpointPrefix, raw, &cp) != nil || cp.Version != 1 || cp.Count == 0 || !digestPattern.MatchString(cp.Digest) {
		return cp, ErrCorrupt
	}
	s.accepted = raw
	return cp, nil
}

func (s *Store) writeCheckpoint(create bool) error {
	raw, err := sign(s.priv, checkpointPrefix, s.head)
	if err != nil {
		return err
	}
	if err = s.checkPaths(s.file.Name(), create); err != nil {
		return err
	}
	if err = s.verifyJournal(); err != nil {
		return err
	}
	if create {
		var f *os.File
		f, err = os.OpenFile(s.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		s.checkpointInfo, err = s.writeAndClose(f, raw)
		if err == nil {
			_, err = s.syncParent(filepath.Dir(s.path))
		}
	} else {
		var published bool
		published, err = s.replaceCheckpoint(raw, s.accepted)
		if !published {
			return err
		}
	}
	previous := s.accepted
	if err == nil {
		s.accepted = raw
		err = s.validateStorage()
	}
	if err != nil && !create {
		// The journal may have changed. Restore only if our publication
		// still owns the checkpoint path under the same persistent lock.
		_, restoreErr := s.replaceCheckpoint(previous, raw)
		return errors.Join(err, restoreErr)
	}
	return err
}

func (s *Store) writeAndClose(f *os.File, raw []byte) (os.FileInfo, error) {
	var fi os.FileInfo
	var err error
	if _, err = f.Write(raw); err == nil {
		err = f.Chmod(0600)
	}
	if err == nil {
		err = s.syncCheckpoint(f)
	}
	// Validate the exact bytes through the open descriptor immediately before
	// publication; in-place writes after sync must not be renamed over state.
	if err == nil {
		fi, err = f.Stat()
	}
	if err == nil && (!fi.Mode().IsRegular() || fi.Size() != int64(len(raw))) {
		err = ErrCorrupt
	}
	if err == nil {
		var got []byte
		if _, err = f.Seek(0, 0); err == nil {
			got, err = io.ReadAll(io.LimitReader(f, int64(len(raw))+1))
		}
		if err == nil && !bytes.Equal(got, raw) {
			err = ErrCorrupt
		}
	}
	return fi, errors.Join(err, f.Close())
}

// Never unlink a temporary pathname on failure. It may have been reused.
func (s *Store) replaceCheckpoint(raw, expected []byte) (bool, error) {
	return s.publishCheckpoint(raw, expected, true)
}

func (s *Store) publishCheckpoint(raw, expected []byte, allowRestore bool) (bool, error) {
	dir := filepath.Dir(s.path)
	if err := s.checkPublication(expected); err != nil {
		return false, err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return false, err
	}
	info, err := s.writeAndClose(f, raw)
	if err != nil {
		return false, err
	}
	tmp, err := privateFile(f.Name())
	if err != nil {
		return false, err
	}
	if !os.SameFile(tmp, info) {
		return false, ErrInvalid
	}
	if err = s.checkPublication(expected); err != nil {
		return false, err
	}
	if err = s.renameCheckpoint(f.Name(), s.path); err != nil {
		return false, err
	}
	s.checkpointInfo = info
	if err = verifyPublished(s.path, info, raw); err != nil {
		if allowRestore && len(expected) > 0 {
			if ci, ce := privateFile(s.path); ce == nil {
				s.checkpointInfo = ci
				if current, re := readBounded(s.path, 4096); re == nil {
					var foreign checkpoint
					if verify(s.priv.Public().(ed25519.PublicKey), checkpointPrefix, current, &foreign) == nil {
						// Another valid publisher won the path; never overwrite it.
						return false, err
					}
					_, rr := s.publishCheckpoint(expected, current, false)
					return false, errors.Join(err, rr)
				}
			}
		}
		return false, err
	}
	if _, err = s.syncParent(dir); err != nil {
		return false, err
	}
	return true, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func verifyPublished(path string, info os.FileInfo, raw []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(fi, info) || fi.Size() != int64(len(raw)) {
		return ErrCorrupt
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(raw))+1))
	if err != nil || !bytes.Equal(got, raw) {
		return ErrCorrupt
	}
	return nil
}

func (s *Store) checkPublication(expected []byte) error {
	dir := filepath.Dir(s.path)
	parent, err := checkDir(dir, filepath.Dir(s.file.Name()), false)
	if err != nil {
		return err
	}
	if !os.SameFile(parent, s.parent) {
		return ErrInvalid
	}
	if err = s.checkLock(); err != nil {
		return err
	}
	cp, err := privateFile(s.path)
	if err != nil {
		return err
	}
	if !os.SameFile(cp, s.checkpointInfo) {
		return ErrInvalid
	}
	current, err := s.checkpointBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(current, expected) {
		return ErrCorrupt
	}
	return nil
}

func privateFile(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || linkCount(path, fi) != 1 || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0600) {
		return nil, ErrInvalid
	}
	return fi, nil
}

// Walk even missing paths before creation so no ancestor can redirect a write.
func checkDir(dir, other string, create bool) (os.FileInfo, error) {
	var info os.FileInfo
	otherInfo, err := os.Stat(other)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for p := dir; ; p = filepath.Dir(p) {
		if strings.EqualFold(p, other) {
			return nil, ErrInvalid
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if !create || !os.IsNotExist(err) {
				return nil, err
			}
		} else {
			if !fi.IsDir() || (otherInfo != nil && os.SameFile(fi, otherInfo)) {
				return nil, ErrInvalid
			}
			if p == dir {
				if runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
					return nil, ErrInvalid
				}
				info = fi
			}
		}
		if filepath.Dir(p) == p {
			return info, nil
		}
	}
}

func (s *Store) checkPaths(name string, create bool) error {
	dir, parent := filepath.Dir(name), filepath.Dir(s.path)
	if _, err := checkDir(dir, parent, create); err != nil {
		return err
	}
	pi, err := checkDir(parent, dir, create)
	if err != nil {
		return err
	}
	if s.parent != nil && (pi == nil || !os.SameFile(pi, s.parent)) {
		return ErrInvalid
	}
	s.parent = pi
	if s.lock != nil {
		if err := s.checkLock(); err != nil {
			return err
		}
	}
	if create {
		if _, err = os.Lstat(s.path); err == nil {
			return os.ErrExist
		}
		if !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	journal, err := privateFile(name)
	if err != nil {
		return err
	}
	cp, err := privateFile(s.path)
	if err != nil {
		return err
	}
	if os.SameFile(cp, journal) || (s.checkpointInfo != nil && !os.SameFile(cp, s.checkpointInfo)) {
		return ErrInvalid
	}
	s.checkpointInfo = cp
	return nil
}

func (s *Store) checkJournal() error {
	fi, err := privateFile(s.file.Name())
	if err != nil {
		return err
	}
	opened, err := s.file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(fi, opened) || fi.Size() != opened.Size() || (s.size != 0 && fi.Size() != s.size) {
		return ErrCorrupt
	}
	return nil
}
