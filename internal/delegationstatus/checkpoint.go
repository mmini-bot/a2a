package delegationstatus

import (
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/fsutil"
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
	write := fsutil.WriteFileAtomic
	if create {
		write = createPrivate
	}
	if _, err = write(s.path, raw, 0600); err != nil {
		return err
	}
	s.accepted = raw
	s.checkpointInfo, err = privateFile(s.path)
	if err != nil {
		return err
	}
	return s.validateStorage()
}

// CreateFileExclusive removes its temporary link after its own directory sync.
func createPrivate(path string, data []byte, mode os.FileMode) (fsutil.Durability, error) {
	if d, err := fsutil.CreateFileExclusive(path, data, mode); err != nil {
		return d, err
	}
	return fsutil.SyncDir(filepath.Dir(path))
}

var temporaryName = regexp.MustCompile(`^\.tmp-[0-9]{1,10}$`)

// Only recover a second link matching os.CreateTemp(dir, ".tmp-*") on open.
// Recheck the target after cleanup and reject all other aliases.
func recoverPrivate(path string) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0600) {
		return nil, ErrInvalid
	}
	switch linkCount(path, fi) {
	case 1:
		return fi, nil
	case 2:
		dir := filepath.Dir(path)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !temporaryName.MatchString(entry.Name()) || strings.EqualFold(entry.Name(), filepath.Base(path)) {
				continue
			}
			tmp := filepath.Join(dir, entry.Name())
			other, err := os.Lstat(tmp)
			if err != nil || !os.SameFile(fi, other) {
				continue
			}
			if err = os.Remove(tmp); err != nil {
				return nil, err
			}
			if _, err = fsutil.SyncDir(dir); err != nil {
				return nil, err
			}
			current, err := privateFile(path)
			if err != nil {
				return nil, err
			}
			if !os.SameFile(fi, current) {
				return nil, ErrInvalid
			}
			return current, nil
		}
	}
	return nil, ErrInvalid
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
	if create {
		if _, err = os.Lstat(s.path); err == nil {
			return os.ErrExist
		}
		if !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	inspect := privateFile
	if s.file == nil {
		inspect = recoverPrivate
	}
	journal, err := inspect(name)
	if err != nil {
		return err
	}
	cp, err := inspect(s.path)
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
	if !os.SameFile(fi, opened) || (s.size != 0 && fi.Size() != s.size) {
		return ErrCorrupt
	}
	return nil
}
