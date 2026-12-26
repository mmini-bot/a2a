package publicgateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// confinedRelative validates that p names an object beneath root and returns
// both its native relative form for use with os.Root and its portable slash
// form for durable metadata. It never resolves or returns a reusable host
// pathname: every runtime access goes through the pinned root descriptor.
func confinedRelative(root, p string) (native, portable string, err error) {
	if p == "" || p != strings.TrimSpace(p) || strings.ContainsRune(p, 0) {
		return "", "", errors.New("must be a non-empty path beneath the data directory")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil || rootAbs == "" {
		return "", "", errors.New("must resolve beneath the data directory")
	}
	target := p
	if !filepath.IsAbs(target) {
		target = filepath.Join(rootAbs, target)
	}
	target = filepath.Clean(target)
	if !pathWithin(rootAbs, target) {
		return "", "", errors.New("must resolve beneath the data directory")
	}
	rel, err := filepath.Rel(rootAbs, target)
	if err != nil {
		return "", "", errors.New("cannot be resolved")
	}
	return rel, filepath.ToSlash(rel), nil
}

func openDataRoot(root string) (*os.Root, string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil || rootAbs == "" {
		return nil, "", errUnsafeFile
	}
	r, err := os.OpenRoot(rootAbs)
	if err != nil {
		return nil, "", err
	}
	return r, rootAbs, nil
}

// pinnedRoot keeps the approved data-root descriptor open for the lifetime of
// every object that must share the same confinement boundary.
type pinnedRoot struct {
	root     *os.Root
	abs      string
	closeOne sync.Once
	closeErr error
}

func pinDataRoot(root string) (*pinnedRoot, error) {
	r, rootAbs, err := openDataRoot(root)
	if err != nil {
		return nil, err
	}
	return &pinnedRoot{root: r, abs: rootAbs}, nil
}

func (p *pinnedRoot) Close() error {
	if p == nil || p.root == nil {
		return nil
	}
	p.closeOne.Do(func() { p.closeErr = p.root.Close() })
	return p.closeErr
}

// openPinnedReplayDirectory verifies and keeps the replay directory descriptor.
// Later file operations are executed relative to this descriptor rather than
// reopening the pathname through the data root.
func openPinnedReplayDirectory(root *os.Root, rel string) (*os.File, os.FileInfo, error) {
	before, err := root.Lstat(rel)
	if err != nil || !before.IsDir() {
		return nil, nil, errUnsafeFile
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, nil, errUnsafeFile
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.IsDir() || checkDirectoryProtection(f, info) != nil {
		_ = f.Close()
		return nil, nil, errUnsafeFile
	}
	return f, info, nil
}

func readRegularAt(root *os.Root, name string, kind fileKind, limit int64) ([]byte, error) {
	data, _, err := readRegularAtWithInfo(root, name, kind, limit)
	return data, err
}

func readRegularAtWithInfo(root *os.Root, name string, kind fileKind, limit int64) ([]byte, os.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, errUnsafeFile
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, errUnsafeFile
	}
	return readVerified(f, before, kind, limit)
}

// checkReplayDirectory inspects rel through root. Symlinks are refused for the
// replay directory itself; enclosing directories are still traversed safely by
// os.Root, which rejects any escape from the data root.
func checkReplayDirectory(root *os.Root, rel string) (exists, empty bool, err error) {
	before, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil || !before.IsDir() {
		return false, false, errUnsafeFile
	}
	f, err := root.Open(rel)
	if err != nil {
		return false, false, errUnsafeFile
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.IsDir() || checkDirectoryProtection(f, info) != nil {
		return false, false, errUnsafeFile
	}
	_, err = f.Readdirnames(1)
	if err == io.EOF {
		return true, true, nil
	}
	if err != nil {
		return false, false, errUnsafeFile
	}
	return true, false, nil
}

// ensureDirectoryAt creates each missing component beneath root with 0700 and
// syncs the parent directory after every creation.
func ensureDirectoryAt(root *os.Root, rel string) error {
	if rel == "" || rel == "." {
		return nil
	}
	parent := "."
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		next := part
		if parent != "." {
			next = filepath.Join(parent, part)
		}
		info, err := root.Stat(next)
		switch {
		case err == nil:
			if !info.IsDir() {
				return errUnsafeFile
			}
		case errors.Is(err, fs.ErrNotExist):
			if err := root.Mkdir(next, 0o700); err != nil {
				if !errors.Is(err, fs.ErrExist) {
					return err
				}
				if info, serr := root.Stat(next); serr != nil || !info.IsDir() {
					return errUnsafeFile
				}
			} else if err := syncDirectoryAt(root, parent); err != nil {
				return err
			}
		default:
			return err
		}
		parent = next
	}
	return nil
}

func createFileExclusiveAt(root *os.Root, name string, data []byte, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	created := true
	defer func() {
		if created {
			_ = root.Remove(name)
		}
	}()
	if err := writeSyncClose(f, data, perm); err != nil {
		return err
	}
	if err := syncDirectoryAt(root, filepath.Dir(name)); err != nil {
		return err
	}
	created = false
	return nil
}

// Exchange the synced file with the existing anchor. An ordinary rename
// would silently recreate an anchor lost after the pre-write check.
func replaceReplayAnchorAt(root *os.Root, previous, next replayAnchor) error {
	const perm = 0o600
	var f *os.File
	var tmp string
	for attempt := 0; attempt < 8; attempt++ {
		var randBytes [12]byte
		if _, err := rand.Read(randBytes[:]); err != nil {
			return err
		}
		tmp = ".gateway-tmp-" + hex.EncodeToString(randBytes[:])
		var err error
		f, err = root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if f == nil {
		return errUnsafeFile
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmp)
		}
	}()
	if err := writeSyncClose(f, sealReplayAnchor(next), perm); err != nil {
		return err
	}
	if err := exchangeReplayAnchor(root, tmp); err != nil {
		return err
	}
	// The displaced file must still be the anchor read under the lock.
	raw, err := readRegularAt(root, tmp, privateState, int64(replayAnchorMaxSize))
	if err != nil {
		return err
	}
	if displaced, ok := parseReplayAnchor(raw); !ok || displaced != previous {
		return ErrReplayUnavailable
	}
	if err := root.Remove(tmp); err != nil {
		return err
	}
	cleanup = false
	return syncDirectoryAt(root, ".")
}

func writeSyncClose(f *os.File, data []byte, perm os.FileMode) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := fsutil.SyncFile(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDirectoryAt(root *os.Root, dir string) error {
	d, err := root.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
