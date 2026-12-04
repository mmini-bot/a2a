// Package fsutil has the durable-write helpers every on-disk record uses.
package fsutil

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Durability is what a write that returned can prove. It is the vocabulary
// every caller uses instead of guessing, from an error, what is on disk:
// "could not prove it" and "did not write it" are different answers, and a
// caller must never read one as the other.
//
// With a non-nil error the write did not complete and the value describes
// nothing; check the error first.
type Durability int

const (
	// DurabilityFull: the file's bytes and mode are synced, the rename (or
	// the link) is synced in its directory, and every directory the write
	// had to create is synced in its parent. A crash leaves the old file or
	// the new one, never neither and never a mix.
	DurabilityFull Durability = iota
	// DurabilityJournalOnly: the bytes are on disk and the rename has
	// happened, but this platform cannot sync a directory, so a crash may
	// undo the last rename. Records that have to survive a crash are made
	// durable by a journal whose append is flushed instead (SPEC 5).
	DurabilityJournalOnly
)

// String is the word an operator sees: "full" or "journal-only". These are the
// same words the durability field of `a2a health`, `a2a doctor`, `a2a peers`
// and the audit records use.
func (d Durability) String() string {
	switch d {
	case DurabilityFull:
		return "full"
	case DurabilityJournalOnly:
		return "journal-only"
	}
	return "unknown"
}

// PlatformDurability is what any completed write on this platform can promise.
// It is a property of the operating system, not of one write: Windows has no
// call that flushes a directory handle, so there it is always
// DurabilityJournalOnly. Nothing a caller does can change that, which is why
// no command fails because of it.
func PlatformDurability() Durability {
	if currentPlatform().syncDirSupported {
		return DurabilityFull
	}
	return DurabilityJournalOnly
}

// ErrDirSyncUnsupported is the directory sync's own answer on a platform that
// cannot flush a directory. It never reaches a caller of the write helpers:
// they translate it into DurabilityJournalOnly, because "this platform cannot
// sync a directory" is a fact about the platform and not a failure of the
// write. It is exported so SyncDir's contract and the tests can name it.
var ErrDirSyncUnsupported = errors.New("fsutil: this platform cannot sync a directory: the file and its rename are in place, but a crash may undo the rename")

// verdict is how every helper here ends: the platform's inability to sync a
// directory is a promise (DurabilityJournalOnly, no error), any other error is
// a write that did not complete, and a clean finish is DurabilityFull.
func verdict(err error) (Durability, error) {
	switch {
	case errors.Is(err, ErrDirSyncUnsupported):
		return DurabilityJournalOnly, nil
	case err != nil:
		return DurabilityFull, err
	}
	return DurabilityFull, nil
}

// WriteFileAtomic writes data to path via a synced temporary file and rename,
// then syncs the directory, so a crash leaves either the old or the new file.
//
// It returns (DurabilityFull, nil) only when the new file is durable: its bytes
// and mode are synced, the rename is synced in its directory, and every
// directory it had to create is synced in its parent. A directory an earlier
// failed attempt created is in the same position on a retry, and is tracked as
// such rather than assumed durable because it exists.
//
// On a platform that cannot sync a directory it returns
// (DurabilityJournalOnly, nil): the bytes and the rename are in place, a crash
// may undo the rename, and that is the platform's promise rather than a failed
// write - the caller writes, and says which promise it got.
//
// Any other error means the write did not complete. An error after the rename
// (a directory sync that failed on a platform that has one) leaves the new
// file in place and not undone: the data on disk is the old file or the new
// one, and the caller treats the write as failed.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) (Durability, error) {
	dir := filepath.Dir(path)
	if err := makeDirsDurable(dir); err != nil {
		return DurabilityFull, err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return DurabilityFull, err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return DurabilityFull, err
	}
	// The mode is set before the sync, so the sync covers it.
	if err := f.Chmod(perm); err != nil {
		return DurabilityFull, err
	}
	if err := currentSyncFile()(f); err != nil {
		return DurabilityFull, err
	}
	if err := f.Close(); err != nil {
		return DurabilityFull, err
	}
	if err := renameOver(tmp, path); err != nil {
		return DurabilityFull, err
	}
	ok = true // renamed: nothing temporary is left to clean up
	return verdict(syncDir(dir))
}

// CreateFileExclusive writes data to a new file at path, only if no file is
// there yet. If one is, it returns an error for which errors.Is(err,
// os.ErrExist) holds and leaves that file alone. The file appears whole or not
// at all: data and mode are written and synced in a temporary file, which is
// then hard-linked to path (a link, unlike a rename, refuses to replace), and
// the directory is synced. Two processes creating the same path at once get
// exactly one success. Like WriteFileAtomic it returns DurabilityFull only
// once the file is durable, it syncs the ancestors of a directory a failed
// attempt created, and on a platform without a directory sync it returns
// (DurabilityJournalOnly, nil) after the link is in place; any other error
// after the link means the write did not complete.
func CreateFileExclusive(path string, data []byte, perm os.FileMode) (Durability, error) {
	dir := filepath.Dir(path)
	if err := makeDirsDurable(dir); err != nil {
		return DurabilityFull, err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return DurabilityFull, err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // after the link this only drops the temporary name
	if _, err := f.Write(data); err != nil {
		f.Close()
		return DurabilityFull, err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return DurabilityFull, err
	}
	if err := currentSyncFile()(f); err != nil {
		f.Close()
		return DurabilityFull, err
	}
	if err := f.Close(); err != nil {
		return DurabilityFull, err
	}
	if err := os.Link(tmp, path); err != nil {
		return DurabilityFull, err
	}
	return verdict(syncDir(dir))
}

// makeDirsDurable creates dir and syncs the parent of every directory whose
// entry is not known to be durable: each one this attempt creates, and, on a
// retry, each one an earlier attempt created and never settled. A directory
// that exists is not by itself durable - its entry in its parent is what a
// crash can lose - so existence is never taken as proof; only a successful
// sync of the parent settles it.
func makeDirsDurable(dir string) error {
	if !currentPlatform().syncDirSupported {
		// No call on this platform can settle an entry, so tracking one would
		// only make every later write walk a set that never clears.
		return os.MkdirAll(dir, 0o700)
	}
	missing := missingDirs(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(missing) > 0 {
		unsettledMu.Lock()
		for _, d := range missing {
			unsettled[pathKey(d)] = true
		}
		unsettledMu.Unlock()
	}
	// Walk up from dir: an entry in the set may be dir itself, which is what a
	// retry after a failed attempt finds (MkdirAll created nothing this time).
	var owed []dirSync
	for d := pathKey(dir); ; d = filepath.Dir(d) {
		unsettledMu.Lock()
		known := unsettled[d]
		unsettledMu.Unlock()
		if known {
			owed = append(owed, dirSync{dir: d, parent: filepath.Dir(d)})
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	for _, s := range owed {
		if err := syncDir(s.parent); err != nil {
			if errors.Is(err, ErrDirSyncUnsupported) {
				return nil // no call on this platform can settle it
			}
			return err
		}
		unsettledMu.Lock()
		delete(unsettled, s.dir)
		unsettledMu.Unlock()
	}
	return nil
}

// The directories this process created whose entry in the parent directory has
// not been synced yet. A write can fail after it made the directory (a file
// sync, or the parent's sync), and the caller retries; on the retry the
// directory is there, so missingDirs no longer lists it. This is what the
// retry reads instead of assuming that a directory which exists is a directory
// which is durable. An entry leaves the set only after its parent was synced.
var (
	unsettledMu sync.Mutex
	unsettled   = map[string]bool{}
)

// dirSync pairs a directory created by this process with the parent whose
// entries a sync must make durable: the directory's own entry lives there.
type dirSync struct{ dir, parent string }

// pathKey is the absolute, cleaned form of a path, so one directory has one
// entry in unsettled however the caller spelled it.
func pathKey(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return filepath.Clean(p)
}

// missingDirs lists dir and those of its ancestors that do not exist yet,
// deepest first.
func missingDirs(dir string) []string {
	var out []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			return out
		}
		out = append(out, d)
		if filepath.Dir(d) == d {
			return out
		}
	}
}

// WriteJSONAtomic marshals v (indented) and writes it atomically.
func WriteJSONAtomic(path string, v any, perm os.FileMode) (Durability, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return DurabilityFull, err
	}
	return WriteFileAtomic(path, append(b, '\n'), perm)
}

// ReadJSON reads and unmarshals a JSON file.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// The operating system calls the helpers make, held in variables so that a
// test can make the system report a failure that cannot be produced on demand
// (a failed fsync). Production code always goes through them and they default
// to the real calls; nothing else changes them.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	openDir  = func(name string) (dirHandle, error) {
		d, err := os.Open(name)
		if err != nil {
			return nil, err // a nil interface, not a nil *os.File in one
		}
		return d, nil
	}
)

// SyncFile flushes one open file to stable storage through the seam the tests
// use, so a caller that appends to a file (the audit log) can report a sync it
// could not make.
func SyncFile(f *os.File) error { return currentSyncFile()(f) }

// Landed is gone with the error: a write that returned (DurabilityJournalOnly,
// nil) landed and says how well, and a write that returned an error did not
// complete. Callers check the error; there is no third state to compare for.

// renameOver replaces path with the file at tmp.
//
// Windows has no rename that can replace a file another process holds open:
// CreateFile there shares by default, so an open handle - a status command
// reading the run record, an antivirus scanner, an editor - makes the call fail
// with a sharing violation instead of replacing the name. The window is short
// and the operation is idempotent (the temporary file is complete and synced
// before this is called), so it is retried briefly rather than reported as a
// write that did not happen. On the other platforms the first attempt succeeds
// and the retry costs nothing.
func renameOver(tmp, path string) error {
	var err error
	for attempt := 0; attempt < 12; attempt++ {
		if err = currentRename()(tmp, path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * renameRetryDelay)
	}
	return err
}

// SyncDir makes the entries of dir durable through the same seam. On a platform
// that cannot sync a directory it reports (DurabilityJournalOnly, nil) for the
// same reason the write helpers do: the platform's limit is not this caller's
// failure.
func SyncDir(dir string) (Durability, error) { return verdict(syncDir(dir)) }

// dirHandle is the part of an open directory the helpers use.
type dirHandle interface {
	Sync() error
	Close() error
}
