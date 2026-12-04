// Package fsutil has the durable-write helpers every on-disk record uses.
package fsutil

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path via a synced temporary file and rename,
// then syncs the directory, so a crash leaves either the old or the new file.
//
// It returns nil only when the new file is durable: its bytes and mode are
// synced, the rename is synced in its directory, and any directory it had to
// create is synced in its parent. If an error comes after the rename (a
// directory sync failed), the new file is left in place and not undone: the
// data on disk is the old file or the new one, but the caller must treat the
// write as not durable, because the new one may not survive a crash.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	created := missingDirs(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// A directory made just now exists durably only once the entry for it in
	// its parent is synced.
	for _, d := range created {
		if err := syncDir(filepath.Dir(d)); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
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
		return err
	}
	// The mode is set before the sync, so the sync covers it.
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if err := currentSyncFile()(f); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true // renamed: nothing temporary is left to clean up
	return syncDir(dir)
}

// CreateFileExclusive writes data to a new file at path, only if no file is
// there yet. If one is, it returns an error for which errors.Is(err,
// os.ErrExist) holds and leaves that file alone. The file appears whole or not
// at all: data and mode are written and synced in a temporary file, which is
// then hard-linked to path (a link, unlike a rename, refuses to replace), and
// the directory is synced. Two processes creating the same path at once get
// exactly one success. Like WriteFileAtomic it returns nil only once the file
// is durable; an error after the link means it may not survive a crash.
func CreateFileExclusive(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	created := missingDirs(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, d := range created {
		if err := syncDir(filepath.Dir(d)); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // after the link this only drops the temporary name
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := currentSyncFile()(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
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
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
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

// dirHandle is the part of an open directory the helpers use.
type dirHandle interface {
	Sync() error
	Close() error
}
