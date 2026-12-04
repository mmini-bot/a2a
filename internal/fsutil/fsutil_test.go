//go:build !windows

// These tests cover the durability promise of WriteFileAtomic on systems that
// can fsync a directory (Linux, macOS). On Windows the directory cannot be
// synced at all (see syncdir_windows.go), so these cases do not apply there.

package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// replace sets *p to v for the rest of the test and puts the old value back.
func replace[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// fakeDir is an open directory whose Sync and Close fail on request.
type fakeDir struct {
	syncErr, closeErr error
}

func (d *fakeDir) Sync() error  { return d.syncErr }
func (d *fakeDir) Close() error { return d.closeErr }

var errSimulated = errors.New("simulated failure from the operating system")

// noTempFiles fails the test if a temp file of WriteFileAtomic is left in dir.
func noTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("a temp file was left behind: %s", e.Name())
		}
	}
}

// A failed directory sync means the rename may not survive a crash, so the
// write must be reported as failed. The new file stays in place: the caller
// gets an error and must treat the write as not durable, but the data on disk
// is the old file or the new one, never a mix.
//
// Expected to fail on the code before the fix: WriteFileAtomic ignored the
// result of syncDir, and syncDir ignored the result of Sync.
func TestWriteFileAtomicReportsAFailedDirectorySync(t *testing.T) {
	dir := t.TempDir()
	replace(t, &openDir, func(string) (dirHandle, error) { return &fakeDir{syncErr: errSimulated}, nil })
	path := filepath.Join(dir, "record.json")
	_, err := WriteFileAtomic(path, []byte("new"), 0o600)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("WriteFileAtomic returned %v when the directory sync failed; want that failure", err)
	}
	if got, rerr := os.ReadFile(path); rerr != nil || string(got) != "new" {
		t.Errorf("the renamed file should stay in place after a failed directory sync: %q, %v", got, rerr)
	}
	noTempFiles(t, dir)
}

// Opening the directory to sync it is part of the sync: if it fails, the
// rename was not made durable either.
//
// Expected to fail on the code before the fix: syncDir returned quietly when
// the open failed.
func TestWriteFileAtomicReportsAFailedDirectoryOpen(t *testing.T) {
	dir := t.TempDir()
	replace(t, &openDir, func(string) (dirHandle, error) { return nil, errSimulated })
	_, err := WriteFileAtomic(filepath.Join(dir, "record.json"), []byte("new"), 0o600)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("WriteFileAtomic returned %v when the directory could not be opened; want that failure", err)
	}
	noTempFiles(t, dir)
}

// A failed close of the directory after the sync is reported too.
//
// Expected to fail on the code before the fix: the close result was dropped.
func TestWriteFileAtomicReportsAFailedDirectoryClose(t *testing.T) {
	dir := t.TempDir()
	replace(t, &openDir, func(string) (dirHandle, error) { return &fakeDir{closeErr: errSimulated}, nil })
	_, err := WriteFileAtomic(filepath.Join(dir, "record.json"), []byte("new"), 0o600)
	if !errors.Is(err, errSimulated) {
		t.Fatalf("WriteFileAtomic returned %v when closing the directory failed; want that failure", err)
	}
}

// The file mode is part of what the file sync must cover, so it is set before
// the sync. The test looks at the temp file's mode at the moment it is synced.
//
// Expected to fail on the code before the fix: the temp file still had the
// 0600 mode os.CreateTemp gives it when it was synced, and the requested mode
// was applied only after the sync and the close.
func TestWriteFileAtomicSetsTheModeBeforeTheFileSync(t *testing.T) {
	dir := t.TempDir()
	var atSync os.FileMode
	replace(t, &syncFile, func(f *os.File) error {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		atSync = st.Mode().Perm()
		return f.Sync()
	})
	if _, err := WriteFileAtomic(filepath.Join(dir, "shared.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if atSync != 0o644 {
		t.Errorf("the temp file had mode %v when it was synced, want the requested 0644", atSync)
	}
}

// The first write into a directory that does not exist yet creates it. The new
// directory's own entry lives in its parent, so the parent is synced too;
// otherwise a crash can take the directory, and the file in it, away after the
// write was reported durable.
//
// Expected to fail on the code before the fix: only the file's own directory
// was synced (and its result ignored), never the parent of a new directory.
func TestWriteFileAtomicSyncsTheParentOfANewDirectory(t *testing.T) {
	base := t.TempDir()
	var synced []string
	realOpen := openDir
	replace(t, &openDir, func(name string) (dirHandle, error) {
		synced = append(synced, name)
		return realOpen(name)
	})
	newDir := filepath.Join(base, "inbox", "peer-a")
	if _, err := WriteFileAtomic(filepath.Join(newDir, "msg.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{base, filepath.Join(base, "inbox"), newDir} {
		found := false
		for _, s := range synced {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("directory %s was not synced; synced: %v", want, synced)
		}
	}
}

// The success path is unchanged: the bytes arrive, an existing file is
// replaced, the file has the requested mode, and no temp file is left.
//
// Expected to PASS on the code before the fix, and must keep passing.
func TestWriteFileAtomicSuccessPathIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if _, err := WriteFileAtomic(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFileAtomic(path, []byte("second"), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, []byte("second")) {
		t.Fatalf("the file holds %q (%v), want %q", got, err, "second")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("the file has mode %v, want 0640", st.Mode().Perm())
	}
	noTempFiles(t, dir)
	if _, err := WriteJSONAtomic(filepath.Join(dir, "v.json"), map[string]int{"a": 1}, 0o600); err != nil {
		t.Errorf("WriteJSONAtomic failed on the success path: %v", err)
	}
}

// A failed file sync is an error, the old file is left as it was, and the
// temp file is removed.
//
// Expected to PASS on the code before the fix (this already worked); kept as
// a guard against a regression.
func TestWriteFileAtomicReportsAFailedFileSync(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if _, err := WriteFileAtomic(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	replace(t, &syncFile, func(*os.File) error { return errSimulated })
	if _, err := WriteFileAtomic(path, []byte("new"), 0o600); !errors.Is(err, errSimulated) {
		t.Fatalf("WriteFileAtomic returned %v when the file sync failed; want that failure", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Errorf("a failed write replaced the file: it holds %q, want %q", got, "old")
	}
	noTempFiles(t, dir)
}

// A retry after a failed attempt must sync the ancestors that attempt
// created. The first attempt creates base/inbox/peer-a and then fails while
// syncing the new directory's parent, so the directory's own entry in its
// parent is not known to be durable. On the retry the directory exists, so
// missingDirs no longer lists it and MkdirAll reports nothing to create: the
// sync it still owes has to be tracked, not assumed away.
//
// Expected to fail on the code before the fix: the retry asked missingDirs,
// found nothing, and reported the write durable without ever syncing the
// parent that makes the directory survive a crash.
func TestWriteFileAtomicRetrySyncsAnAncestorTheFailedAttemptCreated(t *testing.T) {
	base := t.TempDir()
	newDir := filepath.Join(base, "inbox", "peer-a")
	path := filepath.Join(newDir, "msg.json")

	restore := InjectDirSyncFailure(filepath.Join(base, "inbox"), errSimulated)
	_, err := WriteFileAtomic(path, []byte("first"), 0o600)
	restore()
	if !errors.Is(err, errSimulated) {
		t.Fatalf("the first attempt returned %v; want the injected directory-sync failure", err)
	}
	if _, err := os.Stat(newDir); err != nil {
		t.Fatalf("the failed attempt did not create the directory, so the test proves nothing: %v", err)
	}
	noTempFiles(t, newDir)

	var synced []string
	realOpen := openDir
	replace(t, &openDir, func(name string) (dirHandle, error) {
		synced = append(synced, name)
		return realOpen(name)
	})
	if _, err := WriteFileAtomic(path, []byte("second"), 0o600); err != nil {
		t.Fatalf("the retry failed: %v", err)
	}
	want := filepath.Join(base, "inbox")
	for _, s := range synced {
		if s == want {
			return // the parent of the directory the failed attempt made was synced
		}
	}
	t.Errorf("the retry never synced %s, the parent of the directory the failed attempt created, "+
		"so it reported a durable write for a directory a crash can still remove; synced: %v", want, synced)
}
