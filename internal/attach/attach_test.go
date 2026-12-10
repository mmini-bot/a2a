//go:build unix

package attach

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func testRoots(t *testing.T) (Root, string) {
	t.Helper()
	dir := t.TempDir()
	roots, err := ResolveRoots([]string{dir})
	if err != nil {
		t.Fatalf("ResolveRoots: %v", err)
	}
	t.Cleanup(roots[0].Close)
	return roots[0], dir
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestOpenInsideRoot(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "note.txt"), "hello")
	f, err := Open([]Root{root}, filepath.Join(dir, "note.txt"))
	if err != nil {
		t.Fatalf("Open inside root: %v", err)
	}
	defer f.Close()
	got, _ := io.ReadAll(f)
	if string(got) != "hello" {
		t.Fatalf("read %q, want hello", got)
	}
	if f.Name() != "note.txt" {
		t.Fatalf("leaf name = %q, want note.txt", f.Name())
	}
}

func TestOpenOutsideRootDenied(t *testing.T) {
	root, _ := testRoots(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret"), "s")
	if _, err := Open([]Root{root}, filepath.Join(outside, "secret")); !errors.Is(err, ErrDenied) {
		t.Fatalf("outside path err = %v, want ErrDenied", err)
	}
	// No roots means attachments are disabled, never "any path".
	if _, err := Open(nil, filepath.Join(outside, "secret")); !errors.Is(err, ErrDenied) {
		t.Fatalf("no-root err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsDotDotEvenWhenItCancels(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "note.txt"), "hello")
	for _, p := range []string{
		dir + "/../" + filepath.Base(dir) + "/note.txt",
		dir + "/./../" + filepath.Base(dir) + "/note.txt",
	} {
		if _, err := Open([]Root{root}, p); !errors.Is(err, ErrDenied) {
			t.Fatalf("path %q err = %v, want ErrDenied", p, err)
		}
	}
}

func TestOpenRejectsSymlinkComponent(t *testing.T) {
	root, dir := testRoots(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret"), "s")
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "link", "secret")); !errors.Is(err, ErrDenied) {
		t.Fatalf("symlinked component err = %v, want ErrDenied", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "leaf")); err != nil {
		t.Fatalf("symlink leaf: %v", err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "leaf")); !errors.Is(err, ErrDenied) {
		t.Fatalf("symlink leaf err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsHardlink(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "a"), "x")
	if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Fatalf("link: %v", err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "b")); !errors.Is(err, ErrDenied) {
		t.Fatalf("hardlink err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsFIFOAndDeviceAndDirectory(t *testing.T) {
	root, dir := testRoots(t)
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := Open([]Root{root}, fifo); !errors.Is(err, ErrDenied) {
		t.Fatalf("fifo err = %v, want ErrDenied", err)
	}
	if _, err := Open([]Root{root}, "/dev/null"); !errors.Is(err, ErrDenied) {
		t.Fatalf("device err = %v, want ErrDenied", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "sub")); !errors.Is(err, ErrDenied) {
		t.Fatalf("directory err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsOversize(t *testing.T) {
	root, dir := testRoots(t)
	path := filepath.Join(dir, "big")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := OpenMax([]Root{root}, path, MaxBytes); !errors.Is(err, ErrDenied) {
		t.Fatalf("oversize err = %v, want ErrDenied", err)
	}
}

// TestOpenDescriptorSurvivesRename is the no-second-open property: after the
// name is replaced, the descriptor still reads the bytes that were checked, so
// a rename between check and read cannot swap the content.
func TestOpenDescriptorSurvivesRename(t *testing.T) {
	root, dir := testRoots(t)
	path := filepath.Join(dir, "note.txt")
	writeFile(t, path, "original")
	f, err := Open([]Root{root}, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "replacement")
	got, _ := io.ReadAll(f)
	if string(got) != "original" {
		t.Fatalf("read %q after rename, want original", got)
	}
}

func TestResolveRootsRefusesMissingAndFile(t *testing.T) {
	if _, err := ResolveRoots([]string{filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Fatal("a missing root was accepted")
	}
	file := filepath.Join(t.TempDir(), "f")
	writeFile(t, file, "x")
	if _, err := ResolveRoots([]string{file}); err == nil {
		t.Fatal("a regular file was accepted as a root")
	}
	if _, err := ResolveRoots([]string{"  "}); err == nil {
		t.Fatal("an empty root was accepted")
	}
}

// The root descriptor, not the root's name, is the boundary: renaming the
// root after start-up and putting a symlink in its place must not redirect a
// later attach.
func TestRootSwapAfterStartupIsRefused(t *testing.T) {
	root, dir := testRoots(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret.txt"), "secret")
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	defer os.Rename(moved, dir)
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "secret.txt")); !errors.Is(err, ErrDenied) {
		t.Fatalf("attach through a swapped root = %v, want ErrDenied", err)
	}
}

// A device node is refused by the inode rule. Creating one needs privilege, so
// this drives checkedLeaf with a descriptor for /dev/null: the rule that
// rejects a non-regular leaf is what is under test, not the open.
func TestCheckedLeafRejectsDevice(t *testing.T) {
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Skipf("no /dev/null: %v", err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkedLeaf(fd, "null", 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("checkedLeaf(/dev/null) = %v, want ErrDenied", err)
	}
}
