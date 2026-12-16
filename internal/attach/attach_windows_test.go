//go:build windows

package attach

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
	if _, err := Open(nil, filepath.Join(outside, "secret")); !errors.Is(err, ErrDenied) {
		t.Fatalf("no-root err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsDotDotEvenWhenItCancels(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "note.txt"), "hello")
	for _, p := range []string{
		dir + `\..\` + filepath.Base(dir) + `\note.txt`,
		dir + `\.\..\` + filepath.Base(dir) + `\note.txt`,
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
		t.Skipf("symlink not available: %v", err)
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

// A junction is the reparse point Windows lets any user create. It must be
// refused in the middle of a path exactly like a symlink.
func TestOpenRejectsJunctionComponent(t *testing.T) {
	root, dir := testRoots(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret"), "s")
	junction := filepath.Join(dir, "jn")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Skipf("mklink /J not available: %v (%s)", err, out)
	}
	if _, err := Open([]Root{root}, filepath.Join(junction, "secret")); !errors.Is(err, ErrDenied) {
		t.Fatalf("junction component err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsHardlink(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "a"), "x")
	if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Skipf("hard link not available: %v", err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "b")); !errors.Is(err, ErrDenied) {
		t.Fatalf("hardlink err = %v, want ErrDenied", err)
	}
}

func TestOpenRejectsDirectory(t *testing.T) {
	root, dir := testRoots(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "sub")); !errors.Is(err, ErrDenied) {
		t.Fatalf("directory err = %v, want ErrDenied", err)
	}
}

// The Win32 name games are refused before any open: an alternate data stream
// and a reserved device name. A trailing dot is not a bypass: filepath.Abs
// calls GetFullPathNameW, which strips it, so the string can only name the
// plain file inside the root.
func TestOpenRejectsWindowsNameGames(t *testing.T) {
	root, dir := testRoots(t)
	writeFile(t, filepath.Join(dir, "note.txt"), "hello")
	for _, p := range []string{
		filepath.Join(dir, "note.txt") + ":stream",
		filepath.Join(dir, "CON"),
	} {
		if _, err := Open([]Root{root}, p); !errors.Is(err, ErrDenied) {
			t.Fatalf("path %q err = %v, want ErrDenied", p, err)
		}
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
// name is replaced, the descriptor still reads the bytes that were checked.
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
	if _, err := ResolveRoots([]string{`\\server\share`}); err == nil {
		t.Fatal("a UNC root was accepted")
	}
}

// The root handle, not the root's name, is the boundary: renaming the root
// after start-up and putting a reparse point in its place must not redirect a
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
		t.Skipf("symlink not available: %v", err)
	}
	if _, err := Open([]Root{root}, filepath.Join(dir, "secret.txt")); !errors.Is(err, ErrDenied) {
		t.Fatalf("attach through a swapped root = %v, want ErrDenied", err)
	}
}
