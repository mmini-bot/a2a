// Package attach confines an attachment to an operator-configured root and
// opens it without following a single symlink.
//
// A path is not a capability. The MCP server is reachable by a model, and the
// daemon opens path attachments as its own user, so a path that is only
// "checked" before the read is a time-of-check/time-of-use hole. This package
// therefore walks the path component by component with openat(O_NOFOLLOW) and
// returns the file descriptor it checked; the caller reads that descriptor and
// never re-opens the name.
//
// The rules are deliberately strict and stated in one place:
//   - the file must be inside one of the configured roots;
//   - no '..' component, not even one that cancels out;
//   - no symlink anywhere in the path (root included, after EvalSymlinks);
//   - the leaf must be a regular file, with exactly one link (st_nlink == 1):
//     another link could live anywhere, so it is refused rather than guessed;
//   - the file must be at most the caller's ceiling: MaxBytes for the MCP
//     attach, the blob store's limit for the daemon's operator path.
package attach

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MaxBytes is the largest attachment the MCP attach path accepts, as decoded
// bytes (base64 in attach_data). The daemon's operator path form is bounded by
// the blob store instead, because it streams rather than sitting in a JSON
// body.
const MaxBytes = 8 << 20

// ErrDenied is returned for every rule above. Callers turn it into
// ATTACH_DENIED without echoing the path: the path is caller input.
var ErrDenied = errors.New("attachment denied")

// ErrUnsupported is returned on a platform without openat/O_NOFOLLOW.
var ErrUnsupported = errors.New("attachment confinement is not supported on this platform")

// Root is a resolved attachment root. Path is absolute and has no symlink
// component: ResolveRoots calls EvalSymlinks once, at start-up. dir is the
// directory descriptor opened at that moment; every walk descends from it, so
// renaming the root or an ancestor after start-up cannot redirect a later
// attach.
type Root struct {
	Path string
	// given is the absolute, cleaned spelling the operator configured. On
	// macOS /var is a symlink to /private/var, so a caller's path may carry
	// the given prefix while Path is the resolved one; matching both keeps
	// the walk on the resolved tree without rejecting the OS's own alias.
	given string
	// dir is the open root descriptor. Nil means the root was closed.
	dir *os.File
}

// Close releases a root descriptor. A server keeps its roots for its lifetime;
// tests and short-lived tools call this.
func (r *Root) Close() { closeRoot(r) }

// ResolveRoots resolves every configured root and opens it once. A root that
// does not exist, is not a directory, is a symlink at open time, or cannot be
// resolved is an error: a typo must not silently disable attachments or point
// at something else.
func ResolveRoots(raw []string) ([]Root, error) {
	roots := make([]Root, 0, len(raw))
	ok := false
	defer func() {
		if !ok {
			for i := range roots {
				roots[i].Close()
			}
		}
	}()
	for i, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" {
			return nil, fmt.Errorf("attach root %d is empty", i+1)
		}
		abs, err := filepath.Abs(r)
		if err != nil {
			return nil, fmt.Errorf("attach root %d is not a usable path", i+1)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("attach root %d does not resolve: %v", i+1, err)
		}
		dir, err := openRoot(resolved)
		if err != nil {
			return nil, fmt.Errorf("attach root %d cannot be opened: %v", i+1, err)
		}
		roots = append(roots, Root{Path: resolved, given: filepath.Clean(abs), dir: dir})
	}
	ok = true
	return roots, nil
}

// SplitList splits the daemon's A2A_ATTACH_ROOT value. Both the platform list
// separator and a comma are accepted, because an environment file is not a
// shell and an operator should not have to remember which punctuation this
// build uses.
func SplitList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == os.PathListSeparator
	}) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Open returns an open descriptor for name, confined to one of roots. The
// returned file is the one that was checked; the caller must not re-open the
// name. There is no size limit here: the caller states its own with OpenMax
// (the MCP server: MaxBytes; the daemon's operator path: the blob store's).
func Open(roots []Root, name string) (*os.File, error) {
	return OpenMax(roots, name, 0)
}

// OpenMax is Open with a size ceiling. max <= 0 means no ceiling.
func OpenMax(roots []Root, name string, max int64) (*os.File, error) {
	if len(roots) == 0 {
		return nil, ErrDenied
	}
	if strings.TrimSpace(name) == "" {
		return nil, ErrDenied
	}
	// Reject a '..' component before filepath.Abs cleans it away. A path that
	// says '..' is refused even when it cancels out: the walk must be a
	// descent, not an arithmetic exercise.
	for _, part := range strings.FieldsFunc(filepath.ToSlash(name), func(r rune) bool { return r == '/' }) {
		if part == ".." {
			return nil, ErrDenied
		}
	}
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, ErrDenied
	}
	for _, root := range roots {
		rel, ok := relUnder(root.given, abs)
		if !ok {
			rel, ok = relUnder(root.Path, abs)
		}
		if !ok {
			continue
		}
		f, err := openConfined(root.dir, rel, max)
		if err == nil {
			return f, nil
		}
		if errors.Is(err, ErrUnsupported) {
			return nil, err
		}
		if !errors.Is(err, os.ErrNotExist) {
			// A path inside a configured root that is refused is a refusal,
			// not a reason to try another root: two roots must not turn one
			// bad path into a second chance.
			return nil, fmt.Errorf("%w: %v", ErrDenied, err)
		}
	}
	return nil, ErrDenied
}

// relUnder returns the path of abs below base, or false when abs is not below
// base. It is a lexical test only: the walk, not the string, enforces the
// boundary.
func relUnder(base, abs string) (string, bool) {
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

// ReadAll opens name under roots, reads at most MaxBytes and returns the bytes
// and the leaf name. The read is bounded before allocation, so an oversize
// file is refused rather than loaded.
func ReadAll(roots []Root, name string) ([]byte, string, error) {
	f, err := OpenMax(roots, name, MaxBytes)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if st.Size() > MaxBytes {
		return nil, "", fmt.Errorf("%w: file is larger than %d bytes", ErrDenied, MaxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if len(data) > MaxBytes {
		return nil, "", fmt.Errorf("%w: file is larger than %d bytes", ErrDenied, MaxBytes)
	}
	return data, filepath.Base(f.Name()), nil
}
