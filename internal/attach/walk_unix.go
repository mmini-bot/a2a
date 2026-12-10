//go:build unix

package attach

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// openRoot opens a root once, at start-up, and returns the directory
// descriptor the walk descends from. Holding the descriptor is the point: a
// later rename of the root, or of one of its ancestors, cannot redirect the
// walk, because no walk ever resolves the root's name again.
//
// The open walks from "/" one component at a time with O_NOFOLLOW, so it pins
// the object at the resolved path: EvalSymlinks resolved the spelling, and
// this walk refuses a symlink at any component instead of resolving it a
// second time.
func openRoot(path string) (*os.File, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("%w: root is not absolute", ErrDenied)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		if part == "." || part == ".." {
			unix.Close(fd)
			return nil, fmt.Errorf("%w: root has a relative component", ErrDenied)
		}
		nfd, oerr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if oerr != nil {
			return nil, oerr
		}
		fd = nfd
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: root is not a directory", ErrDenied)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openConfined walks rel below the already-open root with openat +
// O_NOFOLLOW and returns the leaf descriptor. Every intermediate component
// must be a real directory; the leaf must be a regular file with one link.
// The descriptor returned is the one that was checked, so there is no second
// open and no swap window. The root descriptor is duplicated for the walk and
// is never closed here: the root lives for the process.
//
// Residual: an intermediate directory renamed out of the root between two
// openat calls is still walked (its descriptor follows it). Preventing that
// needs a beneath-root lookup (Linux openat2 RESOLVE_BENEATH) with no macOS
// equivalent, and it needs write access inside the root, where the same file
// could be placed directly.
func openConfined(root *os.File, rel string, max int64) (*os.File, error) {
	parts := strings.Split(rel, "/")
	if len(parts) == 0 {
		return nil, ErrDenied
	}
	cur, err := unix.Dup(int(root.Fd()))
	if err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(uintptr(cur), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		unix.Close(cur)
		return nil, err
	}
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			unix.Close(cur)
			return nil, ErrDenied
		}
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NOCTTY
		if last {
			// A FIFO must not stall the walk: O_NONBLOCK makes open return
			// and the fstat below refuses it. It is ignored for regular files.
			flags |= unix.O_NONBLOCK
		} else {
			flags |= unix.O_DIRECTORY
		}
		fd, err := unix.Openat(cur, part, flags, 0)
		unix.Close(cur)
		if err != nil {
			return nil, err
		}
		if last {
			return checkedLeaf(fd, part, max)
		}
		cur = fd
	}
	return nil, ErrDenied
}

// checkedLeaf applies the inode rules the path walk cannot express: regular
// file, exactly one link, and the caller's size ceiling when it set one.
//
// A device is opened before this check because there is no portable way to
// fstat a name without opening it; O_NOCTTY keeps a tty from becoming the
// controlling terminal, and O_NONBLOCK keeps a FIFO from stalling. The
// residual (an open handler of a device under an operator-chosen root runs
// once) is accepted: creating a device node needs privilege the attachment
// writer does not have.
func checkedLeaf(fd int, name string, max int64) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: not a regular file", ErrDenied)
	}
	if st.Nlink != 1 {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: file has %d links", ErrDenied, st.Nlink)
	}
	if max > 0 && (st.Size < 0 || st.Size > max) {
		unix.Close(fd)
		return nil, fmt.Errorf("%w: file is larger than %d bytes", ErrDenied, max)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func closeRoot(r *Root) {
	if r.dir != nil {
		r.dir.Close()
		r.dir = nil
	}
}
