//go:build unix

package attach

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openConfined walks rel below root with openat + O_NOFOLLOW and returns the
// leaf descriptor. Every intermediate component must be a real directory; the
// leaf must be a regular file with one link. The descriptor returned is the
// one that was checked, so there is no second open and no swap window.
func openConfined(root, rel string, max int64) (*os.File, error) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) == 0 {
		unix.Close(rootFD)
		return nil, ErrDenied
	}
	cur := rootFD
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			unix.Close(cur)
			return nil, ErrDenied
		}
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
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
