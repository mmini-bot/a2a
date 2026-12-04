//go:build !windows

package daemon

import (
	"os"
	"syscall"
)

// ownerOf returns the uid and gid that own path. A platform that cannot tell
// says so, and the caller does nothing: guessing an owner is worse than leaving
// the files where they are.
func ownerOf(path string) (uid, gid int, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
