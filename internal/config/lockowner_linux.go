//go:build linux

package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LockHolderPID reports the process holding the write flock on path by reading
// /proc/locks. It is a best-effort identity check for Linux: known is false
// when the kernel does not expose the exclusive holder for this file (another
// platform, an unsupported filesystem, or a lock type other than flock); use of
// a shared READ lock does not prove exclusive daemon ownership. Callers must
// not accept a runtime record whose lock ownership is unknown.
func LockHolderPID(path string) (pid int, known bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	wantDev := fmt.Sprintf("%02x:%02x:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino)
	raw, err := os.ReadFile("/proc/locks")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[1] != "FLOCK" || fields[3] != "WRITE" || fields[5] != wantDev {
			continue
		}
		p, err := strconv.Atoi(fields[4])
		if err != nil || p <= 0 {
			continue
		}
		return p, true
	}
	return 0, false
}
