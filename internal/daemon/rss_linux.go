//go:build linux

package daemon

import "syscall"

// maxRSSBytes is this process's peak resident set size (Linux reports KiB).
func maxRSSBytes() int64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return -1
	}
	return ru.Maxrss * 1024
}
