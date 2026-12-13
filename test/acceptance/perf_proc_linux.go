//go:build linux

package acceptance

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// procSample is one reading of a daemon's CPU and memory use.
type procSample struct {
	CPUSeconds float64 // user + system, so the number is comparable across the run
	RSSKiB     int64
}

// sampleProc reads the CPU time and resident memory of one process from /proc.
//
// Linux only: the benchmark scenarios run on the acceptance host, and /proc is the
// only portable-enough way to get these without adding a dependency. On other
// platforms this returns an error and the report simply omits the columns, rather
// than printing zeros that look like measurements.
func sampleProc(pid int) (procSample, error) {
	var s procSample

	// /proc/<pid>/stat: fields after the comm field, so parse from the last ')' to
	// avoid the process name containing spaces. utime and stime are fields 14 and
	// 15 of the full list, which is index 11 and 12 after "(pid comm) state".
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return s, err
	}
	line := string(stat)
	i := strings.LastIndexByte(line, ')')
	if i < 0 || i+2 >= len(line) {
		return s, fmt.Errorf("unreadable stat line for pid %d", pid)
	}
	fields := strings.Fields(line[i+2:])
	if len(fields) < 13 {
		return s, fmt.Errorf("short stat line for pid %d", pid)
	}
	utime, err1 := strconv.ParseInt(fields[11], 10, 64)
	stime, err2 := strconv.ParseInt(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return s, fmt.Errorf("unparsable cpu fields for pid %d", pid)
	}
	// The kernel reports clock ticks; USER_HZ is 100 on every Linux ABI Go targets.
	s.CPUSeconds = float64(utime+stime) / 100.0

	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return s, err
	}
	for _, ln := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(ln, "VmRSS:") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				s.RSSKiB = kb
			}
		}
		break
	}
	return s, nil
}
