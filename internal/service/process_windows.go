//go:build windows

package service

// Asking a Windows process what it is, and when it started.
//
// Batch twenty-five said a run record is evidence only while the run is alive,
// and checked three facts: the pid exists, it is the same process (its start
// time), and something answers on its address. On Windows it answered "not
// readable" and fell back to the static registration, because the platform was
// named in the contract and not built. It is readable: GetProcessTimes returns
// a process's creation time, and the same three-fact check works here. Leaving
// it unimplemented now that a Windows node is a service would report every
// running node as a stale record it could not check.
//
// The command line is deliberately not read. It lives in the target process's
// PEB, and reading it needs ReadProcessMemory against another process; every
// caller that needs the arguments on Windows uses the command line the SCM
// holds (QueryState.ImagePath), which is what the service was started with and
// what this package already compares against.

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// ProcInfo is what one process says it is. Args is empty on Windows, for the
// reason above.
type ProcInfo struct {
	Binary  string   `json:"binary,omitempty"`
	DataDir string   `json:"data_dir,omitempty"`
	Args    []string `json:"-"`
	Err     string   `json:"err,omitempty"`
}

func inspectProcess(pid int) ProcInfo {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ProcInfo{Err: fmt.Sprintf("pid %d cannot be opened to be asked what it is: %v", pid, err)}
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ProcInfo{Err: fmt.Sprintf("pid %d's executable cannot be read: %v", pid, err)}
	}
	return ProcInfo{Binary: windows.UTF16ToString(buf[:n])}
}

// ProcessStart is the process's creation time, which is what tells a recycled
// pid from the process a record names. Windows answers in 100 ns intervals
// since 1601; x/sys converts that to the Unix epoch.
func ProcessStart(pid int) (time.Time, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return time.Time{}, fmt.Errorf("%w: pid %d", ErrNoSuchProcess, pid)
		}
		return time.Time{}, fmt.Errorf("open pid %d to read its start time: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return time.Time{}, fmt.Errorf("read the start time of pid %d: %w", pid, err)
	}
	return time.Unix(0, creation.Nanoseconds()).UTC(), nil
}
