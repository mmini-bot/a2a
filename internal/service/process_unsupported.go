//go:build !linux && !darwin && !windows

package service

// No process inspection on a platform this build has no adapter for: Windows
// has its own (process_windows.go), and Linux and macOS theirs. This file is
// what remains, and it must not guess.

import (
	"fmt"
	"time"
)

type ProcInfo struct {
	Binary  string   `json:"binary,omitempty"`
	DataDir string   `json:"data_dir,omitempty"`
	Args    []string `json:"-"`
	Err     string   `json:"err,omitempty"`
}

func inspectProcess(pid int) ProcInfo {
	return ProcInfo{Err: "process inspection is not implemented on this OS by this build"}
}

// ProcessStart cannot be answered here, so a run record written on this
// platform is never evidence of a live daemon: the pid and the start time
// cannot be checked, and a record checked by one fact out of three is exactly
// what batch twenty-five is about. A command therefore falls back to the
// static registration instead of claiming a running instance it cannot see.
func ProcessStart(pid int) (time.Time, error) {
	return time.Time{}, fmt.Errorf("the start time of pid %d cannot be read on this OS by this build, so a run record is not evidence of a live daemon here", pid)
}
