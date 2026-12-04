package service

// The macOS half of "ask the process what it is": ps names the executable and
// prints its arguments, which is the same evidence /proc gives on Linux.

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ProcInfo is what the running process says about itself.
type ProcInfo struct {
	Binary  string   `json:"binary,omitempty"`
	DataDir string   `json:"data_dir,omitempty"`
	Args    []string `json:"-"`
	Err     string   `json:"err,omitempty"`
}

func inspectProcess(pid int) ProcInfo {
	p := strconv.Itoa(pid)
	bin, err := exec.Command("ps", "-o", "comm=", "-p", p).Output()
	if err != nil {
		return ProcInfo{Err: "the process " + p + " cannot be asked what it is running (ps: " + err.Error() + ")"}
	}
	out, err := exec.Command("ps", "-o", "args=", "-p", p).Output()
	if err != nil {
		return ProcInfo{Binary: strings.TrimSpace(string(bin)), Err: "the process " + p + " has no readable command line: " + err.Error()}
	}
	args := strings.Fields(strings.TrimSpace(string(out)))
	return ProcInfo{Binary: strings.TrimSpace(string(bin)), Args: args, DataDir: flagValue(args, "--data-dir")}
}

// ProcessStart is when the process with this pid started, read from ps. It is
// the macOS counterpart of the Linux starttime comparison: a pid that looks
// the same but started at another time is another process, and a recycled pid
// must not be taken for the daemon a record names.
//
// ps prints lstart in the machine's local time zone; the record carries UTC,
// so the value is converted here. LC_ALL=C keeps the day and month names in
// the one form the layout below parses.
func ProcessStart(pid int) (time.Time, error) {
	p := strconv.Itoa(pid)
	cmd := exec.Command("ps", "-o", "lstart=", "-p", p)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		// ps exits non-zero when no such process exists; an empty stderr is
		// how it says that, and it is the only reading that is evidence.
		if ee, ok := err.(*exec.ExitError); ok && strings.TrimSpace(string(ee.Stderr)) == "" {
			return time.Time{}, ErrNoSuchProcess
		}
		return time.Time{}, fmt.Errorf("the start time of pid %d cannot be read (ps: %v)", pid, err)
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return time.Time{}, ErrNoSuchProcess
	}
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", s, time.Local)
	if err != nil {
		return time.Time{}, fmt.Errorf("the start time %q of pid %d does not parse: %v", s, pid, err)
	}
	return t.UTC(), nil
}
