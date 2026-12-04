package service

// Asking the process what it is, instead of trusting the supervisor's word that
// something is running (batch twenty-two, item 4). A PID from systemd or
// launchd says a process exists; it does not say which binary, which data
// directory, or whether it is the node the operator asked about.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ProcInfo is what the running process says about itself.
type ProcInfo struct {
	Binary  string   `json:"binary,omitempty"`
	DataDir string   `json:"data_dir,omitempty"`
	Args    []string `json:"-"`
	// Err says the process could not be asked (another account's /proc entry,
	// a process that is already gone). A PID we cannot inspect is not a
	// process we can vouch for.
	Err string `json:"err,omitempty"`
}

func procDir(pid int) string { return "/proc/" + strconv.Itoa(pid) }

// inspectProcess reads the process's executable and command line.
func inspectProcess(pid int) ProcInfo {
	exe, err := os.Readlink(procDir(pid) + "/exe")
	if err != nil {
		// A process of another account with hidepid, or one that exited
		// between the supervisor's answer and this read.
		return ProcInfo{Err: "the process " + strconv.Itoa(pid) + " cannot be read (/proc/" + strconv.Itoa(pid) + "/exe: " + err.Error() + ")"}
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	b, err := os.ReadFile(procDir(pid) + "/cmdline")
	if err != nil {
		return ProcInfo{Binary: exe, Err: "the process " + strconv.Itoa(pid) + " has no readable command line: " + err.Error()}
	}
	args := splitNUL(b)
	return ProcInfo{Binary: exe, Args: args, DataDir: flagValue(args, "--data-dir")}
}

func splitNUL(b []byte) []string {
	raw := strings.Split(string(b), "\x00")
	out := raw[:0]
	for _, a := range raw {
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// userHZ is the kernel's USER_HZ: the unit /proc/<pid>/stat counts starttime
// in. It has been 100 on every Linux architecture for the life of the
// interface (getconf CLK_TCK says the same), and ps derives start times the
// same way.
const userHZ = 100

// ProcessStart is when the process with this pid started, as the kernel
// records it. A pid that looks the same but started at another time is another
// process: that comparison is what makes a recycled pid detectable.
func ProcessStart(pid int) (time.Time, error) {
	b, err := os.ReadFile(procDir(pid) + "/stat")
	if err != nil {
		if os.IsNotExist(err) {
			return time.Time{}, ErrNoSuchProcess
		}
		return time.Time{}, fmt.Errorf("the start time of pid %d cannot be read: %v", pid, err)
	}
	// The command name in field 2 is parenthesised and may itself contain
	// spaces and parentheses, so the fields are counted from the last ')'.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return time.Time{}, fmt.Errorf("pid %d: /proc/%d/stat is not in the documented format", pid, pid)
	}
	fields := strings.Fields(s[i+1:])
	// After ')' the fields begin at the process state (field 3 of the file), so
	// starttime (field 22) is at index 19.
	const starttimeIdx = 22 - 3
	if len(fields) <= starttimeIdx {
		return time.Time{}, fmt.Errorf("pid %d: /proc/%d/stat has %d fields, too few to hold the start time", pid, pid, len(fields))
	}
	ticks, err := strconv.ParseUint(fields[starttimeIdx], 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("pid %d: the start time %q does not parse: %v", pid, fields[starttimeIdx], err)
	}
	boot, err := bootTime()
	if err != nil {
		return time.Time{}, err
	}
	return boot.Add(time.Duration(ticks) * (time.Second / userHZ)).UTC(), nil
}

// bootTime is the wall clock at which the kernel booted (btime in /proc/stat):
// starttime counts from there, not from the epoch.
func bootTime() (time.Time, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, fmt.Errorf("the boot time cannot be read: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		secs, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("the boot time %q does not parse: %v", line, err)
		}
		return time.Unix(secs, 0).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("there is no btime line in /proc/stat, so process start times cannot be placed in time")
}
