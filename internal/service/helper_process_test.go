package service

// Batch twenty-three. A test that needs a running process to inspect cannot
// start one through a shell: a shell asked to run one command is free to
// replace itself with that command, and the argv the fixture supplied is gone
// by the time the process is inspected. `ps` on darwin shows the replacement
// (`sleep 30`, no --data-dir) while GNU dash, this host's /bin/sh, keeps the
// original shell invocation - which is how a fixture that was a lie about
// darwin passed here for a batch.
//
// startHelperProcess is therefore the only way a test in this package starts a
// process it means to inspect, and requireHelperArgv asserts that the process
// is still carrying the argv the fixture gave it. The next copy-pasted `sh -c`
// fixture fails in the helper, with a message that names the trap, instead of
// quietly certifying one operating system and lying about the other.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// helperDataDirFlag is the flag inspectProcess is asked to recover.
const helperDataDirFlag = "--data-dir"

// helperProcess is a real, running process with a known command line.
type helperProcess struct {
	cmd  *exec.Cmd
	Path string   // the program the fixture started: argv[1] of the interpreter
	Argv []string // the arguments the process must still be carrying
}

// startHelperProcess starts a program whose own command line carries
// "daemon --data-dir <dir>" after it has been started, and which leaves the
// record a real daemon leaves at startup: run/data_dir, the directory it is
// using. That record is the process's own word about itself (batch
// twenty-four, item A), so a reader does not have to reconstruct the data
// directory out of the process table - which darwin's truncated ps does not
// always allow.
//
// The program is a script with a shebang, so the kernel starts the interpreter
// with [interpreter, script, args...] and the interpreter is the process that
// is inspected. Its body is a loop and never a single final command: a script
// whose last statement is simple can be exec'd away by the shell (bash, which
// is what /bin/sh is on macOS, does exactly that), and then the process that
// remains is `sleep`, whose command line says nothing about the data
// directory. The loop also means a killed shell leaves at most one second of
// sleep behind.
func startHelperProcess(t *testing.T, dir string) *helperProcess {
	t.Helper()
	path := filepath.Join(t.TempDir(), "helper-a2a-daemon.sh")
	// $3 is the data directory the fixture passes after "daemon --data-dir".
	// It is named by position on purpose: the script must not shift, because a
	// shell that rewrites its argv would defeat the guard below.
	const script = "#!/bin/sh\n" +
		"# A loop, so the shell cannot replace itself with a single last command.\n" +
		"mkdir -p \"$3/run\" 2>/dev/null\n" +
		"printf '%s\\n' \"$3\" > \"$3/run/data_dir\"\n" +
		"while :; do sleep 1; done\n"
	// This build must be able to ask a process what it is; where it cannot,
	// the fixture is not what the test is missing. Windows can inspect a
	// process (process_windows.go, with its own test), but this fixture is a
	// POSIX shell script and cannot be started there - it is the fixture that
	// does not run, not the reader that is missing.
	if runtime.GOOS == "windows" {
		t.Skip("the helper fixture is a POSIX shell script; Windows process inspection has its own test")
	}
	if proc := inspectProcess(os.Getpid()); strings.Contains(proc.Err, "not implemented on this OS") {
		t.Skipf("this build cannot inspect a process: %s", proc.Err)
	}
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("the helper program cannot be written: %v", err)
	}
	h := &helperProcess{Path: path, Argv: []string{"daemon", helperDataDirFlag, dir}}
	h.cmd = exec.Command(path, h.Argv...)
	if err := h.cmd.Start(); err != nil {
		// Not a skip: a fixture that cannot run is a batch that proves nothing,
		// and a green skip is how this class of failure got in.
		t.Fatalf("the helper program %s cannot be started: %v", path, err)
	}
	// Wait until the script has finished its one write (data_dir). Otherwise the
	// test can kill the shell before the write lands, and the write can race with
	// t.TempDir's RemoveAll cleanup ("directory not empty").
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "run", "data_dir")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = h.cmd.Process.Kill()
			_ = h.cmd.Wait()
			t.Fatalf("helper did not write %s/run/data_dir within 5s", dir)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		if h.cmd.Process != nil {
			_ = h.cmd.Process.Kill()
			_ = h.cmd.Wait()
		}
	})
	return h
}

// pid is the process a test inspects.
func (h *helperProcess) pid() int { return h.cmd.Process.Pid }

// inspect waits for the child's command line to be readable - it is briefly
// empty while the child execs - and returns what the process says about itself.
func (h *helperProcess) inspect(t *testing.T) ProcInfo {
	t.Helper()
	proc := inspectProcess(h.pid())
	deadline := time.Now().Add(5 * time.Second)
	for (proc.Err != "" || proc.DataDir == "") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		proc = inspectProcess(h.pid())
	}
	return proc
}

// requireHelperArgv is the guard: the process must report the program the
// fixture started and the arguments it was started with. If the shell replaced
// itself with its last command, this fails here, naming the trap, rather than
// letting the caller's assertions decide something about a process it is not
// looking at.
func requireHelperArgv(t *testing.T, h *helperProcess) ProcInfo {
	t.Helper()
	proc := h.inspect(t)
	if proc.Err != "" {
		t.Fatalf("the fixture process %d cannot be inspected: %s", h.pid(), proc.Err)
	}
	if len(proc.Args) < 2 || proc.Args[1] != h.Path {
		t.Fatalf("the fixture process reports argv %q; argv[1] should be the program that was started (%s). "+
			"A shell that execs its last command replaces the fixture's argv with the command's own - "+
			"start the program itself, never through `sh -c`", proc.Args, h.Path)
	}
	if got, want := strings.Join(proc.Args[2:], " "), strings.Join(h.Argv, " "); !strings.Contains(got, want) {
		t.Fatalf("the fixture process reports the arguments %q; the fixture started it with %q", got, want)
	}
	if !sameFile(proc.Binary, proc.Args[0]) || proc.Binary == "" {
		t.Fatalf("the fixture process reports binary %q and argv[0] %q; they should be the same program",
			proc.Binary, proc.Args[0])
	}
	return proc
}

// recordedDataDir waits for the record the fixture's program wrote and returns
// it. It is the same file a real daemon writes at startup, read by the same
// function resolution reads it with (RecordedDataDir).
func (h *helperProcess) recordedDataDir(t *testing.T, dir string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if rec, ok := RecordedDataDir(dir); ok {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fixture process never recorded its data directory in %s/run/data_dir", dir)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// requireHelperProcess is the shape a test that compares a unit with the
// process it starts should use: the binary comes from the process table (it
// lives nowhere else), the data directory from the process's own record. It
// keeps the argv guard, so a `sh -c` fixture still fails here by name.
func requireHelperProcess(t *testing.T, h *helperProcess, dir string) ProcInfo {
	t.Helper()
	proc := requireHelperArgv(t, h)
	rec := h.recordedDataDir(t, dir)
	if filepath.Clean(rec) != filepath.Clean(dir) {
		t.Fatalf("the fixture process recorded data directory %q, want %q", rec, dir)
	}
	proc.DataDir = rec
	return proc
}

// The guard, as a test: a fixture process keeps its own argv, and the probe
// that reads it recovers exactly what was started. Every other test in this
// package that needs a running process goes through startHelperProcess and
// requireHelperArgv, so this is the only shape there is.
func TestHelperProcessKeepsItsOwnArgv(t *testing.T) {
	dir := t.TempDir()
	h := startHelperProcess(t, dir)
	proc := requireHelperProcess(t, h, dir)
	if base := filepath.Base(proc.Args[0]); !strings.Contains(base, "sh") {
		t.Fatalf("the fixture process is running %q; the fixture starts a script, so the process should be its interpreter",
			proc.Args[0])
	}
	if proc.Binary == "" || proc.DataDir != dir {
		t.Fatalf("inspectProcess = %+v, want the helper's binary and data directory %q", proc, dir)
	}
}
