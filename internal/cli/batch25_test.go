package cli

// Batch twenty-five, from the operator's seat: a command must not claim a
// running instance it has not established, a stale record must be named, and
// the daemon's own start and stop must leave the record in step with the
// process.
//
// The fixtures here write the run files by hand, the way a daemon does, rather
// than through the daemon's own writer: these tests are about what a reader
// believes, and a fixture that used the reader's own code could not show that
// the reader was wrong.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
)

// runRecord is the shape of run/instance.json, read here as a reader would.
type runRecord struct {
	PID     int    `json:"pid"`
	Started string `json:"started"`
	DataDir string `json:"data_dir"`
	Binary  string `json:"binary,omitempty"`
	APIAddr string `json:"api_addr"`
}

// writeRunFiles leaves what a daemon leaves at startup: the record, and the
// two plain mirrors written beside it.
func writeRunFiles(t *testing.T, dir string, rec runRecord) {
	t.Helper()
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"instance.json": string(b),
		"data_dir":      rec.DataDir + "\n",
		"api.addr":      rec.APIAddr + "\n",
	} {
		if err := os.WriteFile(filepath.Join(run, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// readRunRecord reads the record, or says it is not there.
func readRunRecord(dir string) (runRecord, error) {
	var rec runRecord
	b, err := os.ReadFile(filepath.Join(dir, "run", "instance.json"))
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(b, &rec)
}

// gone reports whether the pid names no process any more.
func gone(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return true
	}
	return p.Signal(syscall.Signal(0)) != nil
}

// deadPid is the pid of a process that has finished.
func deadPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Run(); err != nil {
		t.Fatalf("the fixture process could not run: %v", err)
	}
	pid := cmd.Process.Pid
	if !gone(pid) {
		t.Fatalf("pid %d of a process that has exited still exists; this fixture cannot prove what it means to", pid)
	}
	return pid
}

// listening opens a loopback listener: the address answers, which is all the
// check asked for before this batch.
func listening(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// writeStaleRecord leaves what a SIGKILLed daemon leaves: a record naming a
// pid that is gone, and an address that answers because something else opened
// the port after the daemon died.
func writeStaleRecord(t *testing.T, dir string) (pid int, started string) {
	t.Helper()
	pid = deadPid(t)
	started = time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	writeRunFiles(t, dir, runRecord{PID: pid, Started: started, DataDir: dir,
		Binary: "/usr/local/bin/a2a", APIAddr: listening(t)})
	return pid, started
}

// A crashed daemon is not a running instance: the command falls back to the
// installed registration and the one line above it says which pid died, when
// it started and where it pointed.
func TestACommandDoesNotClaimACrashedDaemon(t *testing.T) {
	p := stageResolution(t)
	installed := filepath.Join(filepath.Dir(p.Prefix), "installed")
	if err := os.MkdirAll(installed, 0o700); err != nil {
		t.Fatal(err)
	}
	register(t, p, installed)
	pid, started := writeStaleRecord(t, installed)

	code, out, errs := cliRun(t, "status")
	if strings.Contains(errs, "using the running instance at") || strings.Contains(out, "using the running instance at") {
		t.Fatalf("a command claimed a running instance from a record whose process is gone:\nstdout:\n%s\nstderr:\n%s", out, errs)
	}
	for _, want := range []string{
		fmt.Sprintf("stale run record from pid %d", pid),
		started,
		installed,
		"no such process",
		"using the installed instance at " + installed,
	} {
		if !strings.Contains(errs, want) {
			t.Fatalf("stderr does not carry %q; an operator cannot tell a crash from health:\n%s", want, errs)
		}
	}
	if code == ExitOK {
		t.Fatalf("status against a crashed node succeeded (stderr %q)", errs)
	}
}

// With no registration either, the same record still does not become an
// answer: the command says there is no installed instance, and says why the
// record was not one.
func TestAStaleRecordAloneIsNoInstalledInstance(t *testing.T) {
	p := stageResolution(t)
	pid, started := writeStaleRecord(t, p.DefaultDataDir)

	code, out, errs := cliRun(t, "doctor")
	if code != ExitNoDaemon {
		t.Fatalf("doctor with only a stale record: exit %d, want %d (stdout %q stderr %q)", code, ExitNoDaemon, out, errs)
	}
	if !strings.Contains(out, "no installed instance found") {
		t.Fatalf("doctor did not say there is no installed instance:\nstdout:\n%s", out)
	}
	for _, want := range []string{fmt.Sprintf("stale run record from pid %d", pid), started, "no such process"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("stderr does not name the stale record %q:\n%s", want, errs)
		}
	}
}

// Doctor's own row for this: a warning that names the pid, the start time and
// the directory, and that never closes the deployment gate by itself. Run the
// way an operator runs it - no --data-dir - so the resolution warning and the
// report row are both on the screen.
func TestDoctorWarnsAboutAStaleRunRecord(t *testing.T) {
	p := stageResolution(t)
	f := buildDoctorFixture(t)
	writeStartRecord(t, f.dd, Version)
	register(t, p, f.dd)
	pid, started := writeStaleRecord(t, f.dd)

	code, out, errs := cliRun(t, "doctor", "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json stdout is not one JSON document: %v\nstdout:\n%s\nstderr:\n%s", err, out, errs)
	}
	st, det, ok := statusOf(rep, "stale_run_record")
	if !ok {
		t.Fatalf("doctor has no stale_run_record check; a crashed daemon is then an unexplained silence\nchecks: %s", checkNames(rep))
	}
	if st != "warn" {
		t.Fatalf("stale_run_record = %q (%s), want warn", st, det)
	}
	for _, want := range []string{fmt.Sprintf("pid %d", pid), started, f.dd, "no such process"} {
		if !strings.Contains(det, want) {
			t.Fatalf("the stale_run_record detail %q does not carry %q", det, want)
		}
	}
	if rep.Fail != 0 || code != ExitOK {
		t.Fatalf("a stale record failed the gate: %d failing check(s), exit %d (stderr %q)\nchecks: %s",
			rep.Fail, code, errs, checkNames(rep))
	}
	if !strings.Contains(errs, "stale run record") || !strings.Contains(errs, "using the installed instance at "+f.dd) {
		t.Fatalf("the resolution lines are not both on stderr:\n%s", errs)
	}
}

// A record whose process is here is a pass, and the row says whose process it
// is: the daemon is really running and the record is the one it wrote.
func TestDoctorPassesALiveRunRecord(t *testing.T) {
	stageResolution(t)
	f := buildDoctorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	rec := waitForRecord(t, f.dd, os.Getpid())

	code, out, errs := cliRun(t, "doctor", "--json", "--data-dir", f.dd)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the daemon returned %v on a requested stop", err)
	}
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json stdout is not one JSON document: %v\nstdout:\n%s\nstderr:\n%s", err, out, errs)
	}
	st, det, ok := statusOf(rep, "stale_run_record")
	if !ok || st != "pass" {
		t.Fatalf("stale_run_record = %q (%s), want pass for a record whose process is here\nchecks: %s",
			st, det, checkNames(rep))
	}
	if !strings.Contains(det, fmt.Sprintf("pid %d", rec.PID)) {
		t.Fatalf("the passing row does not name the process: %q", det)
	}
	if code != ExitOK {
		t.Fatalf("doctor: exit %d (checks: %s)", code, checkNames(rep))
	}
}

// The daemon's own start and stop: the record is written with its pid and
// process start time, a clean stop removes it, and the next start replaces an
// older record rather than trusting it.
func TestTheDaemonWritesAndRemovesTheRunRecord(t *testing.T) {
	f := buildDoctorFixture(t)
	run := func() (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
		return cancel, done
	}
	cancel, done := run()
	rec := waitForRecord(t, f.dd, os.Getpid())
	if rec.PID != os.Getpid() {
		t.Fatalf("the record names pid %d, want the daemon's own pid %d", rec.PID, os.Getpid())
	}
	if _, err := time.Parse(time.RFC3339, rec.Started); err != nil {
		t.Fatalf("the record's start time %q is not RFC 3339: %v", rec.Started, err)
	}
	if rec.DataDir != f.dd || rec.APIAddr == "" {
		t.Fatalf("the record = %+v, want the data directory and the local API address", rec)
	}
	first := rec.Started

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the daemon returned %v on a requested stop", err)
	}
	for _, name := range []string{"instance.json", "api.addr", "data_dir"} {
		if _, err := os.Stat(filepath.Join(f.dd, "run", name)); !os.IsNotExist(err) {
			t.Fatalf("run/%s survived a clean stop (%v); the next command would describe a daemon that is not there", name, err)
		}
	}

	// A record left by an earlier run is not kept: every start rewrites it.
	writeRunFiles(t, f.dd, runRecord{PID: 1, Started: "2000-01-01T00:00:00Z",
		DataDir: f.dd, APIAddr: "127.0.0.1:1"})
	cancel, done = run()
	rec = waitForRecord(t, f.dd, os.Getpid())
	if rec.PID != os.Getpid() || rec.Started != first {
		t.Fatalf("the restart kept the older record (%+v), want pid %d started %s", rec, os.Getpid(), first)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("the second run returned %v on a requested stop", err)
	}
}

// checkNames is the list of rows a report carries, for a failure message.
func checkNames(rep doctorReport) string {
	var names []string
	for _, c := range rep.Checks {
		names = append(names, c.Name+"="+c.Status)
	}
	b, _ := json.Marshal(names)
	return string(b)
}

// waitForRecord waits for the record naming this run's pid. A daemon that
// never writes one leaves a command without --data-dir nothing to check it
// against; a record left by an earlier run is not it.
func waitForRecord(t *testing.T, dir string, pid int) runRecord {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		rec, err := readRunRecord(dir)
		if err == nil && rec.PID == pid {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon wrote no run record naming pid %d in %s (run/instance.json: %v)", pid, dir, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
