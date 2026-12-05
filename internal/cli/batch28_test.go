package cli

// Batch twenty-eight: the run record is written, not merely specified.
//
// Batch twenty-five settled what a record means (pid, process start time and an
// answering address, all three required) and what a reader does with a stale
// one. It never made the daemon write the file on a data directory that lacks
// run/: the daemon takes its lock in run/daemon.lock, so a start in such a
// directory died before it reached the writer, and the tests that watched for a
// record saw only its absence. These tests drive the daemon itself, with the
// directory shapes an operator actually has, and they read run/instance.json the
// way a reader does.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/service"
)

// lockedBuffer is a stderr sink a serving daemon can write to while the test
// reads it; a bare bytes.Buffer is a data race under -race.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// recordFields is run/instance.json as a reader sees it.
type recordFields map[string]any

// waitForDaemonRecord waits for a record naming pid, or fails with the reason
// the daemon stopped instead of blaming the wait.
func waitForDaemonRecord(t *testing.T, dir string, pid int, stopped <-chan struct{}) recordFields {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case <-stopped:
			t.Fatalf("the daemon exited before writing a run record (run/instance.json)")
		default:
		}
		b, err := os.ReadFile(filepath.Join(dir, "run", "instance.json"))
		if err == nil {
			var rec recordFields
			if err := json.Unmarshal(b, &rec); err != nil {
				t.Fatalf("run/instance.json is not a record: %v", err)
			}
			if int(rec["pid"].(float64)) == pid {
				return rec
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon wrote no run record naming pid %d in %s (run/instance.json: %v)", pid, dir, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A data directory restored from a backup, or one whose run/ was removed, has
// no run/. The daemon must create it and write its record there: an operator
// who restored a node is the person most in need of seeing that it is running.
func TestTheDaemonCreatesTheRunDirectoryAndWritesTheRecord(t *testing.T) {
	f := buildDoctorFixture(t)
	if err := os.RemoveAll(filepath.Join(f.dd, "run")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.dd, "run")); !os.IsNotExist(err) {
		t.Fatalf("run/ is still there: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var runErr error
	stopped := make(chan struct{})
	go func() { runErr = daemon.Run(ctx, f.dd, Version, io.Discard); close(stopped) }()

	rec := waitForDaemonRecord(t, f.dd, os.Getpid(), stopped)
	if want := f.dd; rec["data_dir"] != want {
		t.Fatalf("the record names data_dir %v, want %s", rec["data_dir"], want)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if rec["binary"] != exe {
		t.Fatalf("the record names binary %v, want %s", rec["binary"], exe)
	}
	if rec["api_addr"] == "" || rec["api_addr"] == nil {
		t.Fatalf("the record names no local API address: %v", rec)
	}
	started, err := time.Parse(time.RFC3339, str(rec["started"]))
	if err != nil {
		t.Fatalf("the record's process start time %v is not RFC 3339: %v", rec["started"], err)
	}
	actual, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if !started.Equal(actual.Truncate(time.Second)) {
		t.Fatalf("the record's start time %s is not this process's %s", rec["started"], actual.UTC().Format(time.RFC3339))
	}
	written, err := time.Parse(time.RFC3339, str(rec["written_at"]))
	if err != nil {
		t.Fatalf("the record's written_at %v is not RFC 3339: %v", rec["written_at"], err)
	}
	if d := time.Since(written); d < -time.Minute || d > time.Minute {
		t.Fatalf("the record says it was written %s away from now", d)
	}
	// The directory the record needs was created, not borrowed.
	if fi, err := os.Stat(filepath.Join(f.dd, "run")); err != nil || !fi.IsDir() {
		t.Fatalf("run/ was not created: %v", err)
	}

	cancel()
	<-stopped
	if runErr != nil {
		t.Fatalf("the daemon returned %v on a requested stop", runErr)
	}
	if _, err := os.Stat(filepath.Join(f.dd, "run", "instance.json")); !os.IsNotExist(err) {
		t.Fatalf("a clean stop left the record behind (%v)", err)
	}
}

// A record that cannot be written is not a reason to refuse to serve: the node
// still moves messages. It is a reason to say so, once, naming the path and the
// error - and doctor must report the record as unavailable rather than print a
// confident "no run record", which is what "nothing was written" and "nothing
// needed writing" look like from the outside.
func TestARecordThatCannotBeWrittenIsAWarningAndDoctorSaysUnavailable(t *testing.T) {
	f := buildDoctorFixture(t)
	// A directory at the record's path makes every atomic replace of it fail,
	// for root and for an ordinary account alike; a permission bit would not.
	blocked := filepath.Join(f.dd, "run", "instance.json")
	if err := os.MkdirAll(blocked, 0o700); err != nil {
		t.Fatal(err)
	}

	var stderr lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	var runErr error
	stopped := make(chan struct{})
	go func() { runErr = daemon.Run(ctx, f.dd, Version, &stderr); close(stopped) }()
	defer func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("the daemon did not stop")
			return
		}
		if runErr != nil {
			t.Errorf("the daemon returned %v on a requested stop", runErr)
		}
	}()

	// The daemon is serving when its address is written; the record's failure
	// must not stop that write, and must be said out loud. Wait for the
	// warning, which is logged once the run files are attempted.
	addrPath := filepath.Join(f.dd, "run", "api.addr")
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case <-stopped:
			t.Fatalf("a run record that cannot be written stopped the daemon (%v):\n%s", runErr, stderr.String())
		default:
		}
		if strings.Contains(stderr.String(), "run record could not be written") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon never warned about the unwritable record:\n%s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(addrPath); err != nil {
		t.Fatalf("the daemon is not serving: no run/api.addr (%v)", err)
	}

	// Not silent: exactly one warning, naming the path and the error.
	log := stderr.String()
	var warnings []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "run record") {
			warnings = append(warnings, line)
		}
	}
	if len(warnings) != 1 {
		t.Fatalf("want one warning about the run record, got %d:\n%s", len(warnings), log)
	}
	for _, want := range []string{"could not be written", blocked, "file exists"} {
		if !strings.Contains(warnings[0], want) && !(want == "file exists" && strings.Contains(warnings[0], "is a directory")) {
			t.Fatalf("the warning does not carry %q: %s", want, warnings[0])
		}
	}

	// And the fact is durable: a later doctor, in another process, still knows
	// the record is unavailable rather than absent.
	code, out, errs := cliRun(t, "doctor", "--json", "--data-dir", f.dd)
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json stdout is not one JSON document: %v\nstdout:\n%s\nstderr:\n%s", err, out, errs)
	}
	st, det, ok := statusOf(rep, "stale_run_record")
	if !ok {
		t.Fatalf("doctor has no stale_run_record check: %s", checkNames(rep))
	}
	if st != "unknown" {
		t.Fatalf("stale_run_record = %q (%s), want unknown for a record that could not be written", st, det)
	}
	for _, want := range []string{"unavailable", "run/instance.json", blocked} {
		if !strings.Contains(det, want) {
			t.Fatalf("the unavailable row does not carry %q: %q", want, det)
		}
	}
	if rep.Fail != 0 || code != ExitOK {
		t.Fatalf("an unwritable record failed the gate: %d failing check(s), exit %d\nchecks: %s",
			rep.Fail, code, checkNames(rep))
	}
}

// freeAPIAddr is a loopback address no other fixture is using. Every data
// directory used to be initialised with the default 127.0.0.1:7442, so a
// leftover daemon - or a second `go test` on the same host - made a fixture's
// daemon fail to bind, and the test then failed with "the daemon wrote no run
// record" about a daemon that never started (batch twenty-eight).
func freeAPIAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no free loopback port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
