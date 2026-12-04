package service

// Batch twenty-five: stale evidence is not evidence.
//
// Batch twenty-four let a record left by a daemon answer "which node did you
// mean", requiring only that something accept a connection on the address
// beside it. A record survives SIGKILL, a power cut and a panic, so the command
// then claimed a running instance in a directory with no daemon in it. These
// tests hold the record to all three facts: the pid exists, that pid is the
// process the record names, and the address answers.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// answersOn opens a loopback listener and returns its address. It stands for
// "something is listening there", which is all the old check asked; the record
// must still be checked against its process.
func answersOn(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// deadPid is the pid of a process that has finished. The check after Run is
// what keeps the fixture honest: if the number was reused before this test saw
// it, the test fails instead of quietly proving nothing.
func deadPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Run(); err != nil {
		t.Fatalf("the fixture process could not run: %v", err)
	}
	pid := cmd.Process.Pid
	if _, err := ProcessStart(pid); !errors.Is(err, ErrNoSuchProcess) {
		t.Fatalf("pid %d of a process that has exited still exists (%v); this fixture cannot prove what it means to", pid, err)
	}
	return pid
}

// longLivedPid is a process that was already running when the record was
// written: pid 1 when this build may read it, this test process otherwise. It
// stands in for the long-lived process whose pid a daemon's record names after
// the daemon itself has gone.
func longLivedPid(t *testing.T) int {
	t.Helper()
	for _, pid := range []int{1, os.Getpid()} {
		if _, err := ProcessStart(pid); err == nil {
			return pid
		}
	}
	t.Fatalf("no long-lived process's start time can be read, so the recycled-pid case cannot be staged")
	return 0
}

// The record names a process that is gone: it is not live, even with something
// answering on its address, and the warning names the pid, the start time and
// the directory.
func TestARecordWhoseProcessWasKilledIsNotLive(t *testing.T) {
	dir := t.TempDir()
	addr := answersOn(t)
	h := startHelperProcess(t, dir)
	start, err := ProcessStart(h.pid())
	if err != nil {
		t.Fatalf("the fixture process's start time cannot be read: %v", err)
	}
	rec := RunRecord{PID: h.pid(), Started: start.UTC().Format(time.RFC3339), DataDir: dir,
		Binary: h.Path, APIAddr: addr}
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if st := InspectRun(dir); !st.Live {
		t.Fatalf("fixture: a record naming a running process that answers on its address was not live: %s", st.Why)
	}

	// SIGKILL: no exit path of the process can remove anything, which is how a
	// record outlives the run it describes.
	if err := h.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = h.cmd.Wait()

	st := InspectRun(dir)
	if st.Live {
		t.Fatal("a record whose process was killed was reported as a running instance")
	}
	for _, want := range []string{"stale run record", fmt.Sprintf("pid %d", h.pid()),
		start.UTC().Format(time.RFC3339), dir, "no such process"} {
		if !strings.Contains(st.Warning(), want) {
			t.Fatalf("the warning %q does not carry %q; an operator has to be able to tell a crash from health", st.Warning(), want)
		}
	}
	// The record is left on disk: the failed check is the operator's evidence,
	// and nothing on a read path deletes it.
	if _, err := os.Stat(RunRecordPath(dir)); err != nil {
		t.Fatalf("the stale record was removed without being reported: %v", err)
	}
}

// The pid exists, the address answers, and it is still not the process the
// record names: a recycled pid must not pass.
func TestARecycledPidIsNotTheProcessTheRecordNames(t *testing.T) {
	dir := t.TempDir()
	addr := answersOn(t)
	pid := longLivedPid(t)
	actual, err := ProcessStart(pid)
	if err != nil {
		t.Fatalf("fixture: the start time of pid %d cannot be read: %v", pid, err)
	}
	wrong := actual.Add(-72 * time.Hour).UTC().Truncate(time.Second)
	if err := WriteRunRecord(dir, RunRecord{PID: pid, Started: wrong.Format(time.RFC3339),
		DataDir: dir, APIAddr: addr}); err != nil {
		t.Fatal(err)
	}

	st := InspectRun(dir)
	if st.Live {
		t.Fatalf("pid %d started at %s was taken for a process that started at %s",
			pid, actual.UTC().Format(time.RFC3339), wrong.Format(time.RFC3339))
	}
	w := st.Warning()
	for _, want := range []string{fmt.Sprintf("pid %d", pid), wrong.Format(time.RFC3339),
		actual.UTC().Format(time.RFC3339), "reused", dir} {
		if !strings.Contains(w, want) {
			t.Fatalf("the warning %q does not carry %q; it has to say why the pid is not the one named", w, want)
		}
	}
}

// The plain directory mirror an earlier build wrote carries no identity, so it
// cannot be evidence of a live daemon however many ports answer.
func TestARecordWithNoProcessIdentityIsNotLive(t *testing.T) {
	dir := t.TempDir()
	addr := answersOn(t)
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"data_dir": dir + "\n", "api.addr": addr + "\n"} {
		if err := os.WriteFile(filepath.Join(run, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st := InspectRun(dir)
	if st.Live {
		t.Fatal("a record with no pid and no start time was reported as a running instance")
	}
	if w := st.Warning(); !strings.Contains(w, "no process identity") || !strings.Contains(w, dir) {
		t.Fatalf("the warning %q does not say what the record is missing or where it is", w)
	}
}

// Resolution falls back to the installed registration and prints the stale
// record first: the answer is the installed instance, and the reason it is not
// the daemon's is on the same screen.
func TestAStaleRecordFallsBackToTheInstalledInstance(t *testing.T) {
	p, root := stagedInstance(t)
	unitPath, err := p.UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(root, "installed")
	if err := os.MkdirAll(installed, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUnit(t, unitPath, "[Service]\nExecStart=/usr/local/bin/a2a daemon --data-dir "+installed+"\n")
	if err := WriteRecord(p, unitPath, installed, time.Now()); err != nil {
		t.Fatal(err)
	}
	// The daemon in the installed directory crashed: its record is still
	// there, its pid is gone, and something else answers on the port.
	start := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	if err := WriteRunRecord(installed, RunRecord{PID: deadPid(t), Started: start.Format(time.RFC3339),
		DataDir: installed, APIAddr: answersOn(t)}); err != nil {
		t.Fatal(err)
	}

	inst := Resolve(p)
	if inst.Source != SourceInstalled || inst.Dir != installed {
		t.Fatalf("resolved %q at %q, want the installed instance at %q", inst.Source, inst.Dir, installed)
	}
	if len(inst.Warnings) != 1 {
		t.Fatalf("got %d warning(s) %q; want the one stale record named", len(inst.Warnings), inst.Warnings)
	}
	for _, want := range []string{"stale run record", start.Format(time.RFC3339), installed, "no such process"} {
		if !strings.Contains(inst.Warnings[0], want) {
			t.Fatalf("the warning %q does not carry %q", inst.Warnings[0], want)
		}
	}
	if strings.Contains(inst.Note, "running instance") {
		t.Fatalf("the answer still claims a running instance: %q", inst.Note)
	}
}

// A live record still wins over the installed registration, and it wins only
// because all three facts hold.
func TestALiveRecordStillWinsWhenAllThreeFactsHold(t *testing.T) {
	p, _ := stagedInstance(t)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	writeLiveDaemon(t, p.DefaultDataDir)
	inst := Resolve(p)
	if inst.Source != SourceLive || inst.Dir != p.DefaultDataDir {
		t.Fatalf("resolved %q at %q, want the live instance at %q", inst.Source, inst.Dir, p.DefaultDataDir)
	}
	if len(inst.Warnings) != 0 {
		t.Fatalf("a live record produced warnings: %q", inst.Warnings)
	}
}
