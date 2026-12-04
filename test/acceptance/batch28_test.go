package acceptance

// Batch twenty-eight: the run record is written by a real daemon, and it
// survives exactly what it is for - a hard kill - and nothing else.
//
// Batch twenty-five defined what a record means and taught doctor to warn
// about one whose process is gone; the daemon that was supposed to write it
// never did on a data directory that had no run/, because it died taking the
// lock there first. This test drives the built binary through the whole
// lifetime an operator sees: start, SIGKILL, doctor, restart, clean stop, and
// a start in a directory whose run/ does not exist.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// runRecordFile is run/instance.json as this test reads it.
type runRecordFile struct {
	PID     int    `json:"pid"`
	Started string `json:"started"`
	DataDir string `json:"data_dir"`
	Binary  string `json:"binary"`
	APIAddr string `json:"api_addr"`
	Written string `json:"written_at"`
}

func readRunRecordFile(t *testing.T, dir string) runRecordFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "run", "instance.json"))
	if err != nil {
		t.Fatalf("no run record in %s: %v", dir, err)
	}
	var rec runRecordFile
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("run/instance.json is not a record: %v", err)
	}
	return rec
}

// waitRunRecordFile waits for a record naming pid. A record left by an earlier
// run does not count.
func waitRunRecordFile(t *testing.T, dir string, pid int) runRecordFile {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if rec, err := readRunRecordFileNoFail(dir); err == nil && rec.PID == pid {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon (pid %d) wrote no run record in %s", pid, dir)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func readRunRecordFileNoFail(dir string) (runRecordFile, error) {
	var rec runRecordFile
	b, err := os.ReadFile(filepath.Join(dir, "run", "instance.json"))
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(b, &rec)
}

// checkRow is one doctor row, for the two statuses this test reads.
type checkRow struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type checkReport struct {
	Checks []checkRow `json:"checks"`
	Fail   int        `json:"fail"`
}

func staleRow(t *testing.T, out string) checkRow {
	t.Helper()
	var rep checkReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json is not one document: %v\n%s", err, out)
	}
	for _, c := range rep.Checks {
		if c.Name == "stale_run_record" {
			return c
		}
	}
	t.Fatalf("doctor has no stale_run_record row:\n%s", out)
	return checkRow{}
}

// stopGracefully sends SIGTERM and waits for the process, the way an operator
// stops a unit; it leaves the Host ready for another StartDaemon.
func stopGracefully(t *testing.T, h *Host) {
	t.Helper()
	if h.cmd == nil {
		return
	}
	if err := h.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("%s: SIGTERM: %v", h.Name, err)
	}
	select {
	case <-h.done:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the daemon did not stop on SIGTERM:\n%s", h.Name, h.LogTail(30))
	}
	if h.logFile != nil {
		h.logFile.Close()
		h.logFile = nil
	}
	h.cmd = nil
	h.done = nil
}

func TestRunRecordLifetime(t *testing.T) {
	b := NewLocalBench(t, PairOptions{})
	a := b.A

	// (1) A running daemon leaves a record naming itself, its directory, the
	// binary in use and when the record was written.
	rec := waitRunRecordFile(t, a.Dir, a.cmd.Process.Pid)
	if rec.DataDir != a.Dir {
		t.Fatalf("the record names data_dir %q, want %q", rec.DataDir, a.Dir)
	}
	if rec.Binary != binPath {
		t.Fatalf("the record names binary %q, want the binary in use %q", rec.Binary, binPath)
	}
	for name, v := range map[string]string{"started": rec.Started, "written_at": rec.Written} {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			t.Fatalf("the record's %s %q is not RFC 3339: %v", name, v, err)
		}
	}
	if rec.APIAddr == "" {
		t.Fatal("the record names no local API address")
	}
	if row := staleRow(t, doctorJSON(t, a.Dir)); row.Status != "pass" {
		t.Fatalf("doctor on a live record: %s (%s)", row.Status, row.Detail)
	}

	// (2) SIGKILL leaves the record behind - that is the whole point - and
	// doctor names the pid that died.
	killed := a.cmd.Process.Pid
	a.KillDaemon()
	for _, name := range []string{"instance.json", "api.addr", "data_dir"} {
		if _, err := os.Stat(filepath.Join(a.Dir, "run", name)); err != nil {
			t.Fatalf("run/%s did not survive SIGKILL: %v", name, err)
		}
	}
	row := staleRow(t, doctorJSON(t, a.Dir))
	if row.Status != "warn" {
		t.Fatalf("doctor on a killed daemon: stale_run_record = %s (%s), want warn", row.Status, row.Detail)
	}
	for _, want := range []string{"stale run record", "pid " + strconv.Itoa(killed), "no such process"} {
		if !strings.Contains(row.Detail, want) {
			t.Fatalf("the stale row does not carry %q: %s", want, row.Detail)
		}
	}

	// (3) A restart replaces the record; the new pid is the one reported.
	a.StartDaemon()
	restarted := waitRunRecordFile(t, a.Dir, a.cmd.Process.Pid)
	if restarted.PID == killed {
		t.Fatalf("the restarted daemon has the killed pid %d, so this step proves nothing", killed)
	}
	if row := staleRow(t, doctorJSON(t, a.Dir)); row.Status != "pass" || !strings.Contains(row.Detail, "pid "+strconv.Itoa(restarted.PID)) {
		t.Fatalf("doctor after the restart: %s (%s), want a pass naming pid %d", row.Status, row.Detail, restarted.PID)
	}

	// (4) A graceful stop removes the record, so its absence means a clean
	// stop rather than a crash.
	stopGracefully(t, a)
	for _, name := range []string{"instance.json", "api.addr", "data_dir"} {
		if _, err := os.Stat(filepath.Join(a.Dir, "run", name)); !os.IsNotExist(err) {
			t.Fatalf("run/%s survived a clean stop (%v)", name, err)
		}
	}

	// (5) A data directory with no run/ at all - a restore, or a run/ an
	// operator removed - still starts and still leaves a record.
	if err := os.RemoveAll(filepath.Join(a.Dir, "run")); err != nil {
		t.Fatal(err)
	}
	a.StartDaemon()
	created := waitRunRecordFile(t, a.Dir, a.cmd.Process.Pid)
	if fi, err := os.Stat(filepath.Join(a.Dir, "run")); err != nil || !fi.IsDir() {
		t.Fatalf("the daemon did not create run/: %v", err)
	}
	if created.DataDir != a.Dir || created.Binary != binPath {
		t.Fatalf("the record written into the recreated run/ = %+v", created)
	}
}

func doctorJSON(t *testing.T, dir string) string {
	t.Helper()
	out, errs, code := (&Host{t: t, Name: "doctor", Dir: dir}).Run("doctor", "--json", "--data-dir", dir)
	if code != 0 {
		t.Fatalf("doctor: exit %d: %s", code, errs)
	}
	return out
}
