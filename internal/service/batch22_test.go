package service

// Batch twenty-two, items 4 to 8: the service layer must report what it
// checked, and refuse to certify a daemon it did not look at.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// A status that only knows a PID cannot tell the node's daemon from some other
// process the supervisor started. The process's own binary and data directory
// decide, and a mismatch is never healthy.
func TestStatusRefusesAProcessThatIsNotTheUnit(t *testing.T) {
	c := (&Plan{OS: "linux", Home: "/home/tester", UID: 501}).unitCandidates()
	f := Facts{
		Units: []Unit{{
			Path: c[0].Path, Kind: c[0].Kind, Installed: true, Loaded: true, PID: 4242,
			Proc:     &ProcInfo{Binary: "/usr/local/bin/a2a-old", DataDir: "/var/lib/a2a-old"},
			Mismatch: "the unit starts /usr/local/bin/a2a and pid 4242 is running /usr/local/bin/a2a-old",
		}},
		Reach: Reach{Any: true, Peer: "lin-01", EvidenceAgeS: 3, Peers: 1},
	}
	st, err := StatusOf(Plan{OS: "linux", DataDir: "/var/lib/a2a", Home: "/home/tester", UID: 501, Facts: &f})
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("a process that is not the one the unit starts was reported healthy")
	}
	if st.Binary != "/usr/local/bin/a2a-old" || st.DataDir != "/var/lib/a2a-old" {
		t.Fatalf("status names binary %q data dir %q, want what the process runs", st.Binary, st.DataDir)
	}
	if !strings.Contains(st.Problem(), "a2a-old") || !strings.Contains(st.Problem(), "4242") {
		t.Fatalf("problem = %q; want it to name the process and the binary", st.Problem())
	}
}

// processProblem is the comparison itself, against a real process: a helper
// program is started with a `daemon --data-dir` command line, and the unit
// either agrees with it or does not. The process is started by
// startHelperProcess, which asserts that the process still carries that
// command line: batch twenty-two's fixture asked `sh -c "sleep 30"` to run it,
// which is a lie about darwin - there the shell execs the sleep and the process
// that remains says `sleep 30` with no --data-dir (batch twenty-three).
//
// The data directory is read from the record the fixture writes (run/data_dir,
// the same record a real daemon leaves), not reconstructed from the process
// table: what the daemon says about itself is evidence, an argument list read
// back from ps is a guess (batch twenty-four).
func TestProcessProblemComparesTheUnitWithWhatRuns(t *testing.T) {
	dir := t.TempDir()
	h := startHelperProcess(t, dir)
	proc := requireHelperProcess(t, h, dir)

	p := Plan{OS: "linux", DataDir: dir}
	good := filepath.Join(dir, "good.service")
	writeUnit(t, good, "[Service]\nExecStart="+systemdArg(proc.Binary)+" daemon --data-dir "+systemdArg(dir)+"\n")
	u := Unit{Path: good, Installed: true, Loaded: true, PID: h.pid()}
	if prob := p.processProblem(u, proc); prob != "" {
		t.Fatalf("a unit that names exactly what runs was reported as a mismatch: %s", prob)
	}

	bad := filepath.Join(dir, "bad.service")
	writeUnit(t, bad, "[Service]\nExecStart=/bin/false daemon --data-dir "+systemdArg(dir)+"\n")
	u.Path = bad
	prob := p.processProblem(u, proc)
	if !strings.Contains(prob, "/bin/false") || !strings.Contains(prob, proc.Binary) {
		t.Fatalf("the mismatch %q does not name both binaries (%s, %s)", prob, "/bin/false", proc.Binary)
	}

	otherDir := filepath.Join(dir, "other.service")
	writeUnit(t, otherDir, "[Service]\nExecStart="+systemdArg(proc.Binary)+" daemon --data-dir /var/lib/other\n")
	u.Path = otherDir
	prob = p.processProblem(u, proc)
	if !strings.Contains(prob, "/var/lib/other") || !strings.Contains(prob, dir) {
		t.Fatalf("the mismatch %q does not name both data directories", prob)
	}
}

func writeUnit(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every step of an uninstall is reported: a stop that failed must not be
// printed as a removal.
func TestUninstallReportsAStepThatFailed(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = func(name string, args []string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "disable"):
			return "Failed to disable unit: Access denied", errors.New("exit status 1")
		case strings.Contains(joined, "show"):
			return "LoadState=loaded\nActiveState=active\nMainPID=4242", nil
		}
		return "", nil
	}
	_, err := Uninstall(p)
	if err == nil {
		t.Fatal("uninstall reported success although the stop failed")
	}
	if !strings.Contains(err.Error(), "could not be stopped") || !strings.Contains(err.Error(), "Access denied") {
		t.Fatalf("the failure does not name the step and its error: %v", err)
	}
}

// A unit the supervisor still holds is an uninstall that did not take effect,
// whatever the file system says.
func TestUninstallFailsWhileTheSupervisorStillHoldsTheUnit(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	r.reply = func(name string, args []string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "show") {
			return "LoadState=loaded\nActiveState=inactive\nMainPID=0", nil
		}
		return "", nil
	}
	_, err := Uninstall(p)
	if err == nil {
		t.Fatal("uninstall exited successfully while the supervisor still had the unit loaded")
	}
	if !strings.Contains(err.Error(), "still has the unit loaded") {
		t.Fatalf("the failure does not say the unit is still loaded: %v", err)
	}
}

// Install success means the requested configuration is running, not that
// systemctl accepted enable: a unit that resolved to another file is a failure.
func TestInstallFailsWhenTheSupervisorRunsAnotherUnitFile(t *testing.T) {
	p, r := planFor(t, "linux", false)
	r.reply = func(name string, args []string) (string, error) {
		return "LoadState=loaded\nActiveState=active\nMainPID=42\nFragmentPath=/etc/systemd/system/a2a.service\n" +
			"ExecStart={ path=" + p.Binary + " ; argv[]=" + p.Binary + " daemon --data-dir " + p.DataDir + " ; }", nil
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install reported success although the running unit comes from another file")
	}
	if !strings.Contains(err.Error(), "comes from") || !strings.Contains(err.Error(), "/etc/systemd/system/a2a.service") {
		t.Fatalf("the failure does not name the unit that is running: %v", err)
	}
}

// And a unit that started with a different data directory is the same failure
// in the other field.
func TestInstallFailsWhenTheSupervisorStartedAnotherDataDirectory(t *testing.T) {
	p, r := planFor(t, "linux", false)
	r.reply = func(name string, args []string) (string, error) {
		// The unit file is the one installed; the argv is not. A supervisor
		// answer without FragmentPath is a different failure (batch
		// twenty-nine, item 2 has its own test for it) and would stop this
		// test before the field it is about.
		return "LoadState=loaded\nActiveState=active\nMainPID=42\nFragmentPath=" + mustPath(p) + "\n" +
			"ExecStart={ path=" + p.Binary + " ; argv[]=" + p.Binary + " daemon --data-dir /var/lib/other ; }", nil
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install reported success although the daemon started on another data directory")
	}
	if !strings.Contains(err.Error(), "/var/lib/other") {
		t.Fatalf("the failure does not name the data directory that is running: %v", err)
	}
}

// The duplicate-install check parses the unit it wrote, so a quoted path with a
// space is still recognised as the same data directory.
func TestInstallFindsAUnitItWroteWithAQuotedPath(t *testing.T) {
	p, _ := planFor(t, "linux", true)
	p.DataDir = filepath.Join(filepath.Dir(p.DataDir), "a2a data")
	if err := os.MkdirAll(filepath.Join(p.DataDir, "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Prefix, "etc", "systemd", "system")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "a2a-old.service")
	writeUnit(t, other, "[Service]\nExecStart=/usr/local/bin/a2a daemon --data-dir \""+p.DataDir+"\"\n")
	_, err := Install(p)
	if err == nil {
		t.Fatal("install accepted a second unit for the same data directory because its path was quoted")
	}
	if !strings.Contains(err.Error(), "a2a-old.service") {
		t.Fatalf("the failure does not name the unit that already exists: %v", err)
	}
}

// The local API client must not carry the bearer token to a non-loopback
// address, whatever run/api.addr says (item 9).
func TestClientRefusesANonLoopbackAddress(t *testing.T) {
	dd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte("203.0.113.9:7442\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := localapi.NewClient(dd); !errors.Is(err, localapi.ErrNotLoopback) {
		t.Fatalf("NewClient on a public address = %v, want ErrNotLoopback", err)
	}
}

// Status names the real cause when the daemon cannot be asked: an unreadable
// run/ directory is not "no peer has been reachable".
func TestStatusNamesAnUnreadableRunDirectory(t *testing.T) {
	c := (&Plan{OS: "linux", Home: "/home/tester", UID: 501}).unitCandidates()
	f := Facts{
		Units: []Unit{{Path: c[0].Path, Kind: c[0].Kind, Installed: true, Loaded: true, PID: 4242}},
		Reach: Reach{EvidenceAgeS: -1, Peers: -1,
			Problem: "this account cannot read the daemon's runtime files (run/api.addr and run/api.token): the service may be running, but this account cannot verify it"},
	}
	st, err := StatusOf(Plan{OS: "linux", DataDir: "/var/lib/a2a", Home: "/home/tester", UID: 501, Facts: &f})
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("a status that could not ask the daemon is healthy")
	}
	if !strings.Contains(st.Note, "cannot read the daemon's runtime files") {
		t.Fatalf("note = %q; want the real cause", st.Note)
	}
	if strings.Contains(st.Note, "no peer has been reachable") {
		t.Fatalf("note = %q; the wrong cause is worse than none", st.Note)
	}
}

// reachProblem turns "the daemon could not be asked" into the cause, and an
// unreadable run/ directory is not a network problem (item 9).
func TestReachProblemNamesAnUnreadableRunDirectory(t *testing.T) {
	got := reachProblem(fmt.Errorf("%w: /d/run/api.token: permission denied", localapi.ErrRunFilesUnreadable))
	if !strings.Contains(got, "cannot read the daemon's runtime files") {
		t.Fatalf("reachProblem = %q; want the run files named", got)
	}
	if strings.Contains(got, "no peer") {
		t.Fatalf("reachProblem = %q; that is the wrong cause", got)
	}
	got = reachProblem(fmt.Errorf("%w: the address file names \"10.0.0.5\"", localapi.ErrNotLoopback))
	if !strings.Contains(got, "non-loopback") && !strings.Contains(got, "address could not be used") {
		t.Fatalf("reachProblem = %q; want the address problem named", got)
	}
}
