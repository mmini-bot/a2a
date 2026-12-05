package service

// Batch twenty-nine, items 1, 2 and 7: what the unit says about restarting, what
// install proves about the process it started, and whether the daemon that
// answered is the daemon the supervisor runs.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// launchd follows the marker the daemon owns, not the exit status: it cannot
// skip exit 78, so an exit-status rule restarts a configuration refusal for
// ever (item 1).
func TestLaunchdKeepAliveFollowsTheDaemonsRefusalMarker(t *testing.T) {
	p, _ := planFor(t, "darwin", true)
	plist := readRendered(t, p)
	if strings.Contains(plist, "SuccessfulExit") {
		t.Fatalf("the LaunchDaemon restarts on exit status: a configuration refusal (78) would be a crash loop\n%s", plist)
	}
	if !strings.Contains(plist, "<key>PathState</key>") {
		t.Fatalf("the LaunchDaemon does not keep alive by path state:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>"+p.RunMarker()+"</key>") {
		t.Fatalf("the LaunchDaemon does not watch the restart marker %s:\n%s", p.RunMarker(), plist)
	}
	if want := filepath.Join(p.DataDir, "run", RunMarkerName); p.RunMarker() != want {
		t.Fatalf("the restart marker is %s, want %s", p.RunMarker(), want)
	}
}

// The systemd counterpart: a configuration error is not restarted.
func TestSystemdStopsAfterAConfigurationRefusal(t *testing.T) {
	p, _ := planFor(t, "linux", true)
	unit := readRendered(t, p)
	for _, want := range []string{"Restart=on-failure", "RestartPreventExitStatus=78"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("the systemd unit lacks %q:\n%s", want, unit)
		}
	}
	if ExitConfigError != 78 {
		t.Fatalf("ExitConfigError is %d; the unit and the daemon must agree on 78", ExitConfigError)
	}
}

// Install writes the marker before the first bootstrap, so even a daemon that
// dies early is restarted (item 1).
func TestInstallCreatesTheRestartMarker(t *testing.T) {
	p, _ := planFor(t, "darwin", true)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.RunMarker()); err != nil {
		t.Fatalf("install did not create the restart marker %s: %v", p.RunMarker(), err)
	}
}

// A unit whose last start was refused is not "not running": it is stopped for a
// reason, and status says which (item 1).
func TestStatusSaysStoppedAfterConfigurationRefusal(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	// The supervisor still holds the job; no process runs.
	r.reply = func(name string, args []string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "show") {
			return "LoadState=loaded\nActiveState=inactive\nMainPID=0", nil
		}
		return "", nil
	}
	reason := "no roster installed (a2a roster install <file>)"
	if err := WriteConfigRefusal(p.DataDir, ConfigRefusal{
		At: time.Now().UTC().Format(time.RFC3339), PID: 99, Exit: ExitConfigError, Reason: reason,
	}); err != nil {
		t.Fatal(err)
	}
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("a service whose last start was refused is healthy")
	}
	if !strings.Contains(st.Note, "stopped after configuration refusal") {
		t.Fatalf("status note %q does not say the unit is stopped after a configuration refusal", st.Note)
	}
	if !strings.Contains(st.Note, reason) {
		t.Fatalf("status note %q does not carry the recorded reason %q", st.Note, reason)
	}
	if !strings.Contains(st.Problem(), "configuration refusal") {
		t.Fatalf("the exit-code message %q does not say why the service is stopped", st.Problem())
	}
}

// A nil refusal must not change the ordinary answer.
func TestStatusWithoutARefusalStillSaysNoProcess(t *testing.T) {
	p, r := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	// The unit is loaded and the supervisor has no process for it.
	r.reply = func(name string, args []string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "show") {
			return "LoadState=loaded\nActiveState=active\nMainPID=0\nFragmentPath=" + mustPath(p), nil
		}
		return "", nil
	}
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Note != NoteNoProcess {
		t.Fatalf("status note = %q, want %q", st.Note, NoteNoProcess)
	}
	if st.Refusal != "" {
		t.Fatalf("status invented a refusal %q", st.Refusal)
	}
}

// systemd answering without FragmentPath used to pass: the unit file the
// running service comes from was never confirmed (item 2).
func TestInstallRefusesASupervisorAnswerWithNoUnitPath(t *testing.T) {
	p, r := planFor(t, "linux", false)
	r.reply = func(name string, args []string) (string, error) {
		return "LoadState=loaded\nActiveState=active\nMainPID=42\n" +
			"ExecStart={ path=" + p.Binary + " ; argv[]=" + p.Binary + " daemon --data-dir " + p.DataDir + " ; }", nil
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install reported success although the supervisor named no unit file")
	}
	if !strings.Contains(err.Error(), "FragmentPath") {
		t.Fatalf("the failure does not name the missing FragmentPath: %v", err)
	}
}

// A launchctl print without a pid means the job is loaded and nothing runs;
// that is a failed start, not a loaded one (item 2).
func TestInstallRefusesALaunchdJobThatReportsNoPID(t *testing.T) {
	p, r := planFor(t, "darwin", false)
	r.reply = func(name string, args []string) (string, error) {
		if strings.HasPrefix(strings.Join(args, " "), "bootstrap") {
			return "", nil
		}
		return "program = " + p.Binary + "\narguments = {\n\t" + p.Binary + "\n\tdaemon\n\t--data-dir\n\t" + p.DataDir + "\n}\n", nil
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install reported success although launchctl reported no pid")
	}
	if !strings.Contains(err.Error(), "no pid") {
		t.Fatalf("the failure does not say launchd reported no pid: %v", err)
	}
}

// A PID the supervisor names is inspected like the run record is: the process
// must be the installed binary on the installed data directory, or the install
// fails naming the field that did not match (item 2).
func TestInstallRefusesAPIDThatIsAnotherProcess(t *testing.T) {
	p, r := planFor(t, "linux", false)
	// The unit names /bin/sh, so the executable comparison matches the process
	// this fixture starts; only the data directory differs.
	p.Binary = "/bin/sh"
	other := filepath.Join(t.TempDir(), "other-data")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p.Binary, "-c", "trap '' TERM; while :; do sleep 1; done", "daemon", "--data-dir", other)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	r.reply = func(name string, args []string) (string, error) {
		return "LoadState=loaded\nActiveState=active\nMainPID=" + strconv.Itoa(cmd.Process.Pid) + "\n" +
			"FragmentPath=" + mustPath(p) + "\n" +
			"ExecStart={ path=" + p.Binary + " ; argv[]=" + p.Binary + " daemon --data-dir " + p.DataDir + " ; }", nil
	}
	_, err := Install(p)
	if err == nil {
		t.Fatal("install accepted a PID that is not the installed daemon")
	}
	if !strings.Contains(err.Error(), other) {
		t.Fatalf("the failure does not name the data directory the process is really using (%s): %v", other, err)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(cmd.Process.Pid)) {
		t.Fatalf("the failure does not name the pid it inspected: %v", err)
	}
}

// The supervisor's PID and the API's answer are two facts; when they describe
// two processes the verdict is not "healthy" (item 7).
func TestStatusRejectsAPeerAnswerFromAnotherProcess(t *testing.T) {
	p, _ := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	// The fake supervisor runs pid 4242. A daemon in the same data directory
	// answers as pid 999 and says a peer is up.
	servePeersAs(t, p.DataDir, 999, "", []localapi.PathInfo{{Peer: "lin-02", Verdict: "UP", EvidenceAgeS: 1}})
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("status is healthy although the API answered from a different process than the supervisor runs")
	}
	if !strings.Contains(st.Note, "999") || !strings.Contains(st.Note, "4242") {
		t.Fatalf("the answer does not name both processes: %q", st.Note)
	}
	if !strings.Contains(st.Mismatch, "999") {
		t.Fatalf("the mismatch field does not carry the different pid: %q", st.Mismatch)
	}
}

// The positive control: the supervised process answering is healthy, so the
// check above is not passing for a reason unrelated to the pid.
func TestStatusAcceptsTheSupervisedProcessAnswering(t *testing.T) {
	p, _ := planFor(t, "linux", false)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	servePeersAs(t, p.DataDir, 4242, "", []localapi.PathInfo{{Peer: "lin-02", Verdict: "UP", EvidenceAgeS: 1}})
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy() {
		t.Fatalf("status is unhealthy although the supervised process answered: note=%q mismatch=%q", st.Note, st.Mismatch)
	}
}

// A pid can be recycled; the start time is what tells the two apart. The facts
// carry both, and the verdict is computed from them.
func TestStatusRejectsAnAnswerWithTheSupervisedPIDButAnotherStartTime(t *testing.T) {
	p := Plan{OS: "linux", DataDir: "/var/lib/a2a", Home: "/home/op", UID: 501}
	u := Unit{Path: "/etc/systemd/system/a2a.service", Kind: KindLinuxSystem, System: true,
		Installed: true, Loaded: true, PID: 42, Started: "2026-12-01T10:00:00Z"}
	p.Facts = &Facts{Units: []Unit{u}, Reach: Reach{Any: true, Peer: "lin-02", EvidenceAgeS: 1, Peers: 1,
		PID: 42, Started: "2026-12-01T09:59:00Z"}}
	st, err := StatusOf(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy() {
		t.Fatal("status is healthy although the answering process started at another time than the supervised one")
	}
	if !strings.Contains(st.Note, "2026-12-01T09:59:00Z") {
		t.Fatalf("the answer does not name the start time it saw: %q", st.Note)
	}
}

// servePeersAs writes run/api.addr and run/api.token and answers
// /local/v1/peers with the rows, saying which process answered.
func servePeersAs(t *testing.T, dd string, pid int, started string, peers []localapi.PathInfo) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pid != 0 {
			w.Header().Set(localapi.HeaderPID, strconv.Itoa(pid))
		}
		if started != "" {
			w.Header().Set(localapi.HeaderStarted, started)
		}
		if r.URL.Path != "/local/v1/peers" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(peers)
	}))
	t.Cleanup(srv.Close)
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
}
