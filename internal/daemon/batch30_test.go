package daemon

// Batch thirty: `a2a daemon --service` against a fake Service Control Manager.
// The node is real (config, keys, roster, both listeners), the SCM is not. What
// this proves is the wiring: the daemon reports running only after it is
// serving, a stop request stops it the way a console SIGTERM does, a refused
// configuration disables the service and carries its own exit code, and the
// service's output lands in the two log files a Windows operator looks at.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/service/servicetest"
)

func serviceModeSCM(t *testing.T, dataDir string) *servicetest.Fake {
	t.Helper()
	scm := servicetest.New()
	if err := scm.Install(service.ServiceSpec{
		Name: service.WindowsServiceName, Binary: "/a2a/a2a.exe", DataDir: dataDir,
		ImagePath: `"/a2a/a2a.exe" daemon --data-dir "` + dataDir + `" --service`,
	}); err != nil {
		t.Fatal(err)
	}
	return scm
}

func TestServiceModeStartsTheRealNodeAndStopsOnRequest(t *testing.T) {
	dir := batch29Node(t, freeAddr(t))
	scm := serviceModeSCM(t, dir)
	done := make(chan int, 1)
	go func() {
		code, err := RunServiceWith(scm, service.WindowsServiceName, dir, "test", os.Stderr)
		if err != nil {
			t.Errorf("RunServiceWith: %v", err)
		}
		done <- code
	}()
	if err := scm.WaitFor(service.StateRunning, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	// "Running" must mean the node is serving: the run record is published
	// after both binds (batch twenty-nine), and service mode must not report
	// running before it.
	if _, err := os.Stat(service.RunRecordPath(dir)); err != nil {
		t.Errorf("the service reported running and there is no run record: %v", err)
	}
	if err := scm.Send(service.ControlStop); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("the service ended with %d after a stop request; want 0", code)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the service did not stop within 30 s")
	}
	states := scm.States()
	want := []service.State{service.StateStartPending, service.StateRunning, service.StateStopPending, service.StateStopped}
	if len(states) != len(want) {
		t.Fatalf("states = %v; want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("states = %v; want %v", states, want)
		}
	}
	// An orderly stop leaves no run record behind: the node is gone, and a
	// command with no --data-dir must not believe a file over a live process.
	if _, err := os.Stat(service.RunRecordPath(dir)); !os.IsNotExist(err) {
		t.Errorf("the run record survived a clean stop: %v", err)
	}
}

// A real refusal: the data directory holds no configuration, so daemon.Run
// refuses before it serves. The service must be disabled, the record must carry
// the code, and a second start must fail at once.
func TestServiceModeRefusalDisablesTheServiceOnARealNode(t *testing.T) {
	dir := t.TempDir() // no config.json, so the start is refused
	scm := serviceModeSCM(t, dir)
	code, err := RunServiceWith(scm, service.WindowsServiceName, dir, "test", os.Stderr)
	if err != nil {
		t.Fatalf("RunServiceWith: %v", err)
	}
	if code != service.ExitConfigError {
		t.Fatalf("the refused start returned %d; want %d", code, service.ExitConfigError)
	}
	svc, _ := scm.Snapshot(service.WindowsServiceName)
	if svc.StartType != service.StartTypeDisabled {
		t.Fatalf("the service's start type after a refusal = %q; want disabled", svc.StartType)
	}
	rec, ok := service.ReadConfigRefusalRecord(dir)
	if !ok {
		t.Fatal("no refusal record was written")
	}
	if rec.Reason == "" || rec.Code != service.ExitConfigError || rec.Service != service.WindowsServiceName {
		t.Errorf("the refusal record = %+v; want a reason, code %d and the service name", rec, service.ExitConfigError)
	}
	if !strings.Contains(rec.Loop, "disabled") {
		t.Errorf("the refusal record's loop = %q; it must say the service was disabled", rec.Loop)
	}
	states := scm.States()
	if len(states) == 0 || states[len(states)-1] != service.StateStopped {
		t.Errorf("states = %v; a refusal must report a stop", states)
	}
	if codes := scm.ExitCodes(); len(codes) == 0 || codes[len(codes)-1] != service.ExitConfigError {
		t.Errorf("reported exit codes = %v; want the last one to be %d", codes, service.ExitConfigError)
	}
	// The refusal record is what `service status` prints, code included.
	if msg := service.RefusalNote(rec.Reason); !strings.Contains(msg, rec.Reason) {
		t.Errorf("the refusal sentence lost the reason: %q", msg)
	}
	// And the loop is over: the service cannot be started again.
	if _, err := RunServiceWith(scm, service.WindowsServiceName, dir, "test", os.Stderr); err == nil {
		t.Fatal("a second start of a disabled service was allowed")
	}
}

// The service has no console, so the daemon's output goes to the two files the
// other platforms' units name.
func TestServiceModeWritesItsOutputToTheLogFiles(t *testing.T) {
	dir := t.TempDir()
	restore := redirectServiceOutput(dir, os.Stderr)
	os.Stderr.WriteString("a refusal line\n")
	os.Stdout.WriteString("a stray write to stdout\n")
	restore()
	data, err := os.ReadFile(filepath.Join(dir, "log", "a2a.err.log"))
	if err != nil || !strings.Contains(string(data), "a refusal line") {
		t.Fatalf("log/a2a.err.log = %q (%v); the service's stderr must land there", data, err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "log", "a2a.out.log"))
	if err != nil || !strings.Contains(string(data), "a stray write to stdout") {
		t.Fatalf("log/a2a.out.log = %q (%v); the service's stdout must land there", data, err)
	}
}

// The console form is a person's daemon: it must not touch the service control
// manager at all (the CLI test asserts it end to end; this one asserts the
// daemon entry point it calls).
func TestConsoleModeDoesNotNeedTheServiceManager(t *testing.T) {
	dir := t.TempDir()
	// No config: the start refuses at once, which is all this test needs.
	err := Run(context.Background(), dir, "test", os.Stderr)
	if err == nil {
		t.Fatal("a daemon started in an empty directory did not refuse")
	}
	if !strings.Contains(err.Error(), "configuration error") {
		t.Fatalf("the refusal = %v; want a configuration error", err)
	}
}
