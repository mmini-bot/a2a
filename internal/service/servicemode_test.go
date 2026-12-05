package service_test

// Batch thirty: service mode. The loop is driven by a scripted node, so every
// transition is asserted without a Windows machine and without waiting for a
// real daemon: start-pending, running, stop-pending, stopped, and the two ways
// a start can end early (a refusal, and something that is not one).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/service/servicetest"
)

func installForServiceMode(t *testing.T, scm *servicetest.Fake, dataDir string) {
	t.Helper()
	if err := scm.Install(service.ServiceSpec{
		Name: service.WindowsServiceName, Binary: "/a2a/a2a.exe", DataDir: dataDir,
		ImagePath: service.WindowsImagePath("/a2a/a2a.exe", dataDir),
	}); err != nil {
		t.Fatal(err)
	}
}

// dispatch runs one service-mode start in the background and returns channels
// for its code and for when it finished.
func dispatch(scm *servicetest.Fake, opts service.ServiceOptions) (<-chan int, <-chan error) {
	code := make(chan int, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := scm.Dispatch(service.WindowsServiceName, func(rep service.Reporter, controls <-chan service.Control) int {
			return service.ServeService(rep, controls, opts)
		})
		code <- c
		errc <- err
	}()
	return code, errc
}

func waitCode(t *testing.T, code <-chan int, within time.Duration) int {
	t.Helper()
	select {
	case c := <-code:
		return c
	case <-time.After(within):
		t.Fatalf("service mode did not end within %s", within)
		return 0
	}
}

func TestServiceModeReportsStartPendingThenRunning(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	release := make(chan struct{})
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			ready()
			<-release
			return nil
		},
		SCM: scm, Name: service.WindowsServiceName,
	})
	if err := scm.WaitFor(service.StateRunning, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	states := scm.States()
	if len(states) < 2 || states[0] != service.StateStartPending || states[1] != service.StateRunning {
		t.Fatalf("states = %v; want start-pending then running", states)
	}
	// The node is serving: the run record's pid is what a reader needs, and the
	// fake's SCM reports a process.
	if svc, _ := scm.Snapshot(service.WindowsServiceName); svc.State != service.StateRunning || svc.PID == 0 {
		t.Errorf("the service is %s with pid %d; want running with a pid", svc.State, svc.PID)
	}
	close(release)
	waitCode(t, code, 2*time.Second)
}

func TestServiceModeStopRequestIsAnOrderlyStop(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	stopped := make(chan struct{})
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			ready()
			<-ctx.Done() // the orderly stop the console mode performs on SIGTERM
			close(stopped)
			return nil
		},
		SCM: scm, Name: service.WindowsServiceName,
	})
	if err := scm.WaitFor(service.StateRunning, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := scm.Send(service.ControlStop); err != nil {
		t.Fatal(err)
	}
	if got := waitCode(t, code, 3*time.Second); got != 0 {
		t.Fatalf("service mode returned %d after a stop request; want 0", got)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("the stop request did not cancel the node's context")
	}
	want := []service.State{service.StateStartPending, service.StateRunning, service.StateStopPending, service.StateStopped}
	got := scm.States()
	if len(got) != len(want) {
		t.Fatalf("states = %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("states = %v; want %v", got, want)
		}
	}
	if codes := scm.ExitCodes(); codes[len(codes)-1] != 0 {
		t.Errorf("the stop was reported with exit code %d; want 0", codes[len(codes)-1])
	}
}

// The whole reason for the batch: a configuration refusal must not become a
// restart loop. The service reports a distinct code and is disabled, and the
// start after it fails at once.
func TestServiceModeRefusalReportsTheCodeAndDisablesTheService(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	// What daemon.Run leaves behind before service mode sees the error.
	if err := service.WriteConfigRefusal(dir, service.ConfigRefusal{
		At: time.Now().UTC().Format(time.RFC3339), PID: 7, Exit: service.ExitConfigError,
		Reason: "config.json names no node id",
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("config.json names no node id")
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			return refused // never reached serving
		},
		Refusal: func(err error) bool { return true },
		SCM:     scm, Name: service.WindowsServiceName,
	})
	if got := waitCode(t, code, 3*time.Second); got != service.ExitConfigError {
		t.Fatalf("service mode returned %d for a refusal; want %d", got, service.ExitConfigError)
	}
	states, codes := scm.States(), scm.ExitCodes()
	if states[len(states)-1] != service.StateStopped {
		t.Fatalf("states = %v; a refusal must end in stopped", states)
	}
	if codes[len(codes)-1] != service.ExitConfigError {
		t.Fatalf("the refusal was reported with exit code %d; want the distinct code %d", codes[len(codes)-1], service.ExitConfigError)
	}
	svc, _ := scm.Snapshot(service.WindowsServiceName)
	if svc.StartType != service.StartTypeDisabled {
		t.Fatalf("start type after the refusal = %q; want %q (the loop must stop)", svc.StartType, service.StartTypeDisabled)
	}
	rec, ok := service.ReadConfigRefusalRecord(dir)
	if !ok {
		t.Fatal("no refusal record")
	}
	if rec.Reason != "config.json names no node id" {
		t.Errorf("the refusal record's reason = %q; the daemon's reason must survive", rec.Reason)
	}
	if rec.Code != service.ExitConfigError {
		t.Errorf("the refusal record's code = %d; want %d", rec.Code, service.ExitConfigError)
	}
	if !strings.Contains(rec.Loop, "disabled") {
		t.Errorf("the refusal record's loop = %q; it must say the service was disabled", rec.Loop)
	}
	if rec.Service != service.WindowsServiceName {
		t.Errorf("the refusal record's service = %q; want %q", rec.Service, service.WindowsServiceName)
	}
	// After the refusal, a start must fail at once rather than refusing again.
	if _, err := scm.Dispatch(service.WindowsServiceName, func(service.Reporter, <-chan service.Control) int {
		t.Error("a disabled service was started again")
		return 0
	}); err == nil {
		t.Fatal("starting a service that refused its configuration was allowed")
	}
}

// A crash after the node was serving must not look like a stop to the SCM: its
// recovery actions are what restart it, and they only run for a service that
// terminates without reporting SERVICE_STOPPED.
func TestServiceModeCrashAfterServingIsNotReportedAsAStop(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			ready()
			return errors.New("a fatal after the start was published")
		},
		Refusal: func(err error) bool { return true },
		SCM:     scm, Name: service.WindowsServiceName,
	})
	if got := waitCode(t, code, 3*time.Second); got != service.ExitServiceCrash {
		t.Fatalf("service mode returned %d after a fatal; want ExitServiceCrash (%d)", got, service.ExitServiceCrash)
	}
	for _, s := range scm.States() {
		if s == service.StateStopped {
			t.Fatalf("states = %v; a crash must not report stopped, or the SCM's recovery actions never run", scm.States())
		}
	}
	if svc, _ := scm.Snapshot(service.WindowsServiceName); svc.StartType == service.StartTypeDisabled {
		t.Error("a crash disabled the service; only a configuration refusal may do that")
	}
}

// Another daemon holding the lock is not a configuration refusal: nothing is
// wrong with the configuration, and disabling the service would make the
// operator's next start fail for a reason nobody wrote down.
func TestServiceModeLockHeldIsNotARefusal(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			return errors.New("another daemon holds the lock")
		},
		Refusal: func(err error) bool { return false },
		SCM:     scm, Name: service.WindowsServiceName,
	})
	if got := waitCode(t, code, 3*time.Second); got != 1 {
		t.Fatalf("service mode returned %d; want 1 for a start that is not a refusal", got)
	}
	if svc, _ := scm.Snapshot(service.WindowsServiceName); svc.StartType == service.StartTypeDisabled {
		t.Error("a lock-held start disabled the service")
	}
}

func TestServiceModeInterrogateReportsRunningAgain(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	release := make(chan struct{})
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			ready()
			<-release
			return nil
		},
		SCM: scm, Name: service.WindowsServiceName,
	})
	if err := scm.WaitFor(service.StateRunning, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := scm.Send(service.ControlInterrogate); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		states := scm.States()
		if len(states) >= 3 {
			if states[2] != service.StateRunning {
				t.Fatalf("states after an interrogate = %v; want running again", states)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no answer to the interrogate; states %v", scm.States())
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	waitCode(t, code, 2*time.Second)
}

func TestServiceExitMessageNamesTheRefusal(t *testing.T) {
	msg := service.ServiceExitMessage(service.ExitConfigError)
	if !strings.Contains(msg, "refused its configuration") || !strings.Contains(msg, "disabled") {
		t.Errorf("the console line for exit 78 = %q; it must say what happened", msg)
	}
	if service.ServiceExitMessage(0) != "" {
		t.Error("a clean stop has nothing to say")
	}
}

// A refusal whose record could not be annotated must still report and stop the
// loop: the reason is the daemon's, and the code is still the SCM's.
func TestServiceModeRefusalWithoutARecordStillStopsTheLoop(t *testing.T) {
	scm := servicetest.New()
	dir := t.TempDir()
	installForServiceMode(t, scm, dir)
	code, _ := dispatch(scm, service.ServiceOptions{
		DataDir: dir,
		Run: func(ctx context.Context, ready func()) error {
			return errors.New("no roster installed")
		},
		Refusal: func(err error) bool { return true },
		SCM:     scm, Name: service.WindowsServiceName,
	})
	if got := waitCode(t, code, 3*time.Second); got != service.ExitConfigError {
		t.Fatalf("service mode returned %d; want %d", got, service.ExitConfigError)
	}
	if svc, _ := scm.Snapshot(service.WindowsServiceName); svc.StartType != service.StartTypeDisabled {
		t.Error("the service was not disabled because no refusal record existed")
	}
	if _, ok := service.ReadConfigRefusalRecord(dir); ok {
		t.Error("a refusal record was invented with a reason nobody wrote")
	}
	_, _ = os.Stat(filepath.Join(dir, "run"))
}

// The fake is also the fixture for the daemon's tests; this keeps the file
// imported before those exist, and asserts the one property every test relies
// on: a service that was never installed is ErrNoService, not an empty answer.
func TestFakeSCMSaysWhenAServiceDoesNotExist(t *testing.T) {
	scm := servicetest.New()
	if _, err := scm.Query(service.WindowsServiceName); !errors.Is(err, service.ErrNoService) {
		t.Fatalf("Query of an absent service = %v; want ErrNoService", err)
	}
	if err := scm.Start(service.WindowsServiceName); err == nil {
		t.Fatal("Start of an absent service succeeded")
	}
	_ = fmt.Sprintf("%v", scm.Calls())
}
