package cli

// Batch thirty: the two forms of `a2a daemon`. The console form is how a person
// debugs a node and must not talk to the service control manager at all; the
// --service form is what the SCM starts, and it must. The test is at this level
// because that is where the branch is: if someone wires the SCM into the
// console path, this fails.

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/service/servicetest"
)

func TestConsoleDaemonNeverAsksTheServiceManager(t *testing.T) {
	fake := servicetest.New()
	restore := service.SetSCM(func() service.SCM { return fake })
	defer restore()
	dir := t.TempDir()
	err := runDaemon([]string{"--data-dir", dir}, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("a console daemon in an empty directory did not refuse")
	}
	if code := codeFor(err); code != ExitConfig {
		t.Fatalf("the console daemon's refusal exited %d; want %d (%v)", code, ExitConfig, err)
	}
	if calls := fake.Calls(); len(calls) != 0 {
		t.Fatalf("the console daemon talked to the service control manager: %v", calls)
	}
	if restore == nil {
		t.Fatal("SetSCM returned no restore function")
	}
}

func TestServiceDaemonFormAsksTheServiceManager(t *testing.T) {
	fake := servicetest.New()
	restore := service.SetSCM(func() service.SCM { return fake })
	defer restore()
	dir := t.TempDir()
	err := runDaemon([]string{"--data-dir", dir, "--service"}, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("`daemon --service` with no installed service succeeded")
	}
	if !fake.Called("dispatch") {
		t.Fatalf("`daemon --service` did not ask the service control manager to dispatch; calls: %v", fake.Calls())
	}
	if !errors.Is(err, service.ErrNoService) && !strings.Contains(err.Error(), "no service") {
		t.Fatalf("the error = %v; want it to name the missing service", err)
	}
}
