package cli

// Batch thirty-two, the command's half: `a2a stop` asks the running daemon to
// perform its orderly stop through the local API and waits, bounded, for the
// process to be gone. It prints one line naming the pid and how long the exit
// took, and it never escalates to a kill silently.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// `a2a stop` against a real daemon: one line, the pid that answered, the
// elapsed time, and the node is gone when it returns.
func TestStopAsksTheDaemonAndReportsTheElapsedTime(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	waitForFile(t, filepath.Join(f.dd, "run", "api.addr"))

	code, out, errs := cliRun(t, "stop", "--data-dir", f.dd)
	if code != ExitOK {
		t.Fatalf("a2a stop: exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	if want := regexp.MustCompile(`^asked the daemon \(pid \d+\) to stop; it exited after \d+ ms\n$`); !want.MatchString(out) {
		t.Fatalf("a2a stop printed %q; want one line: asked the daemon (pid N) to stop; it exited after N ms", out)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the daemon returned %v on a requested stop", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the daemon did not exit within 30 s of an accepted stop")
	}
	if _, err := os.Stat(filepath.Join(f.dd, "run", "instance.json")); !os.IsNotExist(err) {
		t.Fatalf("the run record survived a clean stop: %v", err)
	}
}

// A daemon that answers 202 and stays: the wait expires, the command exits
// non-zero, and the message names the pid and says nothing was killed.
func TestStopFailsWhenTheDaemonDoesNotGoAway(t *testing.T) {
	dd := t.TempDir()
	live := os.Getpid()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/stop" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set(localapi.HeaderPID, fmt.Sprint(live))
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"stopping":true}`))
	}))
	defer srv.Close()
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte(strings.Repeat("t", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	stageResolution(t)

	code, out, errs := cliRun(t, "stop", "--data-dir", dd, "--wait", "200ms")
	if code == ExitOK {
		t.Fatalf("a2a stop reported success over a daemon that is still running: %s", out)
	}
	if !strings.Contains(errs, fmt.Sprint(live)) || !strings.Contains(errs, "was not killed") {
		t.Fatalf("the failure does not name the pid and that it was not killed: %s", errs)
	}
}

// The command's own words when the endpoint refuses: the daemon's answer is
// carried through, not replaced by a kill.
func TestStopCarriesTheDaemonsRefusalThrough(t *testing.T) {
	dd := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		var e localapi.Error
		e.Code, e.Message = localapi.CodeAgentScope, "this bearer is scoped to agent \"claude\""
		_ = json.NewEncoder(w).Encode(&e)
	}))
	defer srv.Close()
	if err := os.MkdirAll(filepath.Join(dd, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dd, "run", "api.token"), []byte(strings.Repeat("t", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	stageResolution(t)

	code, _, errs := cliRun(t, "stop", "--data-dir", dd)
	if code == ExitOK {
		t.Fatal("a2a stop reported success after the daemon refused")
	}
	if !strings.Contains(errs, "scoped to agent") {
		t.Fatalf("the daemon's refusal was not carried through: %s", errs)
	}
}
