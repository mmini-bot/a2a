package service_test

// Batch thirty-two, item 4: `service uninstall` on Windows asks the daemon
// through its local API first. The escalation-by-timeout path stays for the
// daemon that truly refuses, and it is still recorded as a finding - but a
// daemon that can stop orderly is no longer killed for the convenience of a
// supervisor that cannot say SIGTERM.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/service/servicetest"
)

// stageRunFiles writes the "the daemon's door" files a local API client reads.
func stageRunFiles(t *testing.T, dataDir, addr, token string) {
	t.Helper()
	run := filepath.Join(dataDir, "run")
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "api.addr"), []byte(addr), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "api.token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The daemon answers the stop request and the SCM then reports it stopped: the
// uninstall wanted no kill, and the daemon was asked through its own API.
func TestWindowsUninstallAsksTheDaemonThroughItsAPI(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) { s.State, s.PID = service.StateRunning, 4242 })

	var asked int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/stop" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		atomic.AddInt32(&asked, 1)
		w.Header().Set(localapi.HeaderPID, "4242")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"stopping":true}`))
		// The daemon exits on an orderly stop and the SCM reports it stopped.
		_ = scm.Stop(service.WindowsServiceName)
	}))
	defer srv.Close()
	stageRunFiles(t, p.DataDir, strings.TrimPrefix(srv.URL, "http://"), strings.Repeat("t", 40))

	res, err := service.Uninstall(p)
	if err != nil {
		t.Fatalf("service.Uninstall: %v", err)
	}
	if n := atomic.LoadInt32(&asked); n != 1 {
		t.Fatalf("the daemon was asked %d time(s) through its local API; want 1 (calls: %v)", n, scm.Calls())
	}
	if scm.Called("kill " + service.WindowsServiceName) {
		t.Errorf("a daemon that stopped when asked was killed; calls: %v", scm.Calls())
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "asked the daemon (pid 4242) to stop through its local API") {
		t.Errorf("the uninstall did not record the ask: %q", joined)
	}
	if _, ok := scm.Snapshot(service.WindowsServiceName); ok {
		t.Error("the service is still in the SCM after uninstall")
	}
}

// And when the daemon truly refuses (the endpoint answers but the process does
// not go), the existing escalation is kept and recorded.
func TestWindowsUninstallStillEscalatesWhenTheDaemonRefuses(t *testing.T) {
	shortenWindowsWaits(t)
	scm := servicetest.New()
	p := windowsPlan(t, scm)
	if _, err := service.Install(p); err != nil {
		t.Fatal(err)
	}
	scm.Restage(service.WindowsServiceName, func(s *servicetest.Service) { s.State, s.PID = service.StateRunning, 4242 })
	scm.IgnoreStop = true // the supervisor's stop does not take

	var asked int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&asked, 1)
		w.Header().Set(localapi.HeaderPID, "4242")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"stopping":true}`))
	}))
	defer srv.Close()
	stageRunFiles(t, p.DataDir, strings.TrimPrefix(srv.URL, "http://"), strings.Repeat("t", 40))

	res, err := service.Uninstall(p)
	if err != nil {
		t.Fatalf("service.Uninstall after a kill it did perform: %v", err)
	}
	if atomic.LoadInt32(&asked) != 1 {
		t.Fatalf("the daemon was never asked through its local API; calls: %v", scm.Calls())
	}
	if !scm.Called("kill " + service.WindowsServiceName) {
		t.Errorf("the escalation did not run for a daemon that refused; calls: %v", scm.Calls())
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "forced stop is a finding") {
		t.Errorf("the kill was not recorded as a finding: %q", joined)
	}
}
