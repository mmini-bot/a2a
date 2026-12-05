package selftest

// Batch twenty-two, items 11 to 13: cleanup waits for what it started and only
// deletes what it created, the ceremony installs through the operator's own
// command, and a traffic timeout carries the diagnosis and honours its bound.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// A ceremony that fails must still not delete the directory the caller named,
// and it must not return before the daemons it started are gone (item 11).
func TestCleanupLeavesTheCallersDirectory(t *testing.T) {
	work := t.TempDir()
	// /bin/false signs no roster, so the ceremony fails at its second step and
	// no daemon is ever started: cleanup still has to behave.
	rep, err := Run(Options{Work: work, Bin: "/bin/false"})
	if err == nil {
		t.Fatal("a ceremony whose roster signing failed reported success")
	}
	if rep == nil {
		t.Fatal("no report for a failed run")
	}
	if _, statErr := os.Stat(work); statErr != nil {
		t.Fatalf("the directory the caller named was removed: %v", statErr)
	}
	ents, rerr := os.ReadDir(work)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(ents) != 0 {
		t.Fatalf("the run's own work directory survived: %v", ents)
	}
	if rep.Work == work || rep.Work == "" {
		t.Fatalf("the report names work %q; it must name the run's own directory", rep.Work)
	}
}

// stopDaemons returns only once the bound has expired and the daemon has been
// asked through the local API - not signalled, and not killed. The fixture is
// the mechanism that exists: a daemon that serves POST /local/v1/stop, answers
// 202, and keeps running. A fixture that cannot be asked fails for that reason
// (TestCeremonyDoesNotKillADaemonItCouldNotAsk); this one was asked.
func TestStopDaemonsWaitsForTheProcess(t *testing.T) {
	old := stopWait
	stopWait = 300 * time.Millisecond
	defer func() { stopWait = old }()

	dir := t.TempDir()
	n := startFakeDaemon(t, "alpha", dir, "--stay")
	// os.Args[0] is the test binary: TestMain runs its `stop` subcommand, which
	// posts the same /local/v1/stop the shipped `a2a stop` posts.
	c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

	start := time.Now()
	probs := c.stopDaemons()
	if len(probs) != 1 {
		t.Fatalf("a daemon that did not go produced %d findings: %v", len(probs), probs)
	}
	if !strings.Contains(probs[0], "still running") || strings.Contains(probs[0], "could not be asked") {
		t.Fatalf("a daemon that was asked and did not go was not reported as still running: %s", probs[0])
	}
	if elapsed := time.Since(start); elapsed < stopWait {
		t.Fatalf("stopDaemons returned after %s, before the bound could have expired", elapsed)
	}
	if _, err := os.Stat(filepath.Join(dir, "via-api")); err != nil {
		t.Fatalf("the daemon was never asked through its local API: %v", err)
	}
	if !processAlive(n.pid) {
		t.Fatal("stopDaemons killed the process; the ceremony has no escalation")
	}
	if n.cmd == nil || n.done == nil {
		t.Fatal("the handle of a child that has not been waited for was cleared")
	}
}

// The ceremony installs the roster through `a2a roster install`, the command an
// operator runs - not through the store (item 12).
func TestTheCeremonyInstallsThroughTheOperatorCommand(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	shim := filepath.Join(dir, "a2a-shim.sh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + logPath + "\nexit 0\n"
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &ceremony{opts: Options{Bin: shim}}
	n := &node{id: "alpha", dir: filepath.Join(dir, "alpha")}
	rosterPath := filepath.Join(dir, "roster-1.json")
	if err := os.WriteFile(rosterPath, []byte(`{"seq":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Whether the shim's install succeeds is not what this test is about: the
	// command it was asked to run is.
	_ = c.installRoster(n, rosterPath)
	b, err := os.ReadFile(logPath)
	if err != nil || len(b) == 0 {
		t.Fatalf("the ceremony did not run the operator's install command (log: %v, %q)", err, b)
	}
	want := "roster install " + rosterPath + " --data-dir " + n.dir
	if !strings.Contains(string(b), want) {
		t.Fatalf("the ceremony did not install through the operator's command; it ran:\n%s", b)
	}
}

// serveLocal answers the local API routes a timeout diagnosis reads.
func serveLocal(t *testing.T, dir string, h func(w http.ResponseWriter, r *http.Request)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(h))
	t.Cleanup(srv.Close)
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(strings.TrimPrefix(srv.URL, "http://")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// A timeout that says only "did not arrive" sends the operator to the logs with
// nothing to look for: the line carries the receiver's view and the sender's
// path evidence, endpoint and last error included. And the deliver timeout is
// the bound, enforced (item 13).
func TestATimeoutNamesThePeerTheEndpointAndTheError(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	serveLocal(t, from, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/local/v1/reach/"):
			writeJSON(w, localapi.PathInfo{
				Peer: "beta", Mode: "THEY_DIAL", Verdict: "SILENT",
				LastError: "dial tcp 127.0.0.1:9: connect: connection refused",
				Endpoints: []localapi.EndpointInfo{{
					Endpoint: "https://127.0.0.1:9", Failures: 3,
					LastError:    "dial tcp 127.0.0.1:9: connect: connection refused",
					BackoffUntil: "2026-12-01T05:00:00Z",
				}},
			})
		case r.URL.Path == "/local/v1/status":
			writeJSON(w, []localapi.Status{{MsgID: "m1", State: "WAITING_PATH", Attempts: 2}})
		default:
			http.NotFound(w, r)
		}
	})
	serveLocal(t, to, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/local/v1/inbox" {
			writeJSON(w, []localapi.Message{})
			return
		}
		http.NotFound(w, r)
	})

	c := &ceremony{opts: Options{DeliverTimeout: 300 * time.Millisecond}}
	start := time.Now()
	err := c.waitFor([]expectation{{
		id: "m1", from: &node{id: "alpha", dir: from}, receiver: &node{id: "beta", dir: to}, text: "hello",
	}}, "")
	if err == nil {
		t.Fatal("waitFor reported delivery for a message the receiver does not have")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("waitFor ran %s past a 300ms bound", elapsed)
	}
	msg := err.Error()
	for _, want := range []string{
		"m1", "alpha->beta", "does not have it in its inbox",
		"verdict=SILENT", "connect: connection refused", "https://127.0.0.1:9", "WAITING_PATH",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the timeout does not carry %q:\n%s", want, msg)
		}
	}
}
