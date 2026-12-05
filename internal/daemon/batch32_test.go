package daemon

// Batch thirty-two, the daemon's half: POST /local/v1/stop performs the same
// orderly stop a console SIGTERM and the SCM's Stop control perform, so a
// platform with no SIGTERM (Windows) can still ask for one instead of needing a
// kill.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/service"
)

// startDaemonForStop runs a real daemon and hands back its single exit result,
// its output, and a channel closed when it has gone.
func startDaemonForStop(t *testing.T, dir string) (<-chan error, *bytes.Buffer, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	exit := make(chan error, 1)
	var log bytes.Buffer
	done := make(chan struct{})
	go func() { exit <- Run(ctx, dir, "test", &log); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Errorf("the daemon did not exit within 10 s; output:\n%s", log.String())
		}
	})
	return exit, &log, done
}

func waitRunRecord(t *testing.T, dir string, log *bytes.Buffer, done <-chan struct{}) {
	t.Helper()
	path := service.RunRecordPath(dir)
	addr := filepath.Join(dir, "run", "api.addr")
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		// Both, because the record is written before the address mirror: a
		// reader that stops at the record can still find no door to knock on.
		_, rerr := os.Stat(path)
		_, aerr := os.Stat(addr)
		if rerr == nil && aerr == nil {
			return
		}
		select {
		case <-done:
			t.Fatalf("the daemon exited before writing %s; output:\n%s", path, log.String())
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the daemon never wrote %s; output:\n%s", path, log.String())
}

func readFileTrimmed(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// The stop endpoint answers the bearer rules of the other operator endpoints:
// no token is 401, and another agent's token is a scope refusal, not a stop.
func TestStopEndpointRefusesWithoutTheOperatorToken(t *testing.T) {
	_, b := batch5Cluster(t)
	tokensFor(t, b.dataDir, "claude")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	opTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "api.token"))
	claudeTok := readTokenFile(t, filepath.Join(b.dataDir, "run", "agents", "claude.token"))

	post := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/local/v1/stop", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		b.local(b.apiStop)(rec, req)
		return rec
	}

	if rec := post(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("a stop with no token: HTTP %d (%s), want 401", rec.Code, rec.Body.String())
	}
	rec := post(claudeTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a stop with another agent's token: HTTP %d (%s), want 403", rec.Code, rec.Body.String())
	}
	var e struct {
		Code string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if e.Code != localapi.CodeAgentScope {
		t.Fatalf("a stop with another agent's token was refused as %q, want %q", e.Code, localapi.CodeAgentScope)
	}
	// The operator's token is accepted by the scope rule; this node has no run
	// loop behind it, and the refusal says exactly that instead of pretending
	// to have stopped something.
	rec = post(opTok)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no run loop") {
		t.Fatalf("a stop on a node with no run loop: HTTP %d (%s), want 409 naming the missing run loop", rec.Code, rec.Body.String())
	}
}

// The operator's token is answered 202, the answer names the pid, and the
// daemon then takes its ordinary orderly stop: exit 0, run files removed.
func TestStopEndpointStopsTheDaemon(t *testing.T) {
	dir := batch29Node(t, "127.0.0.1:0")
	exit, log, done := startDaemonForStop(t, dir)
	waitRunRecord(t, dir, log, done)

	c, err := localapi.NewClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", "http://"+c.Addr+"/local/v1/stop", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /local/v1/stop: HTTP %d (%s), want 202", resp.StatusCode, body)
	}
	// The daemon runs in this process, so the pid the answer names is this
	// process's; a reader uses that header to wait for the exit.
	if got, want := resp.Header.Get(localapi.HeaderPID), strconv.Itoa(os.Getpid()); got != want {
		t.Fatalf("A2A-Pid = %q, want this process %q", got, want)
	}
	if !strings.Contains(string(body), `"stopping"`) {
		t.Fatalf("the 202 body does not say what was accepted: %s", body)
	}
	select {
	case err := <-exit:
		if err != nil {
			t.Fatalf("a requested stop ended the daemon with an error: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the daemon did not exit within 30 s of an accepted stop")
	}
	if _, err := os.Stat(service.RunRecordPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("the run record survived an orderly stop: %v", err)
	}
}
