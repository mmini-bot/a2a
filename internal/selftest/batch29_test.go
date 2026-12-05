package selftest

// Batch twenty-nine, the ceremony's half: the children it starts get an
// allow-listed environment, a stop reports a forced kill and keeps an unreaped
// child, the workspace is not removed under a live process, and the delivery
// loop has one absolute deadline.

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// A ceremony is an experiment about a loopback-only boundary. Inheriting the
// operator's environment lets a test variable arm a real outbound dial in the
// daemons it starts, and the ceremony then passes while connections leave the
// machine - the one thing it exists to disprove (item 3).
func TestCeremonyChildrenDoNotInheritTheParentEnvironment(t *testing.T) {
	dir := t.TempDir()
	dump := filepath.Join(dir, "child-env.txt")
	shim := filepath.Join(dir, "a2a-shim.sh")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\n/usr/bin/env > "+dump+"\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(daemon.FaultThirdParty, "1")
	t.Setenv("A2A_DATA_DIR", filepath.Join(dir, "deployment"))
	t.Setenv("A2A_FAULT_DROP_SYNC_RESPONSE", "2")

	rep, err := Run(Options{Work: t.TempDir(), Bin: shim})
	if err == nil {
		t.Fatal("a ceremony whose first child command failed reported success")
	}
	if rep == nil {
		t.Fatal("no report for a failed run")
	}
	b, rerr := os.ReadFile(dump)
	if rerr != nil {
		t.Fatalf("the ceremony never ran a child process, so its environment was never observable: %v", rerr)
	}
	env := string(b)
	for _, leaked := range []string{daemon.FaultThirdParty, daemon.FaultThirdPartyAddr, "A2A_DATA_DIR", "A2A_FAULT_DROP_SYNC_RESPONSE"} {
		if strings.Contains(env, leaked) {
			t.Fatalf("the ceremony's child inherited %s from the parent's environment:\n%s", leaked, env)
		}
	}
	if !strings.Contains(env, "PATH=") {
		t.Fatalf("the child did not get PATH, so it could not run:\n%s", env)
	}
	if home := os.Getenv("HOME"); home != "" && !strings.Contains(env, "HOME="+home) {
		t.Fatalf("the child did not get the parent's HOME (%s):\n%s", home, env)
	}
	// And what it did get is the allow-list, not "everything else". A variable
	// the test set that is not on the list is the canary.
	if strings.Contains(env, "WARDEN_BATCH29_CANARY") {
		t.Fatalf("the child inherited an arbitrary parent variable:\n%s", env)
	}
}

// A process that will not take SIGTERM is no longer a reason to kill it: the
// ceremony asks through the local API and the daemon exits cleanly (batch
// thirty-two, which replaces the forced-kill rule this test used to carry). The
// replacement lives in batch32_test.go:
// TestCeremonyAsksADaemonThatIgnoresSIGTERMThroughTheAPI, plus
// TestCeremonyDoesNotKillADaemonItCouldNotAsk for the case where it cannot be
// asked at all.

// The child's own exit result is part of the stop: a daemon that exits with an
// error after being asked did not stop cleanly (batch twenty-nine, item 6), and
// the ceremony used to discard that result.
func TestStopReportsAChildThatExitedWithAnError(t *testing.T) {
	old := stopWait
	stopWait = 2 * time.Second
	defer func() { stopWait = old }()

	dir := t.TempDir()
	n := startFakeDaemon(t, "alpha", dir, "--exit", "17")
	c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

	probs := c.stopDaemons()
	if len(probs) != 1 || !strings.Contains(probs[0], "exited with an error") {
		t.Fatalf("a child that exited with an error was reported as an orderly stop: %v", probs)
	}
	if !strings.Contains(probs[0], "17") {
		t.Fatalf("the finding does not carry the exit status: %v", probs[0])
	}
}

// A child that was never reaped keeps its handle: clearing it is how cleanup
// concludes a live process is gone (item 4). The daemon is asked through the
// local API - the mechanism that exists - answers 202, and outlives the bound;
// the process is real, so a cleared handle would let the workspace be removed
// under it.
func TestStopRetainsAnUnreapedChild(t *testing.T) {
	old := stopWait
	stopWait = 100 * time.Millisecond
	defer func() { stopWait = old }()

	dir := t.TempDir()
	n := startFakeDaemon(t, "alpha", dir, "--stay")
	c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

	probs := c.stopDaemons()
	if len(probs) != 1 || !strings.Contains(probs[0], "still running") {
		t.Fatalf("an unreaped child was not reported: %v", probs)
	}
	if strings.Contains(probs[0], "could not be asked") {
		t.Fatalf("the daemon was asked and did not go, which is not the same finding: %s", probs[0])
	}
	if n.done == nil || n.cmd == nil {
		t.Fatal("the handle of a child that was never waited for was cleared: the next step would remove the directory under it")
	}
	if !processAlive(n.pid) {
		t.Fatal("the child was killed; a stop that needs a kill is a finding, not a fallback")
	}
	if err := c.removeWork(); err == nil {
		t.Fatal("the workspace was removed with a child that had not been waited for")
	}
}

// The workspace belongs to the run, and it is removed only when every child has
// been waited for (item 4).
func TestWorkspaceIsKeptForAnUnreapedChild(t *testing.T) {
	dir := t.TempDir()
	c := &ceremony{root: dir, nodes: []*node{{id: "alpha", pid: 4242, done: make(chan struct{})}}}
	err := c.removeWork()
	if err == nil {
		t.Fatal("removeWork removed the workspace while a child had not been waited for")
	}
	if !strings.Contains(err.Error(), "4242") {
		t.Fatalf("the refusal does not name the process: %v", err)
	}
	if _, serr := os.Stat(dir); serr != nil {
		t.Fatalf("the workspace was removed anyway: %v", serr)
	}

	// Once the handle is released the same call removes it: the guard is about
	// a live child, not about refusing to clean up.
	c.nodes[0].cmd, c.nodes[0].done = nil, nil
	if err := c.removeWork(); err != nil {
		t.Fatalf("removeWork failed with no child outstanding: %v", err)
	}
	if _, serr := os.Stat(dir); serr == nil {
		t.Fatal("the workspace survived a cleanup with no child outstanding")
	}
}

// Readiness names the child, and a file left by another run is not readiness
// (item 6).
func TestReadinessMustNameThisChild(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(pid int, started string) {
		body := `{"pid":` + itoa(pid) + `,"started":"` + started + `","api_addr":"127.0.0.1:1"}`
		if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &ceremony{}
	n := &node{id: "alpha", dir: dir}

	write(os.Getpid()+1, time.Now().UTC().Format(time.RFC3339))
	if err := c.ready(n, os.Getpid()); err == nil {
		t.Fatal("a readiness signal naming another pid was accepted")
	} else if !strings.Contains(err.Error(), "pid") {
		t.Fatalf("the refusal does not name what did not match: %v", err)
	}

	write(os.Getpid(), "2000-01-01T00:00:00Z")
	if err := c.ready(n, os.Getpid()); err == nil {
		t.Fatal("a readiness signal naming another process start time was accepted")
	} else if !strings.Contains(err.Error(), "start time") {
		t.Fatalf("the refusal does not name the start time: %v", err)
	}

	if err := os.Remove(filepath.Join(dir, "run", "ready.json")); err != nil {
		t.Fatal(err)
	}
	if err := c.ready(n, os.Getpid()); err == nil {
		t.Fatal("a missing readiness signal was accepted")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// One absolute deadline for every request, and a diagnosis budget of its own.
// The old loop took what was left of the deadline once per round and reused it
// for every pending request, so a later item could finish after the deadline;
// after the deadline the diagnosis got a fresh five seconds per request (item
// 8).
func TestWaitForUsesOneDeadlineAndABoundedDiagnosis(t *testing.T) {
	old := diagnoseBudget
	diagnoseBudget = 50 * time.Millisecond
	defer func() { diagnoseBudget = old }()

	hang := startHangingAPI(t)
	from := t.TempDir() // no run files: the sender's diagnosis fails fast
	c := &ceremony{opts: Options{DeliverTimeout: 300 * time.Millisecond}}
	want := []expectation{
		{id: "m1", from: &node{id: "alpha", dir: from}, receiver: &node{id: "beta", dir: hang}, text: "one"},
		{id: "m2", from: &node{id: "alpha", dir: from}, receiver: &node{id: "beta", dir: hang}, text: "two"},
	}
	start := time.Now()
	err := c.waitFor(want, "")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("waitFor reported delivery for two messages that never arrived")
	}
	if !strings.Contains(err.Error(), "m1") || !strings.Contains(err.Error(), "m2") {
		t.Fatalf("the timeout does not name both missing messages: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitFor ran %s against a 300ms deadline: a request was given a window of its own instead of what was left of one deadline", elapsed)
	}
}

// No success after the deadline: the messages are in the inbox, but the run's
// own bound has passed, and a delivery observed past it is not a delivery this
// step may report (item 8). This test also guards the rule against a later
// "it did arrive eventually, so pass it" change.
func TestWaitForDoesNotSucceedAfterItsDeadline(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	serveLocal(t, to, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/local/v1/inbox" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, []localapi.Message{{MsgID: "m1", State: "ACCEPTED", Text: "hello"}})
	})
	c := &ceremony{opts: Options{DeliverTimeout: time.Nanosecond}}
	err := c.waitFor([]expectation{{
		id: "m1", from: &node{id: "alpha", dir: from}, receiver: &node{id: "beta", dir: to}, text: "hello",
	}}, "")
	if err == nil {
		t.Fatal("waitFor reported a delivery after its own deadline had already passed")
	}
	if !strings.Contains(err.Error(), "deadline") && !strings.Contains(err.Error(), "did not arrive") {
		t.Fatalf("the failure does not say the bound was missed: %v", err)
	}
}

// startHangingAPI is a local API that accepts and never answers, so every
// request can only end at its own timeout. It is how a per-request window
// becomes visible as elapsed time.
func startHangingAPI(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}()
		}
	}()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(ln.Addr().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}
