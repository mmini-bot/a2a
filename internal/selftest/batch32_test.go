package selftest

// Batch thirty-two, the ceremony's half: the stop a ceremony asks for is the
// local API's stop, on every platform. Windows has no SIGTERM, so the old
// `Process.Signal(syscall.SIGTERM)` never delivered anything there and the code
// fell through to Kill - which the run correctly reported as a failure, making
// the ceremony impossible to pass on Windows at all.
//
// The pair of processes below is how the rule is proved without a platform
// signal. TestMain lets this test binary stand in for the a2a binary in the two
// roles the ceremony needs: `a2a stop`, and a daemon that serves (or refuses)
// the stop endpoint and ignores SIGTERM.
//
// Nothing here names a host binary (/bin/true does not exist on macOS) and
// nothing stands in for the answer: the stop helper performs the same
// POST /local/v1/stop the shipped command performs, so a fixture that cannot
// be asked fails for that reason and not because a stub answered "yes".

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/service"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "stop":
			os.Exit(fakeStopCommand(os.Args[2:]))
		case "fake-daemon":
			os.Exit(fakeDaemonCommand(os.Args[2:]))
		}
	}
	os.Exit(m.Run())
}

// fakeStopCommand is `a2a stop --data-dir <dir> [--no-wait]`: ask the daemon
// through its local API the way the shipped command does. With --no-wait it
// returns as soon as the daemon has answered 202 (the ceremony owns the bound);
// without it, it waits for the pid in A2A-Pid to be gone, as `a2a stop` does.
func fakeStopCommand(args []string) int {
	dir := ""
	noWait := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--data-dir":
			if i+1 < len(args) {
				i++
				dir = args[i]
			}
		case "--no-wait":
			noWait = true
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "a2a stop: --data-dir is required")
		return 2
	}
	c, err := localapi.NewClient(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "a2a stop: %v\n", err)
		return 1
	}
	start := time.Now()
	hdr, err := c.DoResponse("POST", "/local/v1/stop", nil, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "a2a stop: %v\n", err)
		return 1
	}
	pid, _ := atoiHeader(hdr.Get(localapi.HeaderPID))
	if noWait {
		fmt.Printf("asked the daemon (pid %d) to stop; not waiting (--no-wait)\n", pid)
		return 0
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := service.ProcessStart(pid); err != nil {
			fmt.Printf("asked the daemon (pid %d) to stop; it exited after %d ms\n", pid, time.Since(start).Milliseconds())
			return 0
		}
		time.Sleep(25 * time.Millisecond)
	}
	fmt.Fprintf(os.Stderr, "the daemon (pid %d) accepted the stop request but is still running after 10s; it was not killed\n", pid)
	return 1
}

func atoiHeader(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not a number")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

// processAlive asks the platform's process reader, the same one the product
// uses: a pid that exists has a start time.
func processAlive(pid int) bool {
	_, err := service.ProcessStart(pid)
	return err == nil
}

// fakeDaemonCommand is a daemon that serves the local API's stop endpoint and
// ignores SIGTERM on purpose: the ceremony has to ask it, not signal it.
//
//	--dir <dir>    data directory (required)
//	--exit <n>     after answering a stop, exit with n (default 0)
//	--stay         answer the stop and keep running: a daemon that was asked
//	               and did not go
//	--status <n>   answer the stop with HTTP n instead of 202 and keep
//	               running: a daemon that cannot be asked (404 is the older
//	               daemon that does not serve the endpoint)
//	--no-api       write no run files and listen on nothing: a process with no
//	               door to knock on, which is the "no run/api.addr" case
//
// It writes <dir>/via-api when it is asked to stop, so a test can tell "asked
// through the API" from "a stub said yes".
func fakeDaemonCommand(args []string) int {
	var dir string
	var exit, status int
	var stay, noAPI bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dir":
			if i+1 < len(args) {
				i++
				dir = args[i]
			}
		case "--exit":
			if i+1 < len(args) {
				i++
				exit, _ = atoiHeader(args[i])
			}
		case "--status":
			if i+1 < len(args) {
				i++
				status, _ = atoiHeader(args[i])
			}
		case "--stay":
			stay = true
		case "--no-api":
			noAPI = true
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "fake daemon: --dir is required")
		return 2
	}
	// SIGTERM is caught and dropped: a stop that needs a signal is exactly
	// what this fixture must not accept.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, os.Interrupt)

	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if noAPI {
		if err := os.WriteFile(filepath.Join(dir, "no-api"), []byte("up\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	token := strings.Repeat("t", 40)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /local/v1/stop", func(w http.ResponseWriter, r *http.Request) {
		// The operator bearer only, as the real endpoint: the stub reads the
		// token the fixture wrote, or it is not the same door.
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Header().Set(localapi.HeaderPID, itoa(os.Getpid()))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintln(w, `{"stopping":true}`)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if err := os.WriteFile(filepath.Join(dir, "via-api"), []byte("asked\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		if !stay {
			go func() {
				time.Sleep(5 * time.Millisecond)
				os.Exit(exit)
			}()
		}
	})
	// The token lands before the address: NewClient reads both, and a reader
	// that saw the address first could hit a window with no token (batch 32).
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte(token), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(ln.Addr().String()), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = http.Serve(ln, mux)
	return 0
}

// startFakeDaemon starts the fake daemon the way the ceremony starts a real
// one: the node owns the command handle, one goroutine owns Wait, and the exit
// result is the child's own verdict on how it ended. It returns only once both
// run/api.addr and run/api.token are there: a stop helper that reads one and
// not the other would fail for a reason it never meant to test.
func startFakeDaemon(t *testing.T, id, dir string, extra ...string) *node {
	t.Helper()
	return startFakeDaemonReady(t, id, dir, []string{
		filepath.Join(dir, "run", "api.token"),
		filepath.Join(dir, "run", "api.addr"),
	}, extra...)
}

// startDaemonWithoutAnAPI is the same process with no door: it says it is up,
// then nothing answers /local/v1/stop, ever.
func startDaemonWithoutAnAPI(t *testing.T, dir string) *node {
	t.Helper()
	return startFakeDaemonReady(t, "alpha", dir, []string{filepath.Join(dir, "no-api")}, "--no-api")
}

func startFakeDaemonReady(t *testing.T, id, dir string, ready []string, extra ...string) *node {
	t.Helper()
	args := append([]string{"fake-daemon", "--dir", dir}, extra...)
	cmd := exec.Command(os.Args[0], args...)
	n := &node{id: id, dir: dir, done: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the fake daemon: %v", err)
	}
	n.cmd, n.pid = cmd, cmd.Process.Pid
	done := n.done
	go func() { n.exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		all := true
		for _, path := range ready {
			if _, err := os.Stat(path); err != nil {
				all = false
				break
			}
		}
		if all {
			return n
		}
		select {
		case <-n.done:
			t.Fatalf("the fake daemon exited before it served: %v", n.exitErr)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the fake daemon never wrote %v", ready)
	return nil
}

// A daemon that ignores SIGTERM is still asked through the local API and exits
// cleanly. This is the Windows defect in one test: the old code signalled, the
// signal was never delivered there, and the run reported a forced kill.
func TestCeremonyAsksADaemonThatIgnoresSIGTERMThroughTheAPI(t *testing.T) {
	dir := t.TempDir()
	n := startFakeDaemon(t, "alpha", dir)
	c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

	probs := c.stopDaemons()
	if len(probs) != 0 {
		t.Fatalf("an orderly stop through the local API was reported as a finding: %v", probs)
	}
	if _, err := os.Stat(filepath.Join(dir, "via-api")); err != nil {
		t.Fatalf("the daemon was stopped without being asked through its local API: %v", err)
	}
	if n.cmd != nil || n.done != nil {
		t.Fatal("the handle of a child that exited cleanly was not released")
	}
}

// A daemon that cannot be asked is a failure carrying its own words, and the
// process is NOT killed: the ceremony has no escalation on any platform. The
// two ways the mechanism fails to reach a daemon are both exercised - no
// run/api.addr at all, and an endpoint that answers 404 - because neither may
// be reported as "still running" (nothing was asked) or as a stop.
func TestCeremonyDoesNotKillADaemonItCouldNotAsk(t *testing.T) {
	old := stopWait
	stopWait = 100 * time.Millisecond
	defer func() { stopWait = old }()

	cases := []struct {
		name  string
		start func(t *testing.T, dir string) *node
		words string
	}{
		{"no run/api.addr", startDaemonWithoutAnAPI, "api.addr"},
		{"endpoint answers 404", func(t *testing.T, dir string) *node {
			return startFakeDaemon(t, "alpha", dir, "--status", "404")
		}, "does not serve this endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			n := tc.start(t, dir)
			c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

			probs := c.stopDaemons()
			if len(probs) != 1 {
				t.Fatalf("a daemon that could not be asked produced %d findings: %v", len(probs), probs)
			}
			msg := probs[0]
			if !strings.Contains(msg, "could not be asked") || !strings.Contains(msg, "a2a stop") {
				t.Fatalf("the finding does not say the daemon could not be asked: %s", msg)
			}
			if !strings.Contains(msg, tc.words) {
				t.Fatalf("the finding does not carry the daemon's own words (%q): %s", tc.words, msg)
			}
			if strings.Contains(msg, "still running") {
				t.Fatalf("a daemon that was never asked is reported as one that was asked and did not go: %s", msg)
			}
			if strings.Contains(msg, "SIGKILL") {
				t.Fatalf("the finding claims a kill; the ceremony must not kill: %s", msg)
			}
			if !processAlive(n.pid) {
				t.Fatal("the daemon was killed although it was never asked: a stop that needs a kill is a finding, not a fallback")
			}
			if n.cmd == nil || n.done == nil {
				t.Fatal("the handle of a child that was never asked was cleared")
			}
			if err := c.removeWork(); err == nil {
				t.Fatal("the workspace was removed under a child that was never asked to stop")
			}
		})
	}
}

// The two failures are told apart in one test, because that is the whole point
// of the distinction: "we could not ask" and "we asked and it did not go" have
// different fixes, and a finding that prints the same sentence for both sends
// the operator to the wrong log.
func TestStopFindingsTellCannotAskFromDidNotGo(t *testing.T) {
	old := stopWait
	stopWait = 100 * time.Millisecond
	defer func() { stopWait = old }()

	cases := []struct {
		name  string
		start func(t *testing.T, dir string) *node
		asked bool
	}{
		{"cannot ask", startDaemonWithoutAnAPI, false},
		{"asked, did not go", func(t *testing.T, dir string) *node {
			return startFakeDaemon(t, "alpha", dir, "--stay")
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			n := tc.start(t, dir)
			c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

			probs := c.stopDaemons()
			if len(probs) != 1 {
				t.Fatalf("expected exactly one finding, got %d: %v", len(probs), probs)
			}
			msg := probs[0]
			if tc.asked {
				if !strings.Contains(msg, "was asked to stop") || !strings.Contains(msg, "still running") {
					t.Fatalf("an asked daemon that did not go is not reported that way: %s", msg)
				}
				if strings.Contains(msg, "could not be asked") {
					t.Fatalf("an asked daemon is reported as one that could not be asked: %s", msg)
				}
			} else {
				if !strings.Contains(msg, "could not be asked") {
					t.Fatalf("a daemon that was never reached is not reported as such: %s", msg)
				}
				if strings.Contains(msg, "still running") {
					t.Fatalf("a daemon that was never asked is reported as still running: %s", msg)
				}
			}
			if !processAlive(n.pid) {
				t.Fatal("the process was killed; the ceremony has no escalation")
			}
			if n.cmd == nil || n.done == nil {
				t.Fatal("the handle of a child that has not been waited for was cleared")
			}
		})
	}
}

// Asked, and it does not exit: the bound expires, nothing is killed, the
// finding names what the daemon was told, and the handle is kept.
func TestCeremonyKeepsTheHandleOfADaemonThatDidNotExit(t *testing.T) {
	old := stopWait
	stopWait = 100 * time.Millisecond
	defer func() { stopWait = old }()

	dir := t.TempDir()
	n := startFakeDaemon(t, "alpha", dir, "--stay")
	c := &ceremony{root: t.TempDir(), opts: Options{Bin: os.Args[0]}, nodes: []*node{n}}

	probs := c.stopDaemons()
	if len(probs) != 1 {
		t.Fatalf("a daemon that did not exit produced %d findings: %v", len(probs), probs)
	}
	msg := probs[0]
	if !strings.Contains(msg, "was asked to stop") || !strings.Contains(msg, "still running") || !strings.Contains(msg, "it was not killed") {
		t.Fatalf("the finding does not say the daemon was asked, is still running and was not killed: %s", msg)
	}
	if strings.Contains(msg, "could not be asked") {
		t.Fatalf("a daemon that was asked is reported as one that could not be asked: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "via-api")); err != nil {
		t.Fatalf("the daemon was never asked through its local API: %v", err)
	}
	if !processAlive(n.pid) {
		t.Fatal("the daemon was killed although the ceremony does not escalate")
	}
	if n.cmd == nil || n.done == nil {
		t.Fatal("the handle of a child that has not been waited for was cleared")
	}
	if err := c.removeWork(); err == nil {
		t.Fatal("the workspace was removed with a child that had not been waited for")
	}
}

// The rule is greppable: no code path in the ceremony signals or kills a
// daemon, because the next platform has no signal to send either
// (batch thirty-two, item 3). It is the only way to keep it from creeping back.
func TestNoCodePathInTheCeremonySignalsADaemon(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []string{"Process.Signal", "Process.Kill"} {
			if strings.Contains(string(b), call) {
				t.Fatalf("%s calls %s: the ceremony's stop must go through `a2a stop`, which exists on every platform", name, call)
			}
		}
	}
}
