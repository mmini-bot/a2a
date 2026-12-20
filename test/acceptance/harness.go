// Package acceptance runs the slice-1 acceptance tests (SPEC 10) against real
// a2a processes. With no configuration it stands up its own bench on this
// machine: one a2a binary built from this module, two daemons (A and B) with
// separate data directories and ports on loopback. Nothing is skipped: a test
// whose bench cannot be built fails and says why.
package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/test/acceptance/readiness"
)

// binPath is the a2a binary built once by TestMain; observerPath is the T5
// observer (no A2A code); modRoot is the module directory.
var binPath, observerPath, modRoot string

// buildBinary compiles ./cmd/a2a with CGO disabled into dir.
func buildBinary(dir string) (string, error) {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOMOD: %w", err)
	}
	modRoot = filepath.Dir(strings.TrimSpace(string(out)))
	return goBuild(dir, "a2a", "./cmd/a2a")
}

func goBuild(dir, name, pkg string) (string, error) {
	bin := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Dir = modRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build %s: %v\n%s", pkg, err, b)
	}
	return bin, nil
}

// Host is one a2a node on the local bench.
type Host struct {
	t      *testing.T
	Name   string
	Dir    string
	Listen string // bind address, "" for none
	// Advertised is the roster address when it differs from Listen (SealA).
	Advertised string
	API        string
	Env        []string
	// MCPToken and MCPPrincipal are the agent bearer the MCP tests start the
	// server with (PairOptions.MCPAgent). Empty unless that option is set.
	MCPToken     string
	MCPPrincipal string
	cmd          *exec.Cmd
	done         chan struct{}
	logFile      *os.File
}

// Run executes the a2a CLI against this host's data directory.
func (h *Host) Run(args ...string) (string, string, int) {
	// ARCH-383: a send names its sender. The fixture gives every host one
	// roster-named agent ("<name>-cli") and its bearer, so a bare send in a
	// test does not fail on the missing --from-agent.
	if len(args) > 0 && args[0] == "send" {
		named := false
		for _, a := range args {
			if a == "--from-agent" || strings.HasPrefix(a, "--from-agent=") ||
				a == "--token-file" || strings.HasPrefix(a, "--token-file=") {
				named = true
			}
		}
		if !named {
			args = append(append([]string{}, args...), "--from-agent", h.Name+"-cli")
		}
	}
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), "A2A_DATA_DIR="+h.Dir)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
			se.WriteString(err.Error())
		}
	}
	return so.String(), se.String(), code
}

// MintAgentBearer mints the bearer that names one agent on this host and
// returns its path and canonical principal. It uses the CLI's own mint, so the
// roster check and the file mode are the production ones.
func (h *Host) MintAgentBearer(t *testing.T, agent string) (tokenFile, principal string) {
	t.Helper()
	principal = "agent:" + h.Name + "/" + agent
	so, se, code := h.Run("agent", "token", "--scope", principal, "--json")
	if code != 0 {
		t.Fatalf("%s: mint %s: exit %d: %s", h.Name, principal, code, se)
	}
	var out struct {
		Principal string `json:"principal"`
		Path      string `json:"path"`
	}
	if err := json.Unmarshal([]byte(so), &out); err != nil {
		t.Fatalf("%s: mint %s: unreadable output %q: %v", h.Name, principal, so, err)
	}
	if out.Principal != principal || out.Path == "" {
		t.Fatalf("%s: mint %s returned %+v", h.Name, principal, out)
	}
	return out.Path, out.Principal
}

// MustJSON runs a CLI command with --json and decodes stdout into v.
func (h *Host) MustJSON(v any, args ...string) {
	h.t.Helper()
	so, se, code := h.Run(append(args, "--json")...)
	if code != 0 {
		h.t.Fatalf("%s: a2a %s: exit %d: %s", h.Name, strings.Join(args, " "), code, se)
	}
	if err := json.Unmarshal([]byte(so), v); err != nil {
		h.t.Fatalf("%s: a2a %s: bad JSON %q: %v", h.Name, strings.Join(args, " "), so, err)
	}
}

// StartDaemon launches `a2a daemon` and waits for its local API.
func (h *Host) StartDaemon() {
	h.t.Helper()
	lf, err := os.OpenFile(filepath.Join(h.Dir, "daemon.stderr"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		h.t.Fatal(err)
	}
	h.logFile = lf
	os.Remove(filepath.Join(h.Dir, "run", "api.addr"))
	cmd := exec.Command(binPath, "daemon", "--data-dir", h.Dir)
	cmd.Env = append(os.Environ(), h.Env...)
	cmd.Stdout, cmd.Stderr = lf, lf
	if err := cmd.Start(); err != nil {
		h.t.Fatalf("%s: start daemon: %v", h.Name, err)
	}
	h.cmd, h.done = cmd, make(chan struct{})
	go func() { cmd.Wait(); close(h.done) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-h.done:
			h.t.Fatalf("%s: daemon exited at start-up:\n%s", h.Name, h.LogTail(30))
		default:
		}
		if _, _, code := h.Run("peers"); code == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.t.Fatalf("%s: local API not up after 10 s:\n%s", h.Name, h.LogTail(30))
}

// KillDaemon kills the daemon process hard (no clean stop).
func (h *Host) KillDaemon() {
	if h.cmd == nil {
		return
	}
	h.cmd.Process.Kill()
	<-h.done
	h.cmd = nil
	if h.logFile != nil {
		h.logFile.Close()
	}
}

// LogTail returns the last n lines of the daemon's log.
func (h *Host) LogTail(n int) string {
	b, _ := os.ReadFile(filepath.Join(h.Dir, "log", "a2a.log"))
	if len(b) == 0 {
		b, _ = os.ReadFile(filepath.Join(h.Dir, "daemon.stderr"))
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return h.Name + " log:\n  " + strings.Join(lines, "\n  ")
}

// LogLines returns lines of the daemon's a2a.log containing every substring.
func (h *Host) LogLines(subs ...string) []string {
	b, _ := os.ReadFile(filepath.Join(h.Dir, "log", "a2a.log"))
	var res []string
	for _, l := range strings.Split(string(b), "\n") {
		ok := l != ""
		for _, s := range subs {
			ok = ok && strings.Contains(l, s)
		}
		if ok {
			res = append(res, l)
		}
	}
	return res
}

// Bench is the A, B pair, plus any extra hosts (Hosts includes A and B).
type Bench struct {
	t     *testing.T
	Dir   string
	A, B  *Host
	Hosts []*Host
}

// PairOptions configures a local bench.
type PairOptions struct {
	ListenA, ListenB bool
	EnvA, EnvB       []string
	// AttachRoot is the daemon's A2A_ATTACH_ROOT. Empty means the bench
	// directory, which is where most tests write their file sources; a test
	// that writes its source elsewhere states that directory here.
	AttachRoot string
	// SealA makes inbound to A really unreachable (T2): A's roster entry
	// advertises a loopback port with no listener, and A's own listener binds
	// an ephemeral port (127.0.0.1:0) that is never recorded anywhere, so no
	// node holds an address that reaches it.
	SealA bool
	// SealB does the same for B (T9: a pair can be one-way either way).
	SealB bool
	// DetourA: A really listens on Listen, but its roster entry advertises a
	// different free port (Advertised) that the test controls: closed
	// (refused), a forwarder to Listen (path restored), or a listener that
	// accepts and never answers (hung exchange).
	DetourA bool
	// V1 signs the old envelope - one coordinator signature - instead of the
	// v2 roster the bench signs by default. A fresh node refuses a v1 roster
	// (batch eleven, item 1), so a bench that asks for V1 has to seed each
	// node's store rather than install on it; nothing does today, and the
	// flag is kept for the transition work rather than for ordinary tests.
	V1 bool
	// MCPAgent gives each node one roster-named agent ("<node>-mcp") and
	// mints its bearer, so an `a2a mcp` server can start under the identity
	// contract (design 2.2). Off by default: most benches do not need a
	// second principal, and the roster stays exactly what those tests expect.
	MCPAgent bool
}

var (
	portMu   sync.Mutex
	portUsed = map[int]bool{}
)

// freePort returns a loopback port that is free now and will stay free:
// ports come from 20000-29999, below the OS ephemeral ranges (Linux 32768+,
// macOS and Windows 49152+), so no outbound connection is ever given one, and
// no port is handed out twice in one test process. (Port 0 picks from the
// ephemeral range, and a parallel bench's outbound connection could take the
// port before the daemon binds it.)
func freePort(t *testing.T) string {
	t.Helper()
	portMu.Lock()
	defer portMu.Unlock()
	for i := 0; i < 2000; i++ {
		p := 20000 + mrand.Intn(10000)
		if portUsed[p] {
			continue
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		l.Close()
		portUsed[p] = true
		return fmt.Sprintf("127.0.0.1:%d", p)
	}
	t.Fatal("no free loopback port in 20000-29999")
	return ""
}

// NewLocalBench builds two nodes with a coordinator-signed roster and starts
// both daemons. It fails the test (never skips) if any step fails.
func NewLocalBench(t *testing.T, o PairOptions) *Bench {
	t.Helper()
	b := prepareLocalBench(t, o)
	b.A.StartDaemon()
	b.B.StartDaemon()
	return b
}

// NewLocalBenchN builds n listening nodes with a coordinator-signed roster and
// starts every daemon. It is used by the opt-in multi-peer performance profile;
// ordinary acceptance tests keep using NewLocalBench.
func NewLocalBenchN(t *testing.T, n int, o PairOptions) *Bench {
	t.Helper()
	if n < 2 {
		t.Fatalf("NewLocalBenchN: need at least 2 nodes, got %d", n)
	}
	extra := make([]*Host, 0, n-2)
	for i := 2; i < n; i++ {
		extra = append(extra, &Host{Name: fmt.Sprintf("n%d", i)})
	}
	b := prepareLocalBench(t, o, extra...)
	for _, h := range b.Hosts {
		h.StartDaemon()
	}
	return b
}

// prepareLocalBench installs one signed roster before any daemon starts.
// Extra listening hosts supply a Name and optionally an Advertised address.
// The caller controls which hosts are online and when.
func prepareLocalBench(t *testing.T, o PairOptions, extra ...*Host) *Bench {
	t.Helper()
	if os.Getenv("A2A_BENCH") != "" {
		t.Fatalf("A2A_BENCH is set, but the multi-host bench driver is not built yet (stage 4); unset it to use the local bench")
	}
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	dir := t.TempDir()
	b := &Bench{t: t, Dir: dir}
	keyFile := filepath.Join(dir, "coordinator.key")
	out, err := exec.Command(binPath, "roster", "keygen", "--out", keyFile).Output()
	if err != nil {
		t.Fatalf("roster keygen: %v", err)
	}
	coord := strings.TrimSpace(string(out))
	keyArgs := []string{"--coordinator-key", coord}
	signArgs := []string{"--key", keyFile}
	if !o.V1 {
		mateFile := filepath.Join(dir, "mate.key")
		mo, err := exec.Command(binPath, "roster", "keygen", "--out", mateFile).Output()
		if err != nil {
			t.Fatalf("roster keygen (mate): %v", err)
		}
		offFile := filepath.Join(dir, "recovery.key")
		oo, err := exec.Command(binPath, "roster", "keygen", "--out", offFile).Output()
		if err != nil {
			t.Fatalf("roster keygen (recovery): %v", err)
		}
		keyArgs = append(keyArgs, "--mate-key", strings.TrimSpace(string(mo)), "--recovery-key", strings.TrimSpace(string(oo)))
		signArgs = append(signArgs, "--mate-key", mateFile)
	}
	root := o.AttachRoot
	if root == "" {
		root = dir
	}
	mk := func(h *Host, listen bool, env []string) {
		name := h.Name
		h.t, h.Dir, h.API, h.Env = t, filepath.Join(dir, name), freePort(t), withAttachRoot(env, root)
		args := append([]string{"init", "--data-dir", h.Dir, "--node", name, "--api", h.API}, keyArgs...)
		if name == "a" && o.DetourA {
			h.Listen, h.Advertised = freePort(t), freePort(t)
			args = append(args, "--listen", h.Listen, "--advertise", "https://"+h.Advertised)
		} else if name == "a" && o.SealA || name == "b" && o.SealB {
			h.Advertised = freePort(t) // closed again at once: nothing listens there
			h.Listen = "127.0.0.1:0"
			args = append(args, "--listen", h.Listen, "--advertise", "https://"+h.Advertised)
		} else if listen {
			h.Listen = freePort(t)
			args = append(args, "--listen", h.Listen)
			if h.Advertised != "" {
				args = append(args, "--advertise", "https://"+h.Advertised)
			}
		}
		so, se, code := h.Run(args...)
		if code != 0 {
			t.Fatalf("init %s: exit %d: %s", name, code, se)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".entry.json"), []byte(so), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b.A, b.B = &Host{Name: "a"}, &Host{Name: "b"}
	mk(b.A, o.ListenA, o.EnvA)
	mk(b.B, o.ListenB, o.EnvB)
	for _, h := range extra {
		mk(h, true, h.Env)
	}
	hosts := append([]*Host{b.A, b.B}, extra...)
	b.Hosts = hosts
	var nodes []json.RawMessage
	for _, h := range hosts {
		n := h.Name
		e, _ := os.ReadFile(filepath.Join(dir, n+".entry.json"))
		{
			// The agent must be in the signed roster before a bearer can be
			// minted for it (a2a agent token checks the installed roster).
			// Every host gets a cli agent for sends (ARCH-383); the MCP tests
			// add their own agent on top.
			var entry map[string]any
			if err := json.Unmarshal(e, &entry); err != nil {
				t.Fatalf("read entry for %s: %v", n, err)
			}
			agents := []string{n + "-cli"}
			if o.MCPAgent {
				agents = append(agents, n+"-mcp")
			}
			entry["agents"] = agents
			if e, err = json.Marshal(entry); err != nil {
				t.Fatalf("add agent to entry for %s: %v", n, err)
			}
		}
		nodes = append(nodes, json.RawMessage(e))
	}
	unsigned, _ := json.Marshal(map[string]any{"nodes": nodes})
	os.WriteFile(filepath.Join(dir, "roster.unsigned.json"), unsigned, 0o600)
	signed := filepath.Join(dir, "roster.signed.json")
	signCmd := append([]string{"roster", "sign"}, signArgs...)
	signCmd = append(signCmd, "--in", filepath.Join(dir, "roster.unsigned.json"), "--out", signed, "--data-dir", filepath.Join(dir, "nowhere"))
	if out, err := exec.Command(binPath, signCmd...).CombinedOutput(); err != nil {
		t.Fatalf("roster sign: %v: %s", err, out)
	}
	for _, h := range hosts {
		if _, se, code := h.Run("roster", "install", signed); code != 0 {
			t.Fatalf("roster install on %s: %s", h.Name, se)
		}
		if o.MCPAgent {
			h.MCPToken, h.MCPPrincipal = h.MintAgentBearer(t, h.Name+"-mcp")
		}
		h.MintAgentBearer(t, h.Name+"-cli")
	}
	t.Cleanup(func() {
		for _, h := range hosts {
			if t.Failed() {
				t.Log(h.LogTail(40))
			}
			h.KillDaemon()
		}
	})
	return b
}

// PathInfo mirrors localapi.PathInfo (the fields the tests and the readiness
// report read). It is the readiness package's Peer, so the bench's waiting
// logic and the tests share one definition.
type PathInfo = readiness.Peer

// alive reports whether the daemon process was started and has not exited.
func (h *Host) alive() bool {
	if h.done == nil {
		return false
	}
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

// rosterSeqOnDisk reads a host's current roster seq from its data directory.
func rosterSeqOnDisk(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "roster", "current.json"))
	if err != nil {
		return "unknown (" + err.Error() + ")"
	}
	var r struct {
		Seq uint64 `json:"seq"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "unreadable"
	}
	return strconv.FormatUint(r.Seq, 10)
}

// side takes a snapshot of one host for the readiness checks. It never fails
// the test: a daemon that does not answer is part of what is reported.
func (h *Host) side(withLog bool) readiness.Side {
	s := readiness.Side{Name: h.Name, Alive: h.alive(), RosterSeq: rosterSeqOnDisk(h.Dir)}
	so, se, code := h.Run("peers", "--json")
	if code != 0 {
		s.PeersErr = fmt.Sprintf("a2a peers exited %d: %s", code, strings.TrimSpace(se))
	} else if err := json.Unmarshal([]byte(so), &s.Peers); err != nil {
		s.PeersErr = fmt.Sprintf("a2a peers gave unreadable output: %v", err)
	}
	if withLog {
		s.LogTail = h.LogTail(15)
	}
	return s
}

// WaitReady waits until each listening side has been dialled successfully by
// the other. The wait is bounded by readiness.Bound, which comes from the
// spec's start-up timings (jitter, first probe interval, one sync interval)
// plus slack for a loaded host; see the readiness package for the arithmetic.
// It logs progress about every readiness.LogEvery, and how long the bench took
// when it is ready, so the margin to the bound is visible in every run. A
// daemon that has died fails the wait at once; a timeout fails the test with a
// report on both sides.
func (b *Bench) WaitReady() time.Duration {
	b.t.Helper()
	start := time.Now()
	lastLog := start
	for {
		a, bs := b.A.side(false), b.B.side(false)
		if readiness.Ready(a, bs, b.A.Listen != "", b.B.Listen != "") {
			d := time.Since(start)
			b.t.Logf("bench ready after %s (bound %s); %s; %s", d.Round(time.Millisecond), readiness.Bound,
				readiness.Summary(a), readiness.Summary(bs))
			return d
		}
		elapsed := time.Since(start)
		if !a.Alive || !bs.Alive || elapsed >= readiness.Bound {
			b.t.Fatalf("%s", readiness.Timeout(elapsed, b.A.side(true), b.B.side(true)))
		}
		if time.Since(lastLog) >= readiness.LogEvery {
			b.t.Log(readiness.Progress(elapsed, a, bs))
			lastLog = time.Now()
		}
		time.Sleep(readiness.Poll)
	}
}

// WaitReadyN waits until every host in the bench has dialled every other host
// successfully. It is the multi-peer counterpart of WaitReady and is only used
// by opt-in multi-peer benchmarks.
func (b *Bench) WaitReadyN() time.Duration {
	b.t.Helper()
	if len(b.Hosts) <= 2 {
		return b.WaitReady()
	}
	start := time.Now()
	lastLog := start
	for {
		ready := true
		sides := make([]readiness.Side, 0, len(b.Hosts))
		for _, h := range b.Hosts {
			s := h.side(false)
			sides = append(sides, s)
			if !s.Alive || s.PeersErr != "" || len(s.Peers) != len(b.Hosts)-1 {
				ready = false
				continue
			}
			for _, p := range s.Peers {
				if p.LastDialOK == "" {
					ready = false
					break
				}
			}
		}
		if ready {
			d := time.Since(start)
			b.t.Logf("N-host bench ready after %s: %d hosts", d.Round(time.Millisecond), len(b.Hosts))
			return d
		}
		elapsed := time.Since(start)
		if elapsed >= readiness.Bound {
			var parts []string
			for _, s := range sides {
				parts = append(parts, readiness.Summary(s))
			}
			b.t.Fatalf("N-host bench not ready after %s (bound %s); %s", elapsed.Round(time.Millisecond), readiness.Bound, strings.Join(parts, "; "))
		}
		if time.Since(lastLog) >= readiness.LogEvery {
			parts := make([]string, 0, len(sides))
			for _, s := range sides {
				parts = append(parts, readiness.Summary(s))
			}
			b.t.Logf("waiting for N-host bench: %s of at most %s; %s", elapsed.Round(time.Second), readiness.Bound, strings.Join(parts, "; "))
			lastLog = time.Now()
		}
		time.Sleep(readiness.Poll)
	}
}

// Status mirrors localapi.Status.
type Status struct {
	MsgID         string   `json:"msg_id"`
	State         string   `json:"state"`
	Attempts      int      `json:"attempts"`
	ReceiptStages []string `json:"receipt_stages"`
	Outcome       string   `json:"outcome"`
}

// Message mirrors localapi.Message.
type Message struct {
	MsgID        string `json:"msg_id"`
	From         string `json:"from"`
	Text         string `json:"text"`
	State        string `json:"state"`
	AttemptsSeen int    `json:"attempts_seen"`
}

// StatusOf returns the outbox status of one message on h.
func (h *Host) StatusOf(id string) Status {
	h.t.Helper()
	var s []Status
	h.MustJSON(&s, "status", id)
	if len(s) != 1 {
		h.t.Fatalf("%s: status %s returned %d rows", h.Name, id, len(s))
	}
	return s[0]
}

// WaitState polls until message id reaches one of states or the timeout passes.
func (h *Host) WaitState(id string, timeout time.Duration, states ...string) (Status, time.Duration) {
	h.t.Helper()
	start := time.Now()
	for {
		s := h.StatusOf(id)
		for _, want := range states {
			if s.State == want {
				return s, time.Since(start)
			}
		}
		if time.Since(start) > timeout {
			h.t.Fatalf("%s: %s is %s after %s, want %v", h.Name, id, s.State, timeout, states)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// copyDir copies a data directory (for tamper tests).
func copyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fi.Mode())
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
}

// withAttachRoot gives the bench daemon one attachment root: the bench
// directory. Path attachments are disabled by default (design section 2.8),
// and every file test writes its source inside the bench; an explicit
// A2A_ATTACH_ROOT in the caller's environment wins so a test can still
// exercise a different root or none.
func withAttachRoot(env []string, dir string) []string {
	for _, e := range env {
		if strings.HasPrefix(e, "A2A_ATTACH_ROOT=") {
			return env
		}
	}
	return append(env, "A2A_ATTACH_ROOT="+dir)
}
