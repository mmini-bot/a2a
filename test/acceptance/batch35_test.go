// Batch thirty-five: `a2a mcp` is the adapter every runtime can use.
//
// These tests speak to the real server the way a client does: a subprocess,
// JSON-RPC frames one per line on its stdin and stdout, nothing else on
// stdout. They also hold the server to the claims that make it usable - the
// tool list is small and not destructive, the server starts only under the
// agent its bearer names (S3), and the read tools answer from the files when a
// daemon that was there at start-up has stopped.

package acceptance

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// mcpBuffer collects the server's stderr from another goroutine.
type mcpBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *mcpBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *mcpBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mcpServer is one `a2a mcp` subprocess.
type mcpServer struct {
	t      *testing.T
	name   string
	cmd    *exec.Cmd
	in     io.WriteCloser
	frames chan []byte
	stderr *mcpBuffer
	id     int
}

// startMCP spawns the server over pipes for one bench host. Identity is
// mandatory (design 2.2), so the host must carry an agent bearer
// (PairOptions{MCPAgent: true}), and the operator bearer is made unreadable
// first - the daemon has already loaded it - because the server refuses to
// start under an account that can open it.
func startMCP(t *testing.T, name string, h *Host) *mcpServer {
	t.Helper()
	if binPath == "" {
		t.Fatalf("%s: a2a binary was not built (see TestMain output)", name)
	}
	if h.MCPToken == "" || h.MCPPrincipal == "" {
		t.Fatalf("%s: host %s has no agent bearer (NewLocalBench with PairOptions{MCPAgent: true})", name, h.Name)
	}
	if err := os.Chmod(filepath.Join(h.Dir, "run", "api.token"), 0o000); err != nil {
		t.Fatalf("%s: seal the operator bearer: %v", name, err)
	}
	// Root (and any uid with CAP_DAC_OVERRIDE) can still open mode 000, so the
	// server would refuse to start for a reason the bench cannot fix. Say so
	// instead of failing every MCP test on such a host.
	if fh, err := os.Open(filepath.Join(h.Dir, "run", "api.token")); err == nil {
		fh.Close()
		if os.Getenv("A2A_REQUIRE_MCP_ACCEPTANCE") != "" {
			t.Fatalf("this account can read mode 000: the MCP identity tests need a non-root bench, and A2A_REQUIRE_MCP_ACCEPTANCE is set")
		}
		t.Skip("this account can read mode 000 (root?): the MCP identity tests need a non-root bench")
	}
	cmd := exec.Command(binPath, "mcp", "--data-dir", h.Dir, "--token-file", h.MCPToken, "--principal", h.MCPPrincipal)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("%s: stdin pipe: %v", name, err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("%s: stdout pipe: %v", name, err)
	}
	buf := &mcpBuffer{}
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: start a2a mcp: %v", name, err)
	}
	s := &mcpServer{t: t, name: name, cmd: cmd, in: in, frames: make(chan []byte, 256), stderr: buf}
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			s.frames <- line
		}
		close(s.frames)
	}()
	t.Cleanup(s.stop)
	return s
}

// stop closes stdin and waits, so a server that never exits is a finding.
func (s *mcpServer) stop() {
	s.in.Close()
	done := make(chan struct{})
	go func() { s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.cmd.Process.Kill()
		<-done
		s.t.Errorf("%s: a2a mcp did not exit after stdin closed; stderr:\n%s", s.name, s.stderr.String())
	}
}

func (s *mcpServer) write(v any) {
	s.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		s.t.Fatalf("%s: marshal: %v", s.name, err)
	}
	if _, err := s.in.Write(append(b, '\n')); err != nil {
		s.t.Fatalf("%s: write frame: %v (stderr: %s)", s.name, err, s.stderr.String())
	}
}

// read returns the next stdout line, or fails naming stderr - an empty stdout
// with a reason on stderr is exactly what the pre-change stub did.
func (s *mcpServer) read(timeout time.Duration) []byte {
	s.t.Helper()
	select {
	case line, ok := <-s.frames:
		if !ok {
			s.t.Fatalf("%s: a2a mcp closed stdout; stderr:\n%s", s.name, s.stderr.String())
		}
		return line
	case <-time.After(timeout):
		s.t.Fatalf("%s: no frame from a2a mcp within %s; stderr:\n%s", s.name, timeout, s.stderr.String())
	}
	return nil
}

// request sends one request and returns its response frame.
func (s *mcpServer) request(method string, params any) map[string]any {
	s.t.Helper()
	s.id++
	id := s.id
	m := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	s.write(m)
	frame := s.read(20 * time.Second)
	var resp map[string]any
	if err := json.Unmarshal(frame, &resp); err != nil {
		s.t.Fatalf("%s: response is not JSON: %q: %v", s.name, frame, err)
	}
	if got, _ := resp["id"].(float64); int(got) != id {
		s.t.Fatalf("%s: response %v does not answer request %d", s.name, resp, id)
	}
	return resp
}

func (s *mcpServer) notify(method string) {
	s.t.Helper()
	s.write(map[string]any{"jsonrpc": "2.0", "method": method})
}

// call runs one tools/call and returns the first text content and isError.
func (s *mcpServer) call(tool string, args map[string]any) (string, bool) {
	s.t.Helper()
	resp := s.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if e, ok := resp["error"]; ok {
		s.t.Fatalf("%s: tools/call %s answered a transport error %v; tool failures belong in the result", s.name, tool, e)
	}
	res, ok := resp["result"].(map[string]any)
	if !ok {
		s.t.Fatalf("%s: tools/call %s has no result object: %v", s.name, tool, resp)
	}
	isErr, _ := res["isError"].(bool)
	blocks, _ := res["content"].([]any)
	if len(blocks) == 0 {
		s.t.Fatalf("%s: tools/call %s returned no content: %v", s.name, tool, res)
	}
	first, _ := blocks[0].(map[string]any)
	text, _ := first["text"].(string)
	return text, isErr
}

// toolNames lists the tool names tools/list reports, in order.
func toolNames(t *testing.T, s *mcpServer) []string {
	t.Helper()
	resp := s.request("tools/list", map[string]any{})
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("%s: tools/list has no result: %v", s.name, resp)
	}
	raw, _ := res["tools"].([]any)
	var names []string
	for _, r := range raw {
		m, _ := r.(map[string]any)
		n, _ := m["name"].(string)
		names = append(names, n)
	}
	return names
}

// mcpBench is the smallest bench an MCP server can start on: two nodes, a
// signed roster and one agent bearer each. The server needs a daemon to verify
// its identity, so a node without one is not a bench for it any more.
func mcpBench(t *testing.T) *Bench {
	return NewLocalBench(t, PairOptions{MCPAgent: true})
}

// digestSession is a whole conversation; every test that asserts stdout is
// frames only runs its digest.
func digestSession(t *testing.T, s *mcpServer) [][]byte {
	t.Helper()
	var frames [][]byte

	send := func(method string, params any, id int) []byte {
		m := map[string]any{"jsonrpc": "2.0", "method": method}
		if id > 0 {
			m["id"] = id
		}
		if params != nil {
			m["params"] = params
		}
		b, _ := json.Marshal(m)
		if _, err := s.in.Write(append(b, '\n')); err != nil {
			t.Fatalf("%s: write: %v", s.name, err)
		}
		return b
	}

	send("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "batch35", "version": "1"},
	}, 1)
	frames = append(frames, s.read(20*time.Second))

	send("notifications/initialized", nil, 0)
	send("tools/list", nil, 2)
	frames = append(frames, s.read(20*time.Second))

	send("ping", nil, 3)
	frames = append(frames, s.read(20*time.Second))

	send("tools/call", map[string]any{"name": "a2a_inbox", "arguments": map[string]any{}}, 4)
	frames = append(frames, s.read(20*time.Second))

	send("tools/call", map[string]any{"name": "no_such_tool", "arguments": map[string]any{}}, 5)
	frames = append(frames, s.read(20*time.Second))

	send("definitely/unknown", nil, 6)
	frames = append(frames, s.read(20*time.Second))
	return frames
}

// TestMCPFrameSession is the frame-level contract: initialize names the
// protocol and itself, tools/list is exactly the four tools, a tools/call
// answers, and the two kinds of error land where they belong.
func TestMCPFrameSession(t *testing.T) {
	t.Parallel()
	s := startMCP(t, "scratch", mcpBench(t).A)

	resp := s.request("initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "batch35", "version": "1"},
	})
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("initialize has no result: %v", resp)
	}
	if pv, _ := res["protocolVersion"].(string); pv == "" {
		t.Errorf("initialize did not report a protocol version: %v", res)
	}
	info, _ := res["serverInfo"].(map[string]any)
	if name, _ := info["name"].(string); name == "" {
		t.Errorf("initialize did not report a server name: %v", res)
	}
	if v, _ := info["version"].(string); v == "" {
		t.Errorf("initialize did not report a server version: %v", res)
	}
	caps, _ := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Errorf("initialize did not report the tools capability: %v", res)
	}
	s.notify("notifications/initialized")

	names := toolNames(t, s)
	want := []string{"a2a_send", "a2a_inbox", "a2a_ack", "a2a_complete", "a2a_guard", "a2a_peers", "a2a_whoami"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("tools/list = %v, want exactly %v", names, want)
	}

	text, isErr := s.call("a2a_inbox", map[string]any{})
	if isErr {
		t.Fatalf("a2a_inbox on a scratch node failed: %s", text)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("a2a_inbox did not return the inbox's JSON rows: %q: %v", text, err)
	}

	// A method nobody implements is a transport error...
	resp = s.request("definitely/unknown", nil)
	e, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("unknown method answered no JSON-RPC error: %v", resp)
	}
	if code, _ := e["code"].(float64); int(code) != -32601 {
		t.Errorf("unknown method error code = %v, want -32601", code)
	}
	// ...while a tool nobody implements is a tool result, because the model
	// reads it.
	text, isErr = s.call("no_such_tool", map[string]any{})
	if !isErr {
		t.Fatalf("unknown tool answered a successful result: %s", text)
	}
}

// TestMCPStdoutIsFramesOnly is the test that keeps the server usable: one
// stray sentence on stdout breaks every client, so every line is parsed.
func TestMCPStdoutIsFramesOnly(t *testing.T) {
	t.Parallel()
	s := startMCP(t, "scratch", mcpBench(t).A)
	frames := digestSession(t, s)
	for i, line := range frames {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			t.Fatalf("frame %d on stdout is blank", i)
		}
		if bytes.ContainsAny(trimmed, "\n\r") {
			t.Fatalf("frame %d carries a line break: %q", i, trimmed)
		}
		var frame map[string]any
		if err := json.Unmarshal(trimmed, &frame); err != nil {
			t.Fatalf("stdout line %d is not JSON: %q: %v (every line must be a frame)", i, trimmed, err)
		}
		if v, _ := frame["jsonrpc"].(string); v != "2.0" {
			t.Fatalf("stdout line %d is not a JSON-RPC frame: %q", i, trimmed)
		}
	}
	// The notification got no reply: five requests, five frames.
	if len(frames) != 6 {
		t.Fatalf("a session of 6 requests produced %d frames", len(frames))
	}
}

// TestMCPToolListHasNoDestructiveVerb holds the surface small: send, read,
// acknowledge, look. Nothing that deletes, signs, rotates or drives a service.
func TestMCPToolListHasNoDestructiveVerb(t *testing.T) {
	t.Parallel()
	s := startMCP(t, "tools", mcpBench(t).A)
	names := toolNames(t, s)
	bad := regexp.MustCompile(`(?i)(delete|remove|key|roster|sign|service)`)
	if len(names) != 7 {
		t.Fatalf("tools/list = %v, want seven tools", names)
	}
	for _, n := range names {
		if bad.MatchString(n) {
			t.Errorf("tool %q names a destructive verb", n)
		}
	}
}

// waitInbox polls one node's inbox through the MCP server until want appears.
func waitInbox(t *testing.T, s *mcpServer, want string, within time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		text, isErr := s.call("a2a_inbox", map[string]any{})
		if isErr {
			t.Fatalf("%s: a2a_inbox failed: %s", s.name, text)
		}
		var rows []map[string]any
		if err := json.Unmarshal([]byte(text), &rows); err != nil {
			t.Fatalf("%s: a2a_inbox returned unreadable rows: %q", s.name, text)
		}
		for _, r := range rows {
			if id, _ := r["msg_id"].(string); id == want {
				return r
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: message %s did not appear in a2a_inbox within %s; last rows: %v", s.name, want, within, rows)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestMCPRoundTripTwoNodes is the adapter's reason to exist: one runtime sends,
// the other reads and acknowledges, all through tool calls.
func TestMCPRoundTripTwoNodes(t *testing.T) {
	bench := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, MCPAgent: true})
	bench.WaitReady()
	a := startMCP(t, "a", bench.A)
	b := startMCP(t, "b", bench.B)

	text, isErr := a.call("a2a_send", map[string]any{"to": "b", "text": "hello through mcp"})
	if isErr {
		t.Fatalf("a2a_send from a failed: %s", text)
	}
	id := strings.TrimSpace(text)
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("a2a_send returned %q, want the message id", text)
	}

	row := waitInbox(t, b, id, 45*time.Second)
	if got, _ := row["text"].(string); got != "hello through mcp" {
		t.Fatalf("a2a_inbox on b returned text %q, want %q", got, "hello through mcp")
	}

	conf, isErr := b.call("a2a_ack", map[string]any{"msg_id": id})
	if isErr {
		t.Fatalf("a2a_ack failed: %s", conf)
	}
	if !strings.Contains(conf, id) {
		t.Errorf("a2a_ack confirmed %q, which does not name %s", conf, id)
	}

	// Taken is not available: the message leaves the inbox.
	after, _ := b.call("a2a_inbox", map[string]any{})
	var rows []map[string]any
	if err := json.Unmarshal([]byte(after), &rows); err != nil {
		t.Fatalf("a2a_inbox after ack returned unreadable rows: %q", after)
	}
	for _, r := range rows {
		if got, _ := r["msg_id"].(string); got == id {
			t.Fatalf("acked message %s is still in the inbox: %v", id, r)
		}
	}

	// a2a_peers is the same rows `a2a peers --json` prints.
	ptext, isErr := b.call("a2a_peers", map[string]any{})
	if isErr {
		t.Fatalf("a2a_peers failed: %s", ptext)
	}
	var peers []map[string]any
	if err := json.Unmarshal([]byte(ptext), &peers); err != nil {
		t.Fatalf("a2a_peers returned unreadable rows: %q", ptext)
	}
	found := false
	for _, p := range peers {
		if name, _ := p["peer"].(string); name == "a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a2a_peers on b does not list a: %v", peers)
	}
}

// TestMCPWorksWithoutDaemon: the read tools read the store, a write says which
// door is missing, and an unreadable directory is a sentence, not a crash.
func TestMCPWorksWithoutDaemon(t *testing.T) {
	bench := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, MCPAgent: true})
	bench.WaitReady()
	id := send(t, bench.A, "--text", "read me from the files")
	b := startMCP(t, "b", bench.B)
	waitInbox(t, b, id, 45*time.Second)

	withDaemon := inboxText(t, b)
	bench.B.KillDaemon()
	without := inboxText(t, b)
	if withDaemon != without {
		t.Fatalf("inbox changed when the daemon stopped:\n with daemon: %s\nfrom files:  %s", withDaemon, without)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(without), &rows); err != nil {
		t.Fatalf("inbox read from the files is not JSON: %q", without)
	}
	if len(rows) == 0 {
		t.Fatalf("inbox read from the files is empty; the message %s should be there", id)
	}

	// Peers without a daemon is the declaration, not a measurement: the row is
	// there, and it says nobody has observed anything.
	ptext, isErr := b.call("a2a_peers", map[string]any{})
	if isErr {
		t.Fatalf("a2a_peers without a daemon failed: %s", ptext)
	}
	var peers []map[string]any
	if err := json.Unmarshal([]byte(ptext), &peers); err != nil {
		t.Fatalf("a2a_peers without a daemon returned unreadable rows: %q", ptext)
	}
	found := false
	for _, p := range peers {
		if name, _ := p["peer"].(string); name == "a" {
			found = true
			if v, _ := p["verdict"].(string); v != "SILENT" {
				t.Errorf("a2a_peers without a daemon claims verdict %q for a, want SILENT (nothing has been observed)", v)
			}
		}
	}
	if !found {
		t.Fatalf("a2a_peers without a daemon does not list a: %v", peers)
	}

	// A write cannot be served from the files, and says so instead of dying.
	text, isErr := b.call("a2a_send", map[string]any{"to": "a", "text": "no daemon here"})
	if !isErr {
		t.Fatalf("a2a_send without a daemon answered success: %s", text)
	}
	if !strings.Contains(strings.ToLower(text), "daemon") {
		t.Errorf("a2a_send without a daemon said %q, which does not name the missing daemon", text)
	}

	// A data directory that is not a node cannot be served: identity is
	// verified before the first frame, and the refusal names the directory
	// instead of answering questions about a node that does not exist.
	missing := filepath.Join(t.TempDir(), "not-a-node")
	cmd := exec.Command(binPath, "mcp", "--data-dir", missing, "--token-file", bench.B.MCPToken, "--principal", bench.B.MCPPrincipal)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("a2a mcp on a missing node exited %v, want 1 (stderr: %s)", err, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("a refused start-up wrote to stdout: %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "not-a-node") {
		t.Errorf("the refusal named %q, which does not say which directory it could not read", errBuf.String())
	}
}

// inboxText is the raw text a2a_inbox returns, for byte-for-byte comparison.
func inboxText(t *testing.T, s *mcpServer) string {
	t.Helper()
	text, isErr := s.call("a2a_inbox", map[string]any{})
	if isErr {
		t.Fatalf("%s: a2a_inbox failed: %s", s.name, text)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(text)); err != nil {
		t.Fatalf("%s: a2a_inbox is not JSON: %q", s.name, text)
	}
	return buf.String()
}
