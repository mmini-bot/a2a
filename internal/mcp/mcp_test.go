package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// fixturePrincipal is the agent the fixture bearer names. Its node part is the
// data directory's node id only by convention; the fake daemon is the authority
// on what whoami answers, which is the point of the start-up comparison.
const fixturePrincipal = "agent:scratch/mcp"

// fakeNode is the daemon the tests talk to: a real loopback HTTP server with
// the production client path (run/api.addr, bearer token from the token file,
// status codes). It answers whoami so a server can start, and records what each
// tool asked it, so "scoped to the bearer" is observable rather than assumed.
type fakeNode struct {
	mu          sync.Mutex
	messages    map[string]*localapi.Message
	last        *localapi.CompleteRequest
	lastSend    *localapi.SendRequest
	lastInbox   url.Values
	inbox       []localapi.Message
	who         localapi.Whoami
	whoStatus   int
	inboxStatus int
	inboxCode   string
	foreign     map[string]bool
	ackCalls    int
	sendCalls   int
	// sendStatus/sendCode/sendMsg make the fake refuse a send the way the
	// daemon would, so a refusal's passthrough can be asserted.
	sendStatus int
	sendCode   string
	sendMsg    string
	// completeStatus fails a completion after the guard allowed it.
	completeStatus int
	// token is the only bearer this daemon accepts. Every route checks it,
	// so a passing tool test is evidence that the tool sent the agent
	// bearer and not something else.
	token    string
	lastAuth string
}

// requireOrSkip skips a property this host cannot exercise - unless the runner
// says it must, in which case the gap is a failure, not a green build.
func requireOrSkip(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("A2A_REQUIRE_MCP_ACCEPTANCE") != "" {
		t.Fatalf("%s (A2A_REQUIRE_MCP_ACCEPTANCE is set)", why)
	}
	t.Skip(why)
}

func newFakeNode(t *testing.T) (*fakeNode, Options) {
	t.Helper()
	if runtime.GOOS == "windows" {
		// The fixture's refusals are POSIX: a mode-0400 bearer, a mode-0644
		// bearer, and a mode-000 operator token this account cannot open.
		// os.Chmod on Windows sets none of those, so these tests would be
		// asserting on a mode the platform does not have.
		requireOrSkip(t, "the identity tests use POSIX file modes; run them on Unix")
	}
	token := fixturePrincipal + ":" + strings.Repeat("a", 40)
	f := &fakeNode{
		messages: map[string]*localapi.Message{},
		who:      localapi.Whoami{Scope: fixturePrincipal, Kind: "agent", Node: "scratch", Agent: "mcp"},
		foreign:  map[string]bool{},
		token:    token,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/local/v1/complete", f.handleComplete)
	mux.HandleFunc("/local/v1/ack", f.handleAck)
	mux.HandleFunc("/local/v1/send", f.handleSend)
	mux.HandleFunc("/local/v1/inbox", f.handleInbox)
	mux.HandleFunc("/local/v1/whoami", f.handleWhoami)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatalf("mkdir run: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(srv.Listener.Addr().String()), 0o600); err != nil {
		t.Fatalf("write api.addr: %v", err)
	}
	// The daemon has loaded this at start-up; the server under test must not
	// be able to open it, which is the operator-token guard's whole point.
	opToken := filepath.Join(dir, "run", "api.token")
	if err := os.WriteFile(opToken, []byte("operator-token"), 0o600); err != nil {
		t.Fatalf("write api.token: %v", err)
	}
	if err := os.Chmod(opToken, 0o000); err != nil {
		t.Fatalf("chmod api.token: %v", err)
	}
	// The gate these tests rely on is "this account cannot read the file".
	// Root (and a uid with CAP_DAC_OVERRIDE) can, so there is nothing to
	// test there; say so instead of failing every start-up.
	if fh, err := os.Open(opToken); err == nil {
		fh.Close()
		requireOrSkip(t, "this account can read mode 000 (root?): the operator-token gate is a non-root check")
	}
	tokenPath := filepath.Join(dir, "mcp.token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write mcp token: %v", err)
	}
	return f, Options{DataDir: dir, TokenFile: tokenPath, Principal: fixturePrincipal, Version: "test"}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, localapi.Error{Code: code, Message: message})
}

// authorized is the daemon's own rule: the bearer must be the one this fake
// node was given. Without it the tests could not tell which token the server
// used, and "the bearer is used" would be an assumption.
func (f *fakeNode) authorized(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	f.lastAuth = r.Header.Get("Authorization")
	ok := f.lastAuth == "Bearer "+f.token
	f.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "bad or missing token")
		return false
	}
	return true
}

func (f *fakeNode) handleWhoami(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.whoStatus != 0 {
		writeErr(w, f.whoStatus, "UNAUTHORIZED", "bad or missing token")
		return
	}
	writeJSON(w, http.StatusOK, f.who)
}

func (f *fakeNode) handleInbox(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastInbox = r.URL.Query()
	if f.inboxStatus != 0 {
		code := f.inboxCode
		if code == "" {
			code = "INTERNAL"
		}
		writeErr(w, f.inboxStatus, code, "inbox is broken")
		return
	}
	rows := f.inbox
	if rows == nil {
		rows = []localapi.Message{}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (f *fakeNode) handleSend(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	var req localapi.SendRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, localapi.CodeBadRequest, err.Error())
		return
	}
	f.mu.Lock()
	f.lastSend = &req
	f.sendCalls++
	status, code, msg := f.sendStatus, f.sendCode, f.sendMsg
	f.mu.Unlock()
	if status != 0 {
		writeErr(w, status, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, localapi.SendResponse{MsgID: "m-sent"})
}

func (f *fakeNode) handleAck(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	var req localapi.AckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, localapi.CodeBadRequest, err.Error())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ackCalls++
	if f.foreign[req.MsgID] {
		writeErr(w, http.StatusForbidden, localapi.CodeAgentScope, "this bearer is scoped to agent \"mcp\" and cannot ack a message for another agent")
		return
	}
	writeJSON(w, http.StatusOK, localapi.Message{MsgID: req.MsgID, State: "TAKEN"})
}

func (f *fakeNode) handleComplete(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	var req localapi.CompleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, localapi.CodeBadRequest, err.Error())
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	if f.completeStatus >= 500 {
		writeErr(w, f.completeStatus, "INTERNAL", "the completion could not be stored")
		return
	}
	if f.foreign[req.MsgID] {
		writeErr(w, http.StatusForbidden, localapi.CodeAgentScope, "this bearer is scoped to agent \"mcp\" and cannot complete a message for another agent")
		return
	}
	m, ok := f.messages[req.MsgID]
	if !ok {
		writeErr(w, http.StatusNotFound, localapi.CodeNotFound, "no inbox message "+req.MsgID)
		return
	}
	if m.State == "COMPLETED" {
		writeErr(w, http.StatusConflict, localapi.CodeConflict, "message "+req.MsgID+" is COMPLETED")
		return
	}
	m.State = "COMPLETED"
	writeJSON(w, http.StatusOK, localapi.Message{MsgID: req.MsgID, State: "COMPLETED"})
}

// toolCallFrame builds one tools/call request line.
func toolCallFrame(t *testing.T, id int, name string, args map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	return string(b)
}

// runFrames feeds the frames through Serve and decodes every output line. A
// line that is not a JSON object fails the test: that is exactly the stray
// byte the frame stream may not carry.
func runFrames(t *testing.T, opts Options, frames ...string) ([]map[string]any, string) {
	t.Helper()
	in := strings.NewReader(strings.Join(frames, "\n") + "\n")
	var out, stderr bytes.Buffer
	opts.Stderr = &stderr
	if err := Serve(in, &out, opts); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var decoded []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		var frame map[string]any
		if err := json.Unmarshal([]byte(line), &frame); err != nil {
			t.Fatalf("stdout line is not a JSON frame: %q: %v", line, err)
		}
		decoded = append(decoded, frame)
	}
	return decoded, stderr.String()
}

// toolOutcome reads the tools/call result shape out of one response frame.
func toolOutcome(t *testing.T, frame map[string]any) (isError bool, text string) {
	t.Helper()
	res, ok := frame["result"].(map[string]any)
	if !ok {
		t.Fatalf("frame has no result object: %v", frame)
	}
	isError, _ = res["isError"].(bool)
	blocks, _ := res["content"].([]any)
	if len(blocks) == 0 {
		t.Fatalf("result has no content blocks: %v", res)
	}
	block, _ := blocks[0].(map[string]any)
	text, _ = block["text"].(string)
	return isError, text
}

func TestCompleteSuccess(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	script := fakeHelper(t, "echo ALLOW")
	t.Setenv("A2A_GUARD_CMD", script)

	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "all tests pass"}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{"to": "b", "in_reply_to": "m-1", "text": "all tests pass"}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "done", "text": "all tests pass",
		}),
	)
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3", len(frames))
	}
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("guard failed: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("guarded reply failed: %s", text)
	}
	isErr, text := toolOutcome(t, frames[2])
	if isErr {
		t.Fatalf("completion was reported as a tool error: %s", text)
	}
	for _, want := range []string{"m-1", "COMPLETED", "outcome done"} {
		if !strings.Contains(text, want) {
			t.Fatalf("confirmation %q does not mention %q", text, want)
		}
	}
	if f.last == nil || f.last.Text != "all tests pass" || f.last.Outcome != "done" {
		t.Fatalf("daemon saw %+v, want the conclusion and outcome carried through", f.last)
	}
	if f.messages["m-1"].State != "COMPLETED" {
		t.Fatalf("message state on the fake node is %q, want COMPLETED", f.messages["m-1"].State)
	}

	// Empty text is refused before the daemon is asked: a completion without
	// a conclusion is a second ack, which is the bug this tool exists to end.
	f.messages["m-2"] = &localapi.Message{MsgID: "m-2", State: "TAKEN"}
	f.inbox = append(f.inbox, localapi.Message{MsgID: "m-2", State: "AVAILABLE"})
	frames, _ = runFrames(t, opts, toolCallFrame(t, 4, "a2a_complete", map[string]any{
		"msg_id": "m-2", "outcome": "done", "text": "   ",
	}))
	isErr, text = toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, `"text" is required`) {
		t.Fatalf("empty text was not refused: isError=%v text=%q", isErr, text)
	}
	if f.messages["m-2"].State != "TAKEN" {
		t.Fatalf("empty-text completion changed the message to %q", f.messages["m-2"].State)
	}
}

func TestCompleteUnknownID(t *testing.T) {
	f, opts := newFakeNode(t)
	// The row is in the bearer's inbox (so the ownership check passes) but
	// the fake daemon has no such message to complete. A rejected completion
	// with empty text needs no ALLOW, so the daemon's 404 is what is tested.
	f.inbox = []localapi.Message{{MsgID: "ghost-42", State: "AVAILABLE"}}
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
		"msg_id": "ghost-42", "outcome": "rejected", "text": "",
	}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr {
		t.Fatalf("unknown id was reported as success: %q", text)
	}
	if !strings.Contains(text, "ghost-42") {
		t.Fatalf("tool error does not name the unknown id: %q", text)
	}
}

func TestCompleteTwice(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	script := fakeHelper(t, "echo ALLOW")
	t.Setenv("A2A_GUARD_CMD", script)
	call := toolCallFrame(t, 3, "a2a_complete", map[string]any{
		"msg_id": "m-1", "outcome": "done", "text": "finished",
	})
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "finished"}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{"to": "b", "in_reply_to": "m-1", "text": "finished"}),
		call,
		strings.Replace(call, `"id":3`, `"id":4`, 1),
	)
	if len(frames) != 4 {
		t.Fatalf("got %d frames, want 4", len(frames))
	}
	if isErr, text := toolOutcome(t, frames[2]); isErr {
		t.Fatalf("first completion failed: %s", text)
	}
	isErr, text := toolOutcome(t, frames[3])
	if !isErr {
		t.Fatalf("second completion was reported as success: %q", text)
	}
	if !strings.Contains(strings.ToLower(text), "already completed") {
		t.Fatalf("second completion does not say already completed: %q", text)
	}
}

// fakeHelper writes a shell helper into its own directory and returns its
// path. The scripts are executed, so the resolution and argument pass-through
// are the real ones.
func fakeHelper(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "a2a-mem-fake")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatalf("write fake helper: %v", err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatalf("chmod fake helper: %v", err)
	}
	return path
}

func TestGuardVerdicts(t *testing.T) {
	t.Run("allow", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
		dir := opts.DataDir
		argsFile := filepath.Join(t.TempDir(), "args")
		stdinFile := filepath.Join(t.TempDir(), "stdin")
		script := fakeHelper(t, `printf '%s\n' "$@" > "$ARGS_FILE"
cat > "$STDIN_FILE"
echo ALLOW`)
		t.Setenv("A2A_GUARD_CMD", script)
		t.Setenv("ARGS_FILE", argsFile)
		t.Setenv("STDIN_FILE", stdinFile)
		t.Setenv("A2A_MEM_DB", "/tmp/guard-memory.db")

		const draft = "here is the answer"
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{
			"msg_id": "m-9", "check_text": draft,
		}))
		isErr, text := toolOutcome(t, frames[0])
		if isErr {
			t.Fatalf("ALLOW came back as an error: %q", text)
		}
		if text != "ALLOW" {
			t.Fatalf("allow text = %q, want ALLOW", text)
		}
		raw, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("helper did not record its arguments: %v", err)
		}
		joined := string(raw)
		for _, want := range []string{"guard", "--msg-id", "m-9", "--data-dir", dir,
			"--db", "/tmp/guard-memory.db", "--check-text-file", "-"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("helper args %q do not contain %q", joined, want)
			}
		}
		for _, line := range strings.Split(joined, "\n") {
			if line == "--check-text" {
				t.Fatalf("the draft was passed on argv: %q", joined)
			}
		}
		if strings.Contains(joined, draft) {
			t.Fatalf("the draft appears in the helper argv: %q", joined)
		}
		gotStdin, err := os.ReadFile(stdinFile)
		if err != nil {
			t.Fatalf("helper did not record stdin: %v", err)
		}
		if string(gotStdin) != draft {
			t.Fatalf("helper stdin = %q, want the exact draft %q", gotStdin, draft)
		}
	})

	t.Run("deny", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
		script := fakeHelper(t, `echo 'DENY R6: budget spent for thread t-3'
exit 3`)
		t.Setenv("A2A_GUARD_CMD", script)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-9", "check_text": "a draft"}))
		isErr, text := toolOutcome(t, frames[0])
		if !isErr {
			t.Fatalf("DENY came back as a success: %q", text)
		}
		if text != "DENY R6: budget spent for thread t-3" {
			t.Fatalf("DENY text was not verbatim: %q", text)
		}
	})

	t.Run("unevaluable", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
		script := fakeHelper(t, `echo 'message store not found under /nope' >&2
exit 2`)
		t.Setenv("A2A_GUARD_CMD", script)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-9", "check_text": "a draft"}))
		isErr, text := toolOutcome(t, frames[0])
		if !isErr {
			t.Fatalf("exit 2 came back as permission: %q", text)
		}
		if !strings.Contains(text, "GUARD_UNEVALUABLE") || !strings.Contains(text, "message store not found") {
			t.Fatalf("unevaluable text = %q", text)
		}
	})

	t.Run("missing helper", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
		missing := filepath.Join(t.TempDir(), "no-such-a2a-mem")
		t.Setenv("A2A_GUARD_CMD", missing)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-9", "check_text": "a draft"}))
		isErr, text := toolOutcome(t, frames[0])
		if !isErr {
			t.Fatalf("missing helper came back as permission: %q", text)
		}
		if !strings.Contains(text, missing) || !strings.Contains(text, "A2A_GUARD_CMD") {
			t.Fatalf("missing-helper text does not name the path and the override: %q", text)
		}
	})
}

func TestGuardDenyIsToolErrorNotTransportError(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
	script := fakeHelper(t, `echo 'DENY R4: two replies in the window'
exit 3`)
	t.Setenv("A2A_GUARD_CMD", script)
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-9", "check_text": "a draft"}),
		`{"jsonrpc":"2.0","id":2,"method":"no/such/method"}`,
	)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2", len(frames))
	}
	// The DENY is a tool result: result, isError true, no JSON-RPC error.
	if _, hasErr := frames[0]["error"]; hasErr {
		t.Fatalf("DENY was sent as a JSON-RPC error object: %v", frames[0])
	}
	isErr, text := toolOutcome(t, frames[0])
	if !isErr {
		t.Fatalf("DENY result has isError false: %q", text)
	}
	if text != "DENY R4: two replies in the window" {
		t.Fatalf("DENY text = %q", text)
	}
	// A real transport fault keeps the other shape: no result, error object.
	if _, hasResult := frames[1]["result"]; hasResult {
		t.Fatalf("unknown method was reported as a tool result: %v", frames[1])
	}
	if _, hasErr := frames[1]["error"]; !hasErr {
		t.Fatalf("unknown method has no JSON-RPC error: %v", frames[1])
	}
}

func TestEveryToolHasMCPAnnotations(t *testing.T) {
	want := map[string]struct{ ro, dest, idem, open bool }{
		"a2a_send":     {false, false, false, true},
		"a2a_inbox":    {true, false, true, false},
		"a2a_ack":      {false, false, false, false},
		"a2a_complete": {false, false, false, false},
		"a2a_guard":    {false, true, false, false},
		"a2a_peers":    {true, false, true, false},
		"a2a_whoami":   {true, false, true, false},
	}
	defs := toolDefs()
	if len(defs) != len(want) {
		t.Fatalf("got %d tools, want %d", len(defs), len(want))
	}
	for _, d := range defs {
		name, _ := d["name"].(string)
		a, ok := d["annotations"].(map[string]any)
		if !ok {
			t.Fatalf("%s has no annotations", name)
		}
		exp, ok := want[name]
		if !ok {
			t.Fatalf("unexpected tool %q", name)
		}
		for key, wantVal := range map[string]bool{"readOnlyHint": exp.ro, "destructiveHint": exp.dest, "idempotentHint": exp.idem, "openWorldHint": exp.open} {
			got, ok := a[key].(bool)
			if !ok || got != wantVal {
				t.Errorf("%s annotations[%s] = %v (%T), want %v", name, key, a[key], a[key], wantVal)
			}
		}
	}
}

func TestStdoutStaysPureJSONRPC(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-9", State: "AVAILABLE"}}
	script := fakeHelper(t, `echo 'diagnostic: helper tracing this run' >&2
echo 'a second stderr line' >&2
echo ALLOW`)
	t.Setenv("A2A_GUARD_CMD", script)
	frames, stderr := runFrames(t, opts,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		toolCallFrame(t, 3, "a2a_guard", map[string]any{"msg_id": "m-9", "check_text": "a draft"}),
	)
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3 (one per request): %v", len(frames), frames)
	}
	for i, frame := range frames {
		if frame["jsonrpc"] != "2.0" {
			t.Fatalf("frame %d is not a JSON-RPC frame: %v", i, frame)
		}
	}
	result, _ := frames[1]["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	var names []string
	for _, raw := range tools {
		def, _ := raw.(map[string]any)
		names = append(names, fmt.Sprint(def["name"]))
	}
	want := []string{"a2a_send", "a2a_inbox", "a2a_ack", "a2a_complete", "a2a_guard", "a2a_peers", "a2a_whoami"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("tools/list = %v, want %v", names, want)
	}
	if isErr, text := toolOutcome(t, frames[2]); isErr || text != "ALLOW" {
		t.Fatalf("guard result = (isError=%v, %q), want ALLOW", isErr, text)
	}
	// The helper's stderr must not have been forwarded to the server's frame
	// stream; the decoded frames above are the proof. stderr is where the
	// server's own notes belong, and it is never stdout.
	_ = stderr
}
