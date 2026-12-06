package mcp

// The identity subset of the ARCH-340 tests (design 2.11, tests 12-21): the
// server refuses to start unless the bearer and --principal agree, whoami
// reports the bearer, and no tool lets the caller name a sender or read
// another agent's queue.
//
// Every "the daemon was not asked" assertion is made against the fake node's
// recorded request, not against a message: a refusal before the call is the
// property, and a refusal after it would still be a call.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// startError runs the server with the given options and returns the start-up
// error and everything it wrote to stdout. A start-up that succeeds is a test
// failure: these cases are all refusals, and a refusal that still serves frames
// is the bug.
func startError(t *testing.T, opts Options) (error, string) {
	t.Helper()
	var out bytes.Buffer
	err := Serve(strings.NewReader(""), &out, opts)
	if err == nil {
		t.Fatalf("the server started; want a start-up refusal")
	}
	return err, out.String()
}

func TestStartupFailsWithoutTokenOrPrincipal(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, opts *Options)
		want   string
	}{
		{
			name:   "no token file flag",
			mutate: func(t *testing.T, o *Options) { o.TokenFile = "" },
			want:   "--token-file",
		},
		{
			name:   "no principal",
			mutate: func(t *testing.T, o *Options) { o.Principal = "" },
			want:   "--principal",
		},
		{
			name: "token file missing",
			mutate: func(t *testing.T, o *Options) {
				o.TokenFile = filepath.Join(o.DataDir, "no-such.token")
			},
			want: "does not exist",
		},
		{
			name: "token file empty",
			mutate: func(t *testing.T, o *Options) {
				if err := os.WriteFile(o.TokenFile, nil, 0o600); err != nil {
					t.Fatalf("truncate token file: %v", err)
				}
			},
			want: "is empty",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, opts := newFakeNode(t)
			c.mutate(t, &opts)
			err, stdout := startError(t, opts)
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("start-up error %q does not name %q", err, c.want)
			}
			if stdout != "" {
				t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
			}
		})
	}
}

func TestStartupFailsOnBrokenToken(t *testing.T) {
	f, opts := newFakeNode(t)
	f.whoStatus = 401
	err, stdout := startError(t, opts)
	if !strings.Contains(err.Error(), "did not accept the bearer") || !strings.Contains(err.Error(), "UNAUTHORIZED") {
		t.Fatalf("a 401 at whoami produced %q, which does not name the refused bearer", err)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
}

func TestStartupFailsOnPrincipalMismatch(t *testing.T) {
	f, opts := newFakeNode(t)
	f.who = localapi.Whoami{Scope: "agent:scratch/other", Kind: "agent", Node: "scratch", Agent: "other"}
	err, stdout := startError(t, opts)
	if !strings.Contains(err.Error(), "scoped to") || !strings.Contains(err.Error(), "other") {
		t.Fatalf("a bearer for another principal produced %q, which does not name the mismatch", err)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
}

func TestStartupFailsOnWrongKind(t *testing.T) {
	f, opts := newFakeNode(t)
	f.who = localapi.Whoami{Scope: "operator", Kind: "operator", Agent: "operator"}
	err, stdout := startError(t, opts)
	if !strings.Contains(err.Error(), "not an agent token") {
		t.Fatalf("an operator bearer produced %q, which does not say the kind is wrong", err)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
}

// TestStartupFailsWhenOperatorTokenReadable is the unit test of the check
// function on its default path (design 2.11, test 16). It asserts the
// diagnostic with the error because the operator's next step is the point:
// the refusal has to say which file and what state it must be in.
func TestStartupFailsWhenOperatorTokenReadable(t *testing.T) {
	_, opts := newFakeNode(t)
	opToken := filepath.Join(opts.DataDir, "run", "api.token")
	if err := os.Chmod(opToken, 0o400); err != nil {
		t.Fatalf("chmod operator token readable: %v", err)
	}
	if err := operatorTokenProblem(opts.DataDir); err == nil {
		t.Fatal("a readable operator bearer was not refused")
	} else {
		msg := err.Error()
		for _, want := range []string{"operator bearer", opToken, "mode 000"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("the diagnostic %q does not name %q", msg, want)
			}
		}
	}
	// The same check through the whole start-up: the identity is otherwise
	// valid, and the readable operator bearer is still the refusal.
	_, stdout := startError(t, opts)
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
	if err := os.Chmod(opToken, 0o000); err != nil {
		t.Fatalf("chmod operator token unreadable: %v", err)
	}
	if err := operatorTokenProblem(opts.DataDir); err != nil {
		t.Fatalf("an unreadable operator bearer was refused: %v", err)
	}
	// No operator bearer at all is the same answer as one this account may
	// not open: there is nothing to protect.
	missing := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(missing, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := operatorTokenProblem(filepath.Dir(missing)); err != nil {
		t.Fatalf("a node with no operator token was refused: %v", err)
	}
}

func TestTokenFilePermissionsRefused(t *testing.T) {
	_, opts := newFakeNode(t)
	if err := os.Chmod(opts.TokenFile, 0o644); err != nil {
		t.Fatalf("chmod token file: %v", err)
	}
	err, stdout := startError(t, opts)
	msg := err.Error()
	if !strings.Contains(msg, "0644") {
		t.Fatalf("the refusal %q does not name the mode the operator must fix", msg)
	}
	if !strings.Contains(msg, "0400 or 0600") {
		t.Fatalf("the refusal %q does not say which modes are accepted", msg)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
}

func TestWhoamiReturnsBearerScope(t *testing.T) {
	_, opts := newFakeNode(t)
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_whoami", map[string]any{}))
	isErr, text := toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("a2a_whoami failed: %s", text)
	}
	var who struct {
		Scope   string `json:"scope"`
		Kind    string `json:"kind"`
		Node    string `json:"node"`
		Agent   string `json:"agent"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(text), &who); err != nil {
		t.Fatalf("a2a_whoami did not return JSON: %q: %v", text, err)
	}
	if who.Scope != fixturePrincipal || who.Kind != "agent" || who.Node != "scratch" || who.Agent != "mcp" {
		t.Fatalf("a2a_whoami = %+v, want the bearer's scope %s", who, fixturePrincipal)
	}
	if who.Version != "test" {
		t.Fatalf("a2a_whoami version = %q, want the server's version", who.Version)
	}
}

func TestSendUsesBearerAgentAndRefusesFromAgentArg(t *testing.T) {
	f, opts := newFakeNode(t)

	// A from_agent argument is refused before the daemon is asked, whatever
	// its value: the sender is the bearer's agent, not a typed name.
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
		"to": "b", "text": "hello", "from_agent": "someone-else",
	}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "AGENT_SCOPE") {
		t.Fatalf("from_agent produced (isError=%v, %q), want an AGENT_SCOPE refusal", isErr, text)
	}
	if f.lastSend != nil {
		t.Fatalf("a refused from_agent still reached the daemon: %+v", f.lastSend)
	}

	// With no from_agent the send goes through, and the request carries no
	// sender: the daemon derives it from the bearer.
	frames, _ = runFrames(t, opts, toolCallFrame(t, 2, "a2a_send", map[string]any{
		"to": "b", "text": "hello",
	}))
	isErr, text = toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("a2a_send failed: %s", text)
	}
	if text != "m-sent" {
		t.Fatalf("a2a_send returned %q, want the message id", text)
	}
	if f.lastSend == nil || f.lastSend.To != "b" {
		t.Fatalf("the daemon saw %+v, want the send", f.lastSend)
	}
	if f.lastSend.FromAgent != "" {
		t.Fatalf("the tool supplied from_agent %q; the daemon must derive it from the bearer", f.lastSend.FromAgent)
	}
}

func TestInboxDefaultAndAllAndStaleAreScoped(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}

	// The default sends no agent filter: the daemon scopes the answer to the
	// bearer. Adding one would be the server claiming an identity of its own.
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_inbox", map[string]any{}))
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("a2a_inbox failed: %s", text)
	}
	if f.lastInbox == nil {
		t.Fatal("a2a_inbox did not reach the daemon")
	}
	if got := f.lastInbox.Get("agent"); got != "" {
		t.Fatalf("the default inbox sent agent=%q, want no filter", got)
	}
	if f.lastInbox.Get("all") != "" || f.lastInbox.Get("stale") != "" {
		t.Fatalf("the default inbox sent all/stale: %v", f.lastInbox)
	}

	// all and stale are the same bearer's rows, not everyone's.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 2, "a2a_inbox", map[string]any{"all": true}))
	if f.lastInbox == nil || f.lastInbox.Get("all") != "1" || f.lastInbox.Get("agent") != "" {
		t.Fatalf("inbox all sent %v, want all=1 and no agent filter", f.lastInbox)
	}
	_ = frames
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 3, "a2a_inbox", map[string]any{"stale": true}))
	if f.lastInbox == nil || f.lastInbox.Get("stale") != "1" || f.lastInbox.Get("agent") != "" {
		t.Fatalf("inbox stale sent %v, want stale=1 and no agent filter", f.lastInbox)
	}
	_ = frames

	// A foreign agent is refused before the call, even with all/stale.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 4, "a2a_inbox", map[string]any{"agent": "other", "all": true}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "AGENT_SCOPE") {
		t.Fatalf("a foreign agent produced (isError=%v, %q), want an AGENT_SCOPE refusal", isErr, text)
	}
	if f.lastInbox != nil {
		t.Fatalf("a refused foreign agent still reached the daemon: %v", f.lastInbox)
	}

	// Naming this bearer's own agent is allowed and travels as the filter.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 5, "a2a_inbox", map[string]any{"agent": "mcp"}))
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("a2a_inbox for the bearer's own agent failed: %s", text)
	}
	if f.lastInbox == nil || f.lastInbox.Get("agent") != "mcp" {
		t.Fatalf("inbox agent=mcp sent %v, want the bearer's own filter", f.lastInbox)
	}
}

func TestForeignMsgIDRefusedForAckCompleteGuard(t *testing.T) {
	f, opts := newFakeNode(t)
	f.foreign["m-foreign"] = true
	f.inbox = []localapi.Message{{MsgID: "m-mine", State: "AVAILABLE"}}

	// ack and complete are refused by the daemon, whose scope is the bearer.
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_ack", map[string]any{"msg_id": "m-foreign"}),
		toolCallFrame(t, 2, "a2a_complete", map[string]any{"msg_id": "m-foreign", "outcome": "done", "text": "x"}),
	)
	for i, name := range []string{"a2a_ack", "a2a_complete"} {
		if isErr, text := toolOutcome(t, frames[i]); !isErr || !strings.Contains(text, "AGENT_SCOPE") {
			t.Fatalf("%s on a foreign id = (isError=%v, %q), want AGENT_SCOPE", name, isErr, text)
		}
	}

	// The guard helper reads the whole store, so the server itself must
	// refuse a msg id that is not in the bearer's inbox. The stub would
	// answer ALLOW; the marker proves it never ran.
	marker := filepath.Join(t.TempDir(), "ran")
	script := fakeHelper(t, "echo ran > "+marker+"\necho ALLOW")
	t.Setenv("A2A_GUARD_CMD", script)
	frames, _ = runFrames(t, opts, toolCallFrame(t, 3, "a2a_guard", map[string]any{"msg_id": "m-foreign"}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "AGENT_SCOPE") {
		t.Fatalf("guard on a foreign id = (isError=%v, %q), want AGENT_SCOPE", isErr, text)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the guard helper ran for a message that is not in this bearer's inbox")
	}

	// The bearer's own message is allowed through to the helper.
	frames, _ = runFrames(t, opts, toolCallFrame(t, 4, "a2a_guard", map[string]any{"msg_id": "m-mine"}))
	isErr, text = toolOutcome(t, frames[0])
	if isErr || text != "ALLOW" {
		t.Fatalf("guard on the bearer's own message = (isError=%v, %q), want ALLOW", isErr, text)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the guard helper did not run for the bearer's own message")
	}
}

func TestToolsListIsExactlySeven(t *testing.T) {
	_, opts := newFakeNode(t)
	frames, _ := runFrames(t, opts, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	res, _ := frames[0]["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	want := []string{"a2a_send", "a2a_inbox", "a2a_ack", "a2a_complete", "a2a_guard", "a2a_peers", "a2a_whoami"}
	var got []string
	for _, raw := range tools {
		def, _ := raw.(map[string]any)
		got = append(got, def["name"].(string))
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tools/list = %v, want exactly %v", got, want)
	}
}
