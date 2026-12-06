package mcp

// The identity subset of the ARCH-340 tests (design 2.11, tests 12-21): the
// server refuses to start unless the bearer and --principal agree, whoami
// reports the bearer, and no tool lets the caller name a sender or read
// another agent's queue.
//
// Every "the daemon was not asked" assertion is made against the fake node's
// recorded request, not against a message: a refusal before the call is the
// property, and a refusal after it would still be a call. The fake node also
// rejects any bearer but the one it was given, so a tool test that passes is
// evidence the server used the verified bearer.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// startError runs the server with the given options and returns what it wrote
// to stdout and the start-up error. A start-up that succeeds is a test failure:
// these cases are all refusals, and a refusal that still serves frames is the
// bug.
func startError(t *testing.T, opts Options) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := Serve(strings.NewReader(""), &out, opts)
	if err == nil {
		t.Fatalf("the server started; want a start-up refusal")
	}
	return out.String(), err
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
		{
			// A directory can be opened, so a check that only asked "can I
			// read it" would pass and then fail at the first call. The
			// contract is a regular file, and it is checked at start-up.
			name: "token file is a directory",
			mutate: func(t *testing.T, o *Options) {
				dir := filepath.Join(o.DataDir, "token-dir")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				o.TokenFile = dir
			},
			want: "not a regular file",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, opts := newFakeNode(t)
			c.mutate(t, &opts)
			stdout, err := startError(t, opts)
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
	stdout, err := startError(t, opts)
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
	stdout, err := startError(t, opts)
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
	stdout, err := startError(t, opts)
	if !strings.Contains(err.Error(), "not an agent token") {
		t.Fatalf("an operator bearer produced %q, which does not say the kind is wrong", err)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
}

// TestStartupFailsWithoutDaemon is the start-up half of "a node with no daemon
// is a refusal, not a degraded server": identity is verified against whoami, so
// there is nothing to verify against.
func TestStartupFailsWithoutDaemon(t *testing.T) {
	_, opts := newFakeNode(t)
	if err := os.Remove(filepath.Join(opts.DataDir, "run", "api.addr")); err != nil {
		t.Fatalf("remove api.addr: %v", err)
	}
	stdout, err := startError(t, opts)
	if !strings.Contains(err.Error(), "cannot reach the daemon") {
		t.Fatalf("start-up without a daemon produced %q, which does not say the daemon was unreachable", err)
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
	// valid, and the readable operator bearer is still the refusal - the
	// message that reaches the operator names that file, not the bearer.
	stdout, err := startError(t, opts)
	if !strings.Contains(err.Error(), "operator bearer") {
		t.Fatalf("the start-up refusal %q is not the operator-token check", err)
	}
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

	// 0400 is the other accepted mode, and it is accepted: a check that
	// refused everything but 0600 would pass a test written only against
	// 0644 and still be wrong.
	if err := os.Chmod(opts.TokenFile, 0o400); err != nil {
		t.Fatalf("chmod token 0400: %v", err)
	}
	if _, err := readTokenFile(opts.TokenFile); err != nil {
		t.Fatalf("mode 0400 was refused: %v", err)
	}

	// 0644, 0640 and 0700 are all broader than the bearer's contract; each
	// refusal names the mode so the operator can see what to change.
	for _, mode := range []os.FileMode{0o644, 0o640, 0o700} {
		if err := os.Chmod(opts.TokenFile, mode); err != nil {
			t.Fatalf("chmod token %04o: %v", mode, err)
		}
		stdout, err := startError(t, opts)
		msg := err.Error()
		if !strings.Contains(msg, fmt.Sprintf("%04o", mode)) {
			t.Fatalf("mode %04o: the refusal %q does not name the mode", mode, msg)
		}
		if stdout != "" {
			t.Fatalf("mode %04o: a refused start-up wrote to stdout: %q", mode, stdout)
		}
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
	// The daemon in this fixture accepts one bearer only, so a 200 here is
	// also the evidence that the send carried the verified agent token.
	if f.lastAuth != "Bearer "+f.token {
		t.Fatalf("the daemon saw Authorization %q, want the verified agent bearer", f.lastAuth)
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
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("inbox all failed: %s", text)
	}
	if f.lastInbox == nil || f.lastInbox.Get("all") != "1" || f.lastInbox.Get("agent") != "" {
		t.Fatalf("inbox all sent %v, want all=1 and no agent filter", f.lastInbox)
	}
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 3, "a2a_inbox", map[string]any{"stale": true}))
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("inbox stale failed: %s", text)
	}
	if f.lastInbox == nil || f.lastInbox.Get("stale") != "1" || f.lastInbox.Get("agent") != "" {
		t.Fatalf("inbox stale sent %v, want stale=1 and no agent filter", f.lastInbox)
	}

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

	// Naming this bearer's own agent is accepted for clients that send it,
	// and is still not forwarded: the request carries no agent filter, so
	// the daemon scopes it to the bearer. That is the whole rule; a filter
	// here would be the server stating an identity of its own.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 5, "a2a_inbox", map[string]any{"agent": "mcp"}))
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("a2a_inbox for the bearer's own agent failed: %s", text)
	}
	if f.lastInbox == nil || f.lastInbox.Get("agent") != "" {
		t.Fatalf("inbox agent=mcp sent %v, want no agent filter: the daemon scopes to the bearer", f.lastInbox)
	}
}

func TestForeignMsgIDRefusedForAckCompleteGuard(t *testing.T) {
	f, opts := newFakeNode(t)
	f.foreign["m-foreign"] = true
	f.inbox = []localapi.Message{{MsgID: "m-mine", State: "AVAILABLE"}}

	// ack and complete are refused by the daemon, whose scope is the bearer:
	// the tool relays that refusal. The value of the test is that the refusal
	// is surfaced as AGENT_SCOPE, not turned into a success or a local guess.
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
	// The ownership check is the daemon's inbox with all=1 and no agent
	// filter: the daemon scopes it to the bearer, and asking for one
	// agent's rows would be the server naming an identity.
	if f.lastInbox == nil || f.lastInbox.Get("all") != "1" || f.lastInbox.Get("agent") != "" {
		t.Fatalf("the ownership check asked inbox with %v, want all=1 and no agent filter", f.lastInbox)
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

	// Fail closed: the answer is "I could not confirm", never "allow".
	t.Run("empty inbox", func(t *testing.T) {
		_, opts := newFakeNode(t)
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-anything"}))
		if isErr, text := toolOutcome(t, frames[0]); !isErr || !strings.Contains(text, "AGENT_SCOPE") {
			t.Fatalf("guard with an empty inbox = (isError=%v, %q), want AGENT_SCOPE", isErr, text)
		}
	})
	t.Run("daemon answers 500", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inboxStatus = 500
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-mine"}))
		if isErr, text := toolOutcome(t, frames[0]); !isErr {
			t.Fatalf("guard when the inbox call fails = (isError=%v, %q), want a refusal", isErr, text)
		}
	})
	t.Run("no daemon", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-mine", State: "AVAILABLE"}}
		// Serve verifies identity first, so drop the address only after the
		// server is running: the fixture's frames are answered by hand.
		s := &server{dir: opts.DataDir, token: f.token, scope: agenttok.Scope{Kind: agenttok.KindAgent, ID: "scratch/mcp"}, version: "test"}
		if err := os.Remove(filepath.Join(opts.DataDir, "run", "api.addr")); err != nil {
			t.Fatal(err)
		}
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frame := resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-mine"}`)))
		if isErr, text := toolOutcome(t, frame); !isErr || !strings.Contains(text, "NO_DAEMON") {
			t.Fatalf("guard without a daemon = (isError=%v, %q), want NO_DAEMON", isErr, text)
		}
	})
}

// resultFrame turns a toolResult into the frame shape toolOutcome reads, so a
// test can call a tool method directly and still assert the wire answer.
func resultFrame(t *testing.T, res toolResult) map[string]any {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal tool result: %v", err)
	}
	var frame map[string]any
	if err := json.Unmarshal([]byte(`{"result":`+string(raw)+`}`), &frame); err != nil {
		t.Fatalf("wrap tool result: %v", err)
	}
	return frame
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

// TestInboxFileFallbackIsScopedToTheBearer covers the other inbox path: the
// daemon stopped after start-up, so the read tools answer from the store. The
// store holds every agent's rows, so the fallback must apply the same scope
// rule the daemon does - the bearer's own queue plus node-wide messages - or a
// stopped daemon would widen an agent's view to the whole node.
func TestInboxFileFallbackIsScopedToTheBearer(t *testing.T) {
	dir := t.TempDir()
	if err := config.Init(dir, &config.Config{NodeID: "scratch", APIAddr: "127.0.0.1:7442"}); err != nil {
		t.Fatalf("config.Init: %v", err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	now := time.Now()
	old := ids.Format(now.Add(-12 * time.Hour))
	rows := []*store.InRecord{
		{From: "a", MsgID: "m-own", Kind: envelope.KindText, ToAgent: "mcp", State: envelope.RxAvailable, Deadline: now.Add(time.Hour), CreatedAt: ids.Now()},
		{From: "a", MsgID: "m-other", Kind: envelope.KindText, ToAgent: "other", State: envelope.RxAvailable, Deadline: now.Add(time.Hour), CreatedAt: ids.Now()},
		{From: "a", MsgID: "m-wide", Kind: envelope.KindText, State: envelope.RxAvailable, Deadline: now.Add(time.Hour), CreatedAt: ids.Now()},
		{From: "a", MsgID: "m-taken", Kind: envelope.KindText, ToAgent: "mcp", State: envelope.RxTaken, Deadline: now.Add(time.Hour), CreatedAt: ids.Now()},
		// Delivered and never read, older than the backlog threshold: the
		// stale answer, which must obey the same scope rule.
		{From: "a", MsgID: "m-stale-own", Kind: envelope.KindText, ToAgent: "mcp", State: envelope.RxAvailable, Deadline: now.Add(time.Hour), CreatedAt: old},
		{From: "a", MsgID: "m-stale-other", Kind: envelope.KindText, ToAgent: "other", State: envelope.RxAvailable, Deadline: now.Add(time.Hour), CreatedAt: old},
	}
	if err := st.WithInbox(func(tx *store.InboxTx) error {
		for _, r := range rows {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed inbox: %v", err)
	}
	s := &server{dir: dir, scope: agenttok.Scope{Kind: agenttok.KindAgent, ID: "scratch/mcp"}}

	// The store returns rows in key order, not insertion order; the set is
	// the property, so compare sorted ids.
	ids := func(ms []localapi.Message) string {
		var out []string
		for _, m := range ms {
			out = append(out, m.MsgID)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}

	got, err := s.inboxFromFiles(false, false)
	if err != nil {
		t.Fatalf("inboxFromFiles: %v", err)
	}
	if ids(got) != "m-own,m-stale-own,m-wide" {
		t.Fatalf("the default fallback returned %q, want the bearer's own rows and the node-wide one", ids(got))
	}
	got, err = s.inboxFromFiles(false, true)
	if err != nil {
		t.Fatalf("inboxFromFiles all: %v", err)
	}
	if ids(got) != "m-own,m-stale-own,m-taken,m-wide" {
		t.Fatalf("the all fallback returned %q, want own+wide+taken and never another agent's row", ids(got))
	}
	got, err = s.inboxFromFiles(true, false)
	if err != nil {
		t.Fatalf("inboxFromFiles stale: %v", err)
	}
	if ids(got) != "m-stale-own" {
		t.Fatalf("the stale fallback returned %q, want only the bearer's own stale row", ids(got))
	}
}
