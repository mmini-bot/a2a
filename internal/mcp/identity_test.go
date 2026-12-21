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
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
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
	// The input is a frame that would draw an answer if it were read, and the
	// reader counts. Empty stdout alone cannot tell "refused before reading"
	// from "read, then refused": zero reads can.
	in := &countingReader{r: strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")}
	err := Serve(in, &out, opts)
	if err == nil {
		t.Fatalf("the server started; want a start-up refusal")
	}
	if n := in.n.Load(); n != 0 {
		t.Fatalf("the refused start-up read %d time(s) from stdin; identity is checked before the first frame", n)
	}
	return out.String(), err
}

// countingReader records how often the server touched its input. Atomic so
// -race stays quiet if the server ever reads on another goroutine.
type countingReader struct {
	r io.Reader
	n atomic.Int32
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.n.Add(1)
	return c.r.Read(p)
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
			name:   "principal is the operator",
			mutate: func(t *testing.T, o *Options) { o.Principal = "operator" },
			want:   "--principal must name an agent",
		},
		{
			name:   "principal is a human",
			mutate: func(t *testing.T, o *Options) { o.Principal = "human:mark" },
			want:   "--principal must name an agent",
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
	// An open error that is neither "missing" nor "permission denied" is not
	// evidence that the bearer is unreadable. A symlink loop is the cheap
	// stand-in: the check cannot tell, so it refuses instead of passing.
	loopDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(loopDir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(loopDir, "run", "api.token")
	if err := os.Symlink(loop, loop); err != nil {
		t.Skipf("symlink loops are not available here: %v", err)
	}
	lerr := operatorTokenProblem(loopDir)
	if lerr == nil || !strings.Contains(lerr.Error(), "cannot tell") {
		t.Fatalf("an unopenable operator bearer produced %v, want a refusal that says it cannot tell", lerr)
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

	// Mode 000 is not "private", it is unopenable: the refusal still has to
	// name the mode, which is why the EACCES path stats for the message.
	if err := os.Chmod(opts.TokenFile, 0o000); err != nil {
		t.Fatalf("chmod token 0000: %v", err)
	}
	if _, err := readTokenFile(opts.TokenFile); err == nil || !strings.Contains(err.Error(), "0000") {
		t.Fatalf("an unopenable bearer produced %v, want a refusal naming mode 0000", err)
	}

	// A file larger than a bearer is refused, not truncated into a different
	// token: the limit is a contract, and the read is limit+1 to prove it.
	big := filepath.Join(t.TempDir(), "big.token")
	if err := os.WriteFile(big, bytes.Repeat([]byte("k"), (8<<10)+1), 0o600); err != nil {
		t.Fatalf("write oversize bearer: %v", err)
	}
	if _, err := readTokenFile(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("an oversize bearer produced %v, want a refusal naming the size", err)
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

// TestTokenFileFIFORefused is its own test because a regression here is a
// hang, not a wrong answer: the call is bounded so the failure is a test
// failure within seconds.
func TestTokenFileFIFORefused(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo.token")
	if err := unixMkfifo(fifo, 0o600); err != nil {
		requireOrSkip(t, "fifos are not available here: "+err.Error())
	}
	if err := os.Chmod(fifo, 0o600); err != nil {
		t.Fatalf("chmod fifo: %v", err)
	}
	type outcome struct {
		token string
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		tok, err := readTokenFile(fifo)
		done <- outcome{tok, err}
	}()
	select {
	case got := <-done:
		if got.err == nil || !strings.Contains(got.err.Error(), "not a regular file") {
			t.Fatalf("a fifo bearer produced (%q, %v), want a refusal naming the file type", got.token, got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readTokenFile blocked on a fifo: the bearer open is not non-blocking")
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
	isErr, text := toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("a2a_inbox failed: %s", text)
	}
	if !strings.Contains(text, "m-1") {
		t.Fatalf("a2a_inbox returned %q, want the daemon's row: a successful empty answer is not the queue", text)
	}
	if f.lastInbox == nil {
		t.Fatal("a2a_inbox did not reach the daemon")
	}
	// Presence, not value: agent= is the same filter as agent=x for a
	// server that must send none.
	if _, present := f.lastInbox["agent"]; present {
		t.Fatalf("the default inbox sent agent=%q, want no filter key at all", f.lastInbox.Get("agent"))
	}
	if f.lastInbox.Get("all") != "" || f.lastInbox.Get("stale") != "" {
		t.Fatalf("the default inbox sent all/stale: %v", f.lastInbox)
	}

	// all and stale are the same bearer's rows, not everyone's.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 2, "a2a_inbox", map[string]any{"all": true}))
	isErr, text = toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("inbox all failed: %s", text)
	}
	if !strings.Contains(text, "m-1") {
		t.Fatalf("inbox all returned %q, want the daemon's row", text)
	}
	if _, present := f.lastInbox["agent"]; f.lastInbox == nil || f.lastInbox.Get("all") != "1" || present {
		t.Fatalf("inbox all sent %v, want all=1 and no agent filter key", f.lastInbox)
	}
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 3, "a2a_inbox", map[string]any{"stale": true}))
	isErr, text = toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("inbox stale failed: %s", text)
	}
	if !strings.Contains(text, "m-1") {
		t.Fatalf("inbox stale returned %q, want the daemon's row", text)
	}
	if _, present := f.lastInbox["agent"]; f.lastInbox == nil || f.lastInbox.Get("stale") != "1" || present {
		t.Fatalf("inbox stale sent %v, want stale=1 and no agent filter key", f.lastInbox)
	}

	// A foreign agent is refused before the call, even with all/stale.
	f.lastInbox = nil
	frames, _ = runFrames(t, opts, toolCallFrame(t, 4, "a2a_inbox", map[string]any{"agent": "other", "all": true}))
	isErr, text = toolOutcome(t, frames[0])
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
	if f.lastInbox == nil {
		t.Fatal("a2a_inbox with the bearer's own agent never reached the daemon")
	}
	if _, present := f.lastInbox["agent"]; present {
		t.Fatalf("inbox agent=mcp sent %v, want no agent filter key: the daemon scopes to the bearer", f.lastInbox)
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
		toolCallFrame(t, 2, "a2a_complete", map[string]any{"msg_id": "m-foreign", "outcome": "rejected", "text": ""}),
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
	frames, _ = runFrames(t, opts, toolCallFrame(t, 3, "a2a_guard", map[string]any{"msg_id": "m-foreign", "check_text": "a draft"}))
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
	frames, _ = runFrames(t, opts, toolCallFrame(t, 4, "a2a_guard", map[string]any{"msg_id": "m-mine", "check_text": "a draft"}))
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
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-anything", "check_text": "a draft"}))
		if isErr, text := toolOutcome(t, frames[0]); !isErr || !strings.Contains(text, "AGENT_SCOPE") {
			t.Fatalf("guard with an empty inbox = (isError=%v, %q), want AGENT_SCOPE", isErr, text)
		}
	})
	t.Run("daemon answers 500", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inboxStatus = 500
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-mine", "check_text": "a draft"}))
		if isErr, text := toolOutcome(t, frames[0]); !isErr {
			t.Fatalf("guard when the inbox call fails = (isError=%v, %q), want a refusal", isErr, text)
		}
	})
	t.Run("store unreadable", func(t *testing.T) {
		// No config.json: the fallback itself fails, and "cannot confirm"
		// stays a refusal rather than becoming ALLOW.
		s := &server{dir: t.TempDir(), token: "held", scope: agenttok.Scope{Kind: agenttok.KindAgent, ID: "scratch/mcp"}, version: "test"}
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frame := resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-anything","check_text":"a draft"}`)))
		if isErr, text := toolOutcome(t, frame); !isErr || !strings.Contains(text, "NO_DAEMON") {
			t.Fatalf("guard with the store unreadable = (isError=%v, %q), want NO_DAEMON", isErr, text)
		}
	})
	t.Run("no daemon falls back to the store, still scoped", func(t *testing.T) {
		// Serve is not used here: it would refuse start-up without a daemon.
		// The server under test is the one that was running when the daemon
		// stopped, holding the bearer and the scope it verified.
		dir := t.TempDir()
		if err := config.Init(dir, &config.Config{NodeID: "scratch", APIAddr: "127.0.0.1:7442"}); err != nil {
			t.Fatalf("config.Init: %v", err)
		}
		s := &server{dir: dir, token: "held", scope: agenttok.Scope{Kind: agenttok.KindAgent, ID: "scratch/mcp"}, version: "test"}
		st, err := store.Open(dir)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		if err := st.WithInbox(func(tx *store.InboxTx) error {
			rows := []*store.InRecord{
				{From: "a", MsgID: "m-mine", Kind: envelope.KindText, Envelope: mcpFixtureEnvelope("a", "scratch", "m-mine"), ToAgent: "mcp", State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour), CreatedAt: ids.Now()},
				// Another agent's row: if the fallback were unscoped, the
				// guard would run for it. This row is the assertion.
				{From: "a", MsgID: "m-theirs", Kind: envelope.KindText, Envelope: mcpFixtureEnvelope("a", "scratch", "m-theirs"), ToAgent: "other", State: envelope.RxAvailable, Deadline: time.Now().Add(time.Hour), CreatedAt: ids.Now()},
				// Own row past ack, only visible with all=1: pins the flag
				// order of inboxFromFiles(stale, all).
				{From: "a", MsgID: "m-mine-taken", Kind: envelope.KindText, Envelope: mcpFixtureEnvelope("a", "scratch", "m-mine-taken"), ToAgent: "mcp", State: envelope.RxTaken, Deadline: time.Now().Add(time.Hour), CreatedAt: ids.Now()},
			}
			for _, r := range rows {
				if err := tx.Put(r); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed inbox: %v", err)
		}
		script := fakeHelper(t, "echo ALLOW")
		t.Setenv("A2A_GUARD_CMD", script)
		frame := resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-mine","check_text":"a draft"}`)))
		if isErr, text := toolOutcome(t, frame); isErr || text != "ALLOW" {
			t.Fatalf("guard without a daemon on the bearer's own row = (isError=%v, %q), want ALLOW from the store", isErr, text)
		}
		// all=1 must include a TAKEN row of the bearer's own; a flipped
		// flag order would hide it and refuse here.
		frame = resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-mine-taken","check_text":"a draft"}`)))
		if isErr, text := toolOutcome(t, frame); isErr || text != "ALLOW" {
			t.Fatalf("guard on the bearer's taken row = (isError=%v, %q), want ALLOW: the ownership query is all=1", isErr, text)
		}
		// Another agent's row: the store is not scoped by itself, so this is
		// the check that the fallback scopes it.
		frame = resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-theirs","check_text":"a draft"}`)))
		if isErr, text := toolOutcome(t, frame); !isErr || !strings.Contains(text, "AGENT_SCOPE") {
			t.Fatalf("guard on another agent's row without a daemon = (isError=%v, %q), want AGENT_SCOPE", isErr, text)
		}
		// An id nobody has.
		frame = resultFrame(t, s.toolGuard(json.RawMessage(`{"msg_id":"m-absent","check_text":"a draft"}`)))
		if isErr, text := toolOutcome(t, frame); !isErr || !strings.Contains(text, "AGENT_SCOPE") {
			t.Fatalf("guard on an absent id = (isError=%v, %q), want AGENT_SCOPE", isErr, text)
		}
	})
}

// TestVerifiedBearerIsHeldNotReRead is the test the first review asked for: the
// file the bearer came from changes under a running server, and the server goes
// on using the identity it verified. If the token were re-read per call, the
// second send would carry the replacement and this daemon would refuse it.
func TestVerifiedBearerIsHeldNotReRead(t *testing.T) {
	f, opts := newFakeNode(t)
	sess := startSession(t, opts)

	if isErr, text := sess.call(1, "a2a_send", map[string]any{"to": "b", "text": "first"}); isErr {
		t.Fatalf("the first send failed: %s", text)
	}
	wantAuth := "Bearer " + f.token
	if f.lastAuth != wantAuth {
		t.Fatalf("the first send carried %q, want the verified bearer", f.lastAuth)
	}

	// Another agent's bearer, same mode, same path.
	replacement := "agent:scratch/evil:" + strings.Repeat("b", 40) + "\n"
	if err := os.WriteFile(opts.TokenFile, []byte(replacement), 0o600); err != nil {
		t.Fatalf("replace the bearer file: %v", err)
	}

	if isErr, text := sess.call(2, "a2a_send", map[string]any{"to": "b", "text": "second"}); isErr {
		t.Fatalf("the send after the file changed failed: %s", text)
	}
	if f.lastAuth != wantAuth {
		t.Fatalf("after the file changed the send carried %q, want the bearer verified at start-up", f.lastAuth)
	}
	if isErr, text := sess.call(3, "a2a_whoami", map[string]any{}); isErr {
		t.Fatalf("a2a_whoami failed: %s", text)
	} else if !strings.Contains(text, fixturePrincipal) || strings.Contains(text, "evil") {
		t.Fatalf("a2a_whoami after the file changed = %q, want the verified scope", text)
	}
}

// session is a running Serve with pipe stdin/stdout, so a test can change the
// world between two calls.
type session struct {
	t      *testing.T
	in     *io.PipeWriter
	frames chan map[string]any
	done   chan struct{}
}

func startSession(t *testing.T, opts Options) *session {
	t.Helper()
	pr, pw := io.Pipe()
	outR, outW := io.Pipe()
	s := &session{t: t, in: pw, frames: make(chan map[string]any, 8), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		err := Serve(pr, outW, opts)
		outW.CloseWithError(err)
		// Unblock any writer still waiting on stdin: Serve has stopped
		// reading, and a blocked Write would hang the test instead of
		// failing it.
		pr.CloseWithError(err)
	}()
	go func() {
		dec := json.NewDecoder(outR)
		for {
			var f map[string]any
			if err := dec.Decode(&f); err != nil {
				close(s.frames)
				return
			}
			s.frames <- f
		}
	}()
	t.Cleanup(func() {
		pw.Close()
		outR.Close()
		pr.Close()
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not stop after its pipes were closed")
		}
	})
	s.call(0, "", nil)
	return s
}

// call writes one frame and returns the next answer. An empty name sends an
// initialize request, which is what the session helper needs first.
func (s *session) call(id int, name string, args map[string]any) (isErr bool, text string) {
	s.t.Helper()
	var frame string
	if name == "" {
		frame = `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`
	} else {
		frame = toolCallFrame(s.t, id, name, args)
	}
	werr := make(chan error, 1)
	go func() {
		_, err := io.WriteString(s.in, frame+"\n")
		werr <- err
	}()
	select {
	case err := <-werr:
		if err != nil {
			s.t.Fatalf("write frame: %v", err)
		}
	case <-s.done:
		s.t.Fatal("the server exited before the frame could be written")
	case <-time.After(5 * time.Second):
		s.t.Fatal("the write to the server blocked: it is not reading stdin")
	}
	select {
	case f, ok := <-s.frames:
		if !ok {
			s.t.Fatal("the server stopped answering")
		}
		if name == "" {
			return false, ""
		}
		return toolOutcome(s.t, f)
	case <-time.After(10 * time.Second):
		s.t.Fatalf("no answer to %q within 10s", name)
		return false, ""
	}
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
			r.Envelope, _ = json.Marshal(envelope.Envelope{From: r.From, To: "scratch", MsgID: r.MsgID, Kind: r.Kind})
		}
		for _, pair := range [][2]envelope.Kind{{envelope.KindText, envelope.KindProtected}, {envelope.KindProtected, envelope.KindText}, {envelope.KindProtected, envelope.KindProtected}, {envelope.KindText, ""}} {
			r := *rows[4]
			r.MsgID = ids.UUIDv7()
			r.Kind = pair[0]
			r.Plaintext = []byte("withheld")
			r.Envelope, _ = json.Marshal(envelope.Envelope{From: r.From, To: "scratch", MsgID: r.MsgID, Kind: pair[1]})
			if pair[1] == "" {
				r.Envelope = []byte(`{"kind":"msg.text"}`)
			}
			rows = append(rows, &r)
		}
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

// mcpFixtureEnvelope builds a stored envelope whose kind matches the row label
// so the offline inbox readers accept the row.
func mcpFixtureEnvelope(from, to, id string) json.RawMessage {
	raw, _ := json.Marshal(envelope.Envelope{From: from, To: to, MsgID: id, Kind: envelope.KindText})
	return raw
}
