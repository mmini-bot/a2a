package mcp

// S4: attach confinement, hash-bound guard, completion binding, and the
// data_class surface. Tests 22-35 of design v0.1 section 2.11 that belong to
// this slice, plus 37 (an L3 rejection needs no ALLOW); 34 (stdout purity)
// lives in mcp_test.go and is extended there.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func allowHelper(t *testing.T) {
	t.Helper()
	t.Setenv("A2A_GUARD_CMD", fakeHelper(t, "echo ALLOW"))
}

func replyFrame(t *testing.T, id int, msgID, text string) string {
	t.Helper()
	return toolCallFrame(t, id, "a2a_send", map[string]any{
		"to": "b", "in_reply_to": msgID, "text": text,
	})
}

// 22 — in_reply_to and corr travel with the send, and a reply is only sent
// after its ALLOW.
func TestSendCarriesInReplyToAndCorr(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)

	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "the answer"}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{
			"to": "b", "in_reply_to": "m-1", "corr": "c-1", "text": "the answer",
		}),
	)
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("guard: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("send: %s", text)
	}
	if f.lastSend == nil {
		t.Fatal("the send never reached the daemon")
	}
	if f.lastSend.InReplyTo != "m-1" || f.lastSend.CorrelationID != "c-1" || f.lastSend.Text != "the answer" {
		t.Fatalf("send carried %+v, want in_reply_to=m-1 corr=c-1 text=the answer", f.lastSend)
	}
}

// 23 — rejected is a terminal outcome, with empty text or a fixed reason code.
func TestCompleteAcceptsRejected(t *testing.T) {
	for _, text := range []string{"", "approval_pending", "ref_unavailable"} {
		t.Run("text="+text, func(t *testing.T) {
			f, opts := newFakeNode(t)
			f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
			f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
			frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
				"msg_id": "m-1", "outcome": "rejected", "text": text,
			}))
			isErr, got := toolOutcome(t, frames[0])
			if isErr {
				t.Fatalf("rejected with %q was refused: %s", text, got)
			}
			if f.last == nil || f.last.Outcome != "rejected" {
				t.Fatalf("daemon saw %+v, want outcome rejected", f.last)
			}
		})
	}
	t.Run("prose refused", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "rejected", "text": "I do not want to",
		}))
		if isErr, got := toolOutcome(t, frames[0]); !isErr || !strings.Contains(got, "GUARD_REQUIRED") {
			t.Fatalf("prose rejection = (isError=%v, %q), want GUARD_REQUIRED", isErr, got)
		}
	})
}

// 24 — the draft goes to the helper on stdin, never on argv.
func TestGuardDraftGoesOnStdin(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	argsFile := filepath.Join(t.TempDir(), "args")
	stdinFile := filepath.Join(t.TempDir(), "stdin")
	t.Setenv("A2A_GUARD_CMD", fakeHelper(t, `printf '%s\n' "$@" > "$ARGS_FILE"
cat > "$STDIN_FILE"
echo ALLOW`))
	t.Setenv("ARGS_FILE", argsFile)
	t.Setenv("STDIN_FILE", stdinFile)

	const draft = "draft that must not appear in ps"
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{
		"msg_id": "m-1", "check_text": draft,
	}))
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("guard: %s", text)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(args), "\n")
	var hasCheckFile bool
	for _, line := range lines {
		if line == "--check-text" {
			t.Fatalf("--check-text is on argv: %q", args)
		}
		if line == "--check-text-file" {
			hasCheckFile = true
		}
	}
	if !hasCheckFile {
		t.Fatalf("--check-text-file is missing from %q", args)
	}
	if strings.Contains(string(args), draft) {
		t.Fatalf("the draft is on argv: %q", args)
	}
	got, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != draft {
		t.Fatalf("stdin = %q, want the exact draft", got)
	}
}

// 25 — only exit 0 is ALLOW. Exit 2, 4, an unknown code and a timeout store no
// verdict, so the reply is still refused.
func TestGuardExitTwoIsErrorNotAllow(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"exit2", "echo 'store unreadable' >&2\nexit 2"},
		{"exit4", "echo 'ack'\nexit 4"},
		{"exit7", "echo 'unexpected'\nexit 7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, opts := newFakeNode(t)
			f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
			t.Setenv("A2A_GUARD_CMD", fakeHelper(t, tc.body))
			frames, _ := runFrames(t, opts,
				toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "a draft"}),
				replyFrame(t, 2, "m-1", "a draft"),
			)
			isErr, text := toolOutcome(t, frames[0])
			if !isErr || text == "ALLOW" {
				t.Fatalf("%s came back as permission: (isError=%v, %q)", tc.name, isErr, text)
			}
			if isErr, got := toolOutcome(t, frames[1]); !isErr || !strings.Contains(got, "GUARD_REQUIRED") {
				t.Fatalf("reply after %s = (isError=%v, %q), want GUARD_REQUIRED (no verdict)", tc.name, isErr, got)
			}
			if f.sendCalls != 0 {
				t.Fatalf("%s let the reply reach the daemon", tc.name)
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
		t.Setenv("A2A_GUARD_CMD", fakeHelper(t, "exec sleep 5"))
		old := guardTimeout
		guardTimeout = 100 * time.Millisecond
		defer func() { guardTimeout = old }()
		frames, _ := runFrames(t, opts,
			toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "a draft"}),
			replyFrame(t, 2, "m-1", "a draft"),
		)
		isErr, text := toolOutcome(t, frames[0])
		if !isErr || !strings.Contains(text, "GUARD_UNEVALUABLE") {
			t.Fatalf("timeout = (isError=%v, %q), want GUARD_UNEVALUABLE", isErr, text)
		}
		if isErr, got := toolOutcome(t, frames[1]); !isErr || !strings.Contains(got, "GUARD_REQUIRED") {
			t.Fatalf("reply after timeout = (isError=%v, %q), want GUARD_REQUIRED", isErr, got)
		}
		if f.sendCalls != 0 {
			t.Fatal("a timed-out guard let the reply through")
		}
	})
}

// 26 — a reply without any ALLOW is refused, and nothing reaches the daemon.
func TestReplyWithoutGuardIsRefused(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	frames, _ := runFrames(t, opts, replyFrame(t, 1, "m-1", "an answer"))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
		t.Fatalf("unguarded reply = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
	}
	if f.sendCalls != 0 {
		t.Fatal("an unguarded reply reached the daemon")
	}
}

// 27 — the ALLOW is bound to the exact draft; a different body is refused.
func TestReplyWithDifferentDraftIsRefused(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "the checked draft"}),
		replyFrame(t, 2, "m-1", "a different draft"),
	)
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("guard: %s", text)
	}
	isErr, text := toolOutcome(t, frames[1])
	if !isErr || !strings.Contains(text, "GUARD_DENIED") {
		t.Fatalf("different draft = (isError=%v, %q), want GUARD_DENIED", isErr, text)
	}
	if f.sendCalls != 0 {
		t.Fatal("a different draft was sent")
	}
}

// 28 — one ALLOW authorises one send, not a ten-minute window.
func TestAllowIsConsumedOnce(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "same answer"}),
		replyFrame(t, 2, "m-1", "same answer"),
		replyFrame(t, 3, "m-1", "same answer"),
	)
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("first reply: %s", text)
	}
	isErr, text := toolOutcome(t, frames[2])
	if !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
		t.Fatalf("second reply = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
	}
	if f.sendCalls != 1 {
		t.Fatalf("%d sends reached the daemon, want 1", f.sendCalls)
	}
}

// 29 — a completion's text must be the body that was allowed and sent.
func TestCompleteTextMustMatchAllowedDraft(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "answer A"}),
		replyFrame(t, 2, "m-1", "answer A"),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "answer B"}),
		toolCallFrame(t, 4, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "answer A"}),
	)
	if isErr, text := toolOutcome(t, frames[2]); !isErr || !strings.Contains(text, "GUARD_DENIED") {
		t.Fatalf("complete with a different body = (isError=%v, %q), want GUARD_DENIED", isErr, text)
	}
	if f.last != nil && f.last.Text == "answer B" {
		t.Fatal("the unallowed conclusion reached the daemon")
	}
	if isErr, text := toolOutcome(t, frames[3]); isErr {
		t.Fatalf("complete with the allowed body: %s", text)
	}
}

// 35 — no default-allow path: done/failed with text needs an ALLOW; rejected
// with a fixed reason code does not.
func TestCompleteWithoutGuardRefused(t *testing.T) {
	t.Run("done", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
		f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "done", "text": "a conclusion",
		}))
		isErr, text := toolOutcome(t, frames[0])
		if !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
			t.Fatalf("unguarded done = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
		}
		if f.last != nil {
			t.Fatal("an unguarded completion reached the daemon")
		}
	})
	t.Run("failed", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
		f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "failed", "text": "it broke",
		}))
		if isErr, text := toolOutcome(t, frames[0]); !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
			t.Fatalf("unguarded failed = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
		}
		if f.last != nil {
			t.Fatal("an unguarded completion reached the daemon")
		}
	})
	t.Run("rejected reason code", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
		f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "rejected", "text": "out_of_scope",
		}))
		if isErr, text := toolOutcome(t, frames[0]); isErr {
			t.Fatalf("rejected reason code was refused: %s", text)
		}
	})
}

func attachOpts(t *testing.T, root string) (*fakeNode, Options) {
	t.Helper()
	f, opts := newFakeNode(t)
	opts.AttachRoots = []string{root}
	return f, opts
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// 30 — every escape shape is refused before a byte is read, and the success
// path sends bytes rather than a path.
func TestAttachOutsideRootDenied(t *testing.T) {
	root := t.TempDir()
	sibling := root + "-outside"
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(sibling, "secret.txt"), "secret")
	write(t, filepath.Join(root, "note.txt"), "hello")

	denied := func(name, path string) {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX confinement shapes")
			}
			f, opts := attachOpts(t, root)
			frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
				"to": "b", "attach": path,
			}))
			isErr, text := toolOutcome(t, frames[0])
			if !isErr || !strings.Contains(text, "ATTACH_DENIED") {
				t.Fatalf("%s = (isError=%v, %q), want ATTACH_DENIED", name, isErr, text)
			}
			if f.sendCalls != 0 {
				t.Fatalf("%s reached the daemon", name)
			}
		})
	}

	denied("outside root", filepath.Join(sibling, "secret.txt"))
	denied("dotdot", root+"/../"+filepath.Base(sibling)+"/secret.txt")
	denied("missing", filepath.Join(root, "nope.txt"))

	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(sibling, "secret.txt"), filepath.Join(root, "leaf-link")); err != nil {
			t.Fatal(err)
		}
		denied("symlink leaf", filepath.Join(root, "leaf-link"))
		if err := os.Symlink(sibling, filepath.Join(root, "dir-link")); err != nil {
			t.Fatal(err)
		}
		denied("symlink component", filepath.Join(root, "dir-link", "secret.txt"))
		write(t, filepath.Join(root, "hard-src.txt"), "linked")
		if err := os.Link(filepath.Join(root, "hard-src.txt"), filepath.Join(root, "hard.txt")); err != nil {
			t.Fatal(err)
		}
		denied("hardlink", filepath.Join(root, "hard.txt"))
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	denied("directory", filepath.Join(root, "sub"))
	big := filepath.Join(root, "big.bin")
	fh, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := fh.Truncate(8<<20 + 1); err != nil {
		t.Fatal(err)
	}
	fh.Close()
	denied("oversize", big)

	t.Run("inside root sends bytes", func(t *testing.T) {
		f, opts := attachOpts(t, root)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
			"to": "b", "attach": filepath.Join(root, "note.txt"),
		}))
		if isErr, text := toolOutcome(t, frames[0]); isErr {
			t.Fatalf("send: %s", text)
		}
		if f.lastSend == nil {
			t.Fatal("the send never reached the daemon")
		}
		if f.lastSend.Attach != "" {
			t.Fatalf("the server sent a path %q; it must send bytes", f.lastSend.Attach)
		}
		if f.lastSend.Kind != "file" {
			t.Fatalf("kind = %q, want file", f.lastSend.Kind)
		}
		data, err := base64.StdEncoding.DecodeString(f.lastSend.AttachData)
		if err != nil {
			t.Fatalf("attach_data is not base64: %v", err)
		}
		if string(data) != "hello" {
			t.Fatalf("attach_data = %q, want hello", data)
		}
		if f.lastSend.AttachName != "note.txt" {
			t.Fatalf("attach_name = %q, want note.txt", f.lastSend.AttachName)
		}
	})
}

// 31 — no --attach-root means attach is disabled, not "any path".
func TestAttachDisabledByDefault(t *testing.T) {
	f, opts := newFakeNode(t)
	path := filepath.Join(t.TempDir(), "note.txt")
	write(t, path, "hello")
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
		"to": "b", "attach": path,
	}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "ATTACH_DENIED") || !strings.Contains(text, "--attach-root") {
		t.Fatalf("attach with no root = (isError=%v, %q), want ATTACH_DENIED naming --attach-root", isErr, text)
	}
	if f.sendCalls != 0 {
		t.Fatal("attach with no root reached the daemon")
	}
}

// 32 — a daemon L3 refusal is passed through unchanged, and an L3 send with an
// attachment is refused before any path is opened.
func TestL3SendRefusalPassthrough(t *testing.T) {
	f, opts := newFakeNode(t)
	f.sendStatus = 422
	f.sendCode = localapi.CodeL3PayloadForbidden
	f.sendMsg = "the body is not a valid L3 reference document; nothing queued"
	ref := map[string]any{
		"schema": "a2a.l3-ref/1", "request_id": "ARCH-342", "operation": "read",
		"purpose": "retention_check", "ref": "vault://keeper/items/01J8Z3K4T9",
		"approval": map[string]any{"id": "APR-77", "status": "pending"},
	}
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
		"to": "b", "data_class": "L3", "ref": ref,
	}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "L3_PAYLOAD_FORBIDDEN") {
		t.Fatalf("L3 refusal = (isError=%v, %q), want L3_PAYLOAD_FORBIDDEN passthrough", isErr, text)
	}
	if f.lastSend == nil || f.lastSend.DataClass != "L3" || f.lastSend.Attach != "" {
		t.Fatalf("L3 send carried %+v", f.lastSend)
	}
	if !strings.Contains(f.lastSend.Text, `"schema":"a2a.l3-ref/1"`) {
		t.Fatalf("ref was not the body: %q", f.lastSend.Text)
	}

	t.Run("attach refused before read", func(t *testing.T) {
		f, opts := newFakeNode(t)
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
			"to": "b", "data_class": "L3", "ref": ref,
			"attach": filepath.Join(t.TempDir(), "does-not-exist"),
		}))
		isErr, text := toolOutcome(t, frames[0])
		if !isErr || !strings.Contains(text, "L3_PAYLOAD_FORBIDDEN") {
			t.Fatalf("L3+attach = (isError=%v, %q), want L3_PAYLOAD_FORBIDDEN before any read", isErr, text)
		}
		if f.sendCalls != 0 {
			t.Fatal("L3+attach reached the daemon")
		}
	})
}

// 33 — an L3 row whose body does not match its marker is withheld, per type.
func TestInboxRedactsInvalidL3Body(t *testing.T) {
	f, opts := newFakeNode(t)
	validOutcome := `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"done"}`
	f.inbox = []localapi.Message{
		{MsgID: "bad-ref", ContentType: l3scan.MediaRef, Text: `{"schema":"a2a.l3-ref/1","note":"prose"}`},
		{MsgID: "good-outcome", ContentType: l3scan.MediaOutcome, Text: validOutcome},
		{MsgID: "plain", ContentType: "text/plain; charset=utf-8", Text: "hello"},
		{MsgID: "variant", ContentType: "Application/Vnd.A2A.L3-Ref+json", Text: "anything"},
	}
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_inbox", map[string]any{"all": true}))
	isErr, text := toolOutcome(t, frames[0])
	if isErr {
		t.Fatalf("inbox: %s", text)
	}
	var rows []localapi.Message
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("inbox JSON: %v", err)
	}
	byID := map[string]localapi.Message{}
	for _, r := range rows {
		byID[r.MsgID] = r
	}
	if r := byID["bad-ref"]; r.Text != "" || r.Redacted != "l3_shape_invalid" {
		t.Fatalf("bad-ref = %+v, want empty text and l3_shape_invalid", r)
	}
	if r := byID["variant"]; r.Text != "" || r.Redacted != "l3_shape_invalid" {
		t.Fatalf("variant = %+v, want empty text and l3_shape_invalid", r)
	}
	if r := byID["good-outcome"]; r.Text != validOutcome || r.Redacted != "" {
		t.Fatalf("good-outcome = %+v, want its body preserved", r)
	}
	if r := byID["plain"]; r.Text != "hello" || r.Redacted != "" {
		t.Fatalf("plain = %+v, want its body preserved", r)
	}
}

// L3 completion binding: on an L3 thread the completion carries the outcome
// code of the authorised document, not a text hash.
func TestL3CompleteBindsOutcomeCode(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", ContentType: l3scan.MediaRef, State: "AVAILABLE"}}
	allowHelper(t)
	outcome := `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"done"}`
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": outcome}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{
			"to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": json.RawMessage(outcome),
		}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "done"}),
	)
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("L3 reply: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[2]); isErr {
		t.Fatalf("L3 completion with the authorised code: %s", text)
	}
	if f.last == nil || f.last.Text != "done" {
		t.Fatalf("daemon saw %+v, want the outcome code", f.last)
	}
}

// And a different code is refused on the same L3 thread.
func TestL3CompleteRejectsAnotherCode(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", ContentType: l3scan.MediaRef, State: "AVAILABLE"}}
	allowHelper(t)
	outcome := `{"schema":"a2a.l3-outcome/1","request_id":"ARCH-342","outcome":"done"}`
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": outcome}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{
			"to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": json.RawMessage(outcome),
		}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "ref_unavailable"}),
	)
	if isErr, text := toolOutcome(t, frames[2]); !isErr || !strings.Contains(text, "GUARD_DENIED") {
		t.Fatalf("a different L3 code = (isError=%v, %q), want GUARD_DENIED", isErr, text)
	}
}

// 37 — an L3 rejection does not need an ALLOW, but only the fixed vocabulary
// is a rejection: other text is still GUARD_REQUIRED. This holds with no prior
// ALLOW and after one, because a rejection closes without answering.
func TestL3RejectBeforeAuthorisation(t *testing.T) {
	for _, text := range []string{"", "approval_denied"} {
		t.Run("text="+text, func(t *testing.T) {
			f, opts := newFakeNode(t)
			f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
			f.inbox = []localapi.Message{{MsgID: "m-1", ContentType: l3scan.MediaRef, State: "AVAILABLE"}}
			frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
				"msg_id": "m-1", "outcome": "rejected", "text": text,
			}))
			if isErr, got := toolOutcome(t, frames[0]); isErr {
				t.Fatalf("rejected %q without an ALLOW was refused: %s", text, got)
			}
		})
	}
	t.Run("prose", func(t *testing.T) {
		f, opts := newFakeNode(t)
		f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
		f.inbox = []localapi.Message{{MsgID: "m-1", ContentType: l3scan.MediaRef, State: "AVAILABLE"}}
		frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_complete", map[string]any{
			"msg_id": "m-1", "outcome": "rejected", "text": "I would rather not",
		}))
		if isErr, got := toolOutcome(t, frames[0]); !isErr || !strings.Contains(got, "GUARD_REQUIRED") {
			t.Fatalf("prose rejection = (isError=%v, %q), want GUARD_REQUIRED", isErr, got)
		}
	})
}

// A later check clears the earlier authorisation even when it refuses: the
// latest verdict for a message is the only one that can be spent.
func TestGuardDenyWithdrawsEarlierAllow(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	count := filepath.Join(t.TempDir(), "count")
	t.Setenv("COUNT", count)
	t.Setenv("A2A_GUARD_CMD", fakeHelper(t, `n=$(cat "$COUNT" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$COUNT"
if [ "$n" -eq 2 ]; then echo "DENY: the draft changed"; exit 4; fi
echo ALLOW`))
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "first draft"}),
		toolCallFrame(t, 2, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "second draft"}),
		toolCallFrame(t, 3, "a2a_send", map[string]any{"to": "b", "in_reply_to": "m-1", "text": "first draft"}),
	)
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("first guard: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[1]); !isErr || !strings.Contains(text, "GUARD_DENIED") {
		t.Fatalf("second guard = (isError=%v, %q), want GUARD_DENIED", isErr, text)
	}
	if isErr, text := toolOutcome(t, frames[2]); !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
		t.Fatalf("send after a later DENY = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
	}
	if f.lastSend != nil {
		t.Fatal("a send reached the daemon after its authorisation was withdrawn")
	}
}

// A verdict does not wait forever to be used.
func TestGuardVerdictExpires(t *testing.T) {
	base := time.Now()
	s := &server{}
	s.now = func() time.Time { return base }
	s.storeVerdict("m-1", "h")
	if _, ok := s.peekVerdict("m-1"); !ok {
		t.Fatal("a fresh verdict is not available")
	}
	s.now = func() time.Time { return base.Add(guardTTL + time.Second) }
	if _, ok := s.peekVerdict("m-1"); ok {
		t.Fatal("a verdict older than guardTTL is still available")
	}
}

// A helper's grandchild must not hold the frame loop after the helper is gone.
func TestGuardGrandchildCannotHangTheLoop(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	t.Setenv("A2A_GUARD_CMD", fakeHelper(t, "echo ALLOW\nsleep 5 &"))
	oldT, oldW := guardTimeout, guardWaitDelay
	guardTimeout, guardWaitDelay = 2*time.Second, 150*time.Millisecond
	defer func() { guardTimeout, guardWaitDelay = oldT, oldW }()
	start := time.Now()
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{
		"msg_id": "m-1", "check_text": "a draft",
	}))
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("the guard frame took %s with a grandchild holding stdout", elapsed)
	}
	if isErr, text := toolOutcome(t, frames[0]); !isErr || !strings.Contains(text, "GUARD_UNEVALUABLE") {
		t.Fatalf("grandchild guard = (isError=%v, %q), want GUARD_UNEVALUABLE", isErr, text)
	}
}

// Prose that happens to carry an L3 schema member is still prose: the class
// comes from the stored row, so no canonicalisation is applied to it.
func TestGuardDoesNotCanonicaliseProseByItsOwnClaim(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)
	const draft = `{ "schema": "a2a.l3-outcome/1", "outcome": "done", "request_id": "r-1" }`
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": draft}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{"to": "b", "in_reply_to": "m-1", "text": draft}),
	)
	if isErr, text := toolOutcome(t, frames[0]); isErr {
		t.Fatalf("guard: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("send of the same prose: %s", text)
	}
}

// An omitted data_class on an L3 parent is refused before an attachment could
// be read, and an L3 reply carrying bytes is refused as an L3 violation.
func TestL3ReplyDetectedFromParent(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE", ContentType: l3scan.MediaRef}}
	for _, v := range []struct {
		name string
		args map[string]any
	}{
		{"no class", map[string]any{"to": "b", "in_reply_to": "m-1", "text": "a prose answer"}},
		{"attach path", map[string]any{"to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": json.RawMessage(`{"schema":"a2a.l3-ref/1","request_id":"r-1"}`), "attach": "/etc/hosts"}},
	} {
		t.Run(v.name, func(t *testing.T) {
			frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", v.args))
			if isErr, text := toolOutcome(t, frames[0]); !isErr || !strings.Contains(text, "L3_PAYLOAD_FORBIDDEN") {
				t.Fatalf("%s = (isError=%v, %q), want L3_PAYLOAD_FORBIDDEN", v.name, isErr, text)
			}
			if f.lastSend != nil {
				t.Fatal("an L3 send reached the daemon")
			}
		})
	}
}

// The outcome field must be the code that was authorised, not merely text that
// matches while a different state is forwarded.
func TestL3CompleteOutcomeMustMatchAuthorisedCode(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE", ContentType: l3scan.MediaRef}}
	allowHelper(t)
	doc := `{"schema":"a2a.l3-outcome/1","request_id":"r-1","outcome":"done"}`
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": doc}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{"to": "b", "in_reply_to": "m-1", "data_class": "L3", "ref": json.RawMessage(doc)}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "failed", "text": "done"}),
	)
	if isErr, text := toolOutcome(t, frames[1]); isErr {
		t.Fatalf("L3 outcome send: %s", text)
	}
	if isErr, text := toolOutcome(t, frames[2]); !isErr || !strings.Contains(text, "GUARD_DENIED") {
		t.Fatalf("mismatched outcome = (isError=%v, %q), want GUARD_DENIED", isErr, text)
	}
}

// A guarded completion of an absent message still reaches the daemon and names
// the id in the 404, rather than being swallowed by the guard check.
func TestCompleteUnknownIDGuarded(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "ghost-42", State: "AVAILABLE"}}
	allowHelper(t)
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "ghost-42", "check_text": "conclusion"}),
		toolCallFrame(t, 2, "a2a_send", map[string]any{"to": "b", "in_reply_to": "ghost-42", "text": "conclusion"}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "ghost-42", "outcome": "done", "text": "conclusion"}),
	)
	isErr, text := toolOutcome(t, frames[2])
	if !isErr || !strings.Contains(text, "ghost-42") {
		t.Fatalf("complete of an absent message = (isError=%v, %q), want a 404 naming ghost-42", isErr, text)
	}
}

// A helper that floods its output is unevaluable, not a memory exhaustion.
func TestGuardHelperOutputIsBounded(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	t.Setenv("A2A_GUARD_CMD", fakeHelper(t, "head -c 200000 /dev/zero | tr '\\0' A"))
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_guard", map[string]any{
		"msg_id": "m-1", "check_text": "a draft",
	}))
	isErr, text := toolOutcome(t, frames[0])
	if !isErr || !strings.Contains(text, "GUARD_UNEVALUABLE") {
		t.Fatalf("flooding helper = (isError=%v, %q), want GUARD_UNEVALUABLE", isErr, text)
	}
	if f.lastSend != nil {
		t.Fatal("a flooding helper authorised a send")
	}
}

// A completion the daemon refused must not leave an authorisation behind: the
// retry needs a fresh ALLOW.
func TestFailedCompletionDoesNotAuthoriseRetry(t *testing.T) {
	f, opts := newFakeNode(t)
	f.messages["m-1"] = &localapi.Message{MsgID: "m-1", State: "TAKEN"}
	f.inbox = []localapi.Message{{MsgID: "m-1", State: "AVAILABLE"}}
	allowHelper(t)
	f.completeStatus = 500
	frames, _ := runFrames(t, opts,
		toolCallFrame(t, 1, "a2a_guard", map[string]any{"msg_id": "m-1", "check_text": "conclusion"}),
		toolCallFrame(t, 2, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "conclusion"}),
		toolCallFrame(t, 3, "a2a_complete", map[string]any{"msg_id": "m-1", "outcome": "done", "text": "conclusion"}),
	)
	if isErr, text := toolOutcome(t, frames[1]); !isErr {
		t.Fatalf("first completion should fail: %q", text)
	}
	if isErr, text := toolOutcome(t, frames[2]); !isErr || !strings.Contains(text, "GUARD_REQUIRED") {
		t.Fatalf("retry after a failed completion = (isError=%v, %q), want GUARD_REQUIRED", isErr, text)
	}
}

// If the parent row cannot be read (the daemon answers an error, not an empty
// inbox), the class is unknown and the send fails closed instead of taking the
// prose path.
func TestReplyLookupFailureFailsClosed(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inboxStatus = 500
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
		"to": "b", "in_reply_to": "m-1", "text": "a prose answer",
	}))
	if isErr, text := toolOutcome(t, frames[0]); !isErr {
		t.Fatalf("send with an unreadable parent was accepted: %q", text)
	}
	if f.lastSend != nil {
		t.Fatal("the send reached the daemon")
	}
}

// A failed inbox request that happens to carry AGENT_SCOPE is still a failed
// lookup, not an absent parent: the send fails closed.
func TestReplyScopeErrorFailsClosed(t *testing.T) {
	f, opts := newFakeNode(t)
	f.inboxStatus = 403
	f.inboxCode = "AGENT_SCOPE"
	frames, _ := runFrames(t, opts, toolCallFrame(t, 1, "a2a_send", map[string]any{
		"to": "b", "in_reply_to": "m-1", "text": "a prose answer",
	}))
	if isErr, text := toolOutcome(t, frames[0]); !isErr {
		t.Fatalf("send with a failed scope lookup was accepted: %q", text)
	}
	if f.lastSend != nil {
		t.Fatal("the send reached the daemon")
	}
}
