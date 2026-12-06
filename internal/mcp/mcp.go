// Package mcp is the stdio MCP server: JSON-RPC 2.0 frames, one per line, on
// stdin and stdout.
//
// stdout carries frames and nothing else - no banner, no note, no warning. A
// single stray line breaks every client, so every human sentence goes to
// stderr. The read tools ask the running daemon first (it owns the data
// directory) and read the store when no daemon answers; the write tools need
// the daemon and say so. Nothing here needs privileges the caller does not
// already have.
//
// Seven tools, no others: send, inbox, ack, complete, guard, peers, whoami.
// There is no delete, no roster, no key and no service control. An adapter
// that can do everything is an adapter nobody can reason about, and this one
// is reachable by a model. Complete is what closes a message: ack alone
// leaves it TAKEN. Guard is a wrapper around the memory helper's rules, not a
// second copy of them - a safety rule with two implementations has one that is
// wrong. Whoami reports the bearer's identity; no tool takes a sender name.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/store"
)

// ServerName and the protocol versions this server speaks. A client that asks
// for a version not in SupportedProtocolVersions is answered with
// DefaultProtocolVersion, as the MCP specification requires.
const (
	ServerName             = "a2a"
	DefaultProtocolVersion = "2024-11-05"
)

// SupportedProtocolVersions is newest first.
var SupportedProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// maxFrameBytes bounds one request line. A client that sends more than this is
// not speaking this protocol.
const maxFrameBytes = 8 << 20

// Options configures one server process.
type Options struct {
	// DataDir is the node this server reads and sends for. Required.
	DataDir string
	// TokenFile is the bearer this server speaks with. Required, and it must
	// name the agent in Principal: identity is verified before a frame is
	// read, never taken from a tool argument.
	TokenFile string
	// Principal is the identity the bearer must name, agent:<node>/<name>.
	// Required. It is the independent expected value: the token cannot
	// silently select another identity.
	Principal string
	// Version is the a2a build version reported in initialize and whoami.
	Version string
	// Stderr receives human-readable notes. Never stdout.
	Stderr io.Writer
}

// JSON-RPC error codes. Transport errors are reserved for frames that do not
// parse and methods that do not exist; a refused message is a tool result.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
)

// Serve runs the server on the given streams until the input closes.
//
// Identity is verified before the first frame is read: a missing flag, a token
// file another principal could read, a readable operator bearer, a daemon that
// refuses the bearer, or a bearer scoped to a different principal all end the
// process with an error and no stdout at all.
func Serve(in io.Reader, out io.Writer, opts Options) error {
	scope, token, err := VerifyIdentity(opts.DataDir, opts.TokenFile, opts.Principal)
	if err != nil {
		return err
	}
	s := &server{dir: opts.DataDir, token: token, scope: scope, version: opts.Version, log: opts.Stderr}
	if s.log == nil {
		s.log = io.Discard
	}
	bw := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), maxFrameBytes)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		frame := s.handle(line)
		if frame == nil {
			continue
		}
		if _, err := bw.Write(frame); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
		if err := bw.Flush(); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return bw.Flush()
}

type server struct {
	dir string
	// token is the bearer read and verified at start-up. It is held in
	// memory, not re-read per call: the identity that passed the check is
	// the identity every tool call uses, whatever the file says later.
	token string
	// scope is the identity the bearer named at start-up. from_agent is
	// never an argument.
	scope   agenttok.Scope
	version string
	log     io.Writer
}

// client talks to the daemon as the verified bearer. Every tool uses this
// door: the operator token (run/api.token) is never read by this process, so
// a model driving the tools cannot borrow the wider scope even by accident.
func (s *server) client() (*localapi.Client, error) {
	return localapi.NewClientWithBearer(s.dir, s.token)
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// wantsReply separates a request from a notification: a frame with no id is a
// notification and is never answered.
func (r request) wantsReply() bool { return len(r.ID) > 0 }

func (s *server) handle(line []byte) []byte {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		return mustJSON(errorResponse(nil, codeParseError, "parse error: "+err.Error()))
	}
	if req.Method == "" {
		if !req.wantsReply() {
			return nil
		}
		return mustJSON(errorResponse(req.ID, codeInvalidRequest, "invalid request: no method"))
	}
	if !req.wantsReply() {
		// Notifications are never answered. The note is for the person
		// reading stderr, not for the client.
		fmt.Fprintf(s.log, "mcp: notification %s\n", req.Method)
		return nil
	}
	switch req.Method {
	case "initialize":
		return mustJSON(okResponse(req.ID, s.initialize(req.Params)))
	case "ping":
		return mustJSON(okResponse(req.ID, map[string]any{}))
	case "tools/list":
		return mustJSON(okResponse(req.ID, map[string]any{"tools": toolDefs()}))
	case "tools/call":
		return mustJSON(okResponse(req.ID, s.callTool(req.Params)))
	default:
		return mustJSON(errorResponse(req.ID, codeMethodNotFound, "method not found: "+req.Method))
	}
}

func okResponse(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func errorResponse(id json.RawMessage, code int, message string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}}
}

// mustJSON marshals a response. Every value here is a plain map of JSON-safe
// types, so a marshal error would be a programming mistake; the fallback keeps
// the frame valid rather than writing a partial line.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	return b
}

func (s *server) initialize(raw json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(raw, &p)
	version := DefaultProtocolVersion
	for _, v := range SupportedProtocolVersions {
		if v == p.ProtocolVersion {
			version = v
			break
		}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": ServerName, "version": s.version},
		"instructions":    "A2A moves messages between nodes. Send to a peer, read this node's inbox, acknowledge what is taken, complete it with an outcome when the work ends, ask the loop guard before answering unattended, list peers.",
	}
}

// toolResult is the tools/call result. isError marks a refusal the model
// should read and act on; a transport error is a frame the server could not
// understand.
type toolResult struct {
	Content []contentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func toolText(text string) toolResult {
	return toolResult{Content: []contentBlock{{Type: "text", Text: text}}}
}

func toolFailure(text string) toolResult {
	r := toolText(text)
	r.IsError = true
	return r
}

func (s *server) callTool(raw json.RawMessage) toolResult {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		return toolFailure(`tools/call needs params with "name" and "arguments"`)
	}
	switch p.Name {
	case "a2a_send":
		return s.toolSend(p.Arguments)
	case "a2a_inbox":
		return s.toolInbox(p.Arguments)
	case "a2a_ack":
		return s.toolAck(p.Arguments)
	case "a2a_complete":
		return s.toolComplete(p.Arguments)
	case "a2a_guard":
		return s.toolGuard(p.Arguments)
	case "a2a_peers":
		return s.toolPeers(p.Arguments)
	case "a2a_whoami":
		return s.toolWhoami(p.Arguments)
	case "":
		return toolFailure("tools/call names no tool")
	}
	return toolFailure(fmt.Sprintf("unknown tool %q; this server provides %s", p.Name, strings.Join(toolNameList(), ", ")))
}

// decodeArguments accepts an absent arguments object as empty, and refuses one
// that is not a JSON object.
func decodeArguments(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil
	}
	if v == nil {
		// A tool with no arguments still has to be handed an object, not a
		// string or a list.
		var probe map[string]any
		if err := json.Unmarshal(raw, &probe); err != nil {
			return fmt.Errorf("arguments: %v", err)
		}
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("arguments: %v", err)
	}
	return nil
}

func (s *server) toolSend(raw json.RawMessage) toolResult {
	const tool = "a2a_send"
	var a struct {
		To     string `json:"to"`
		Text   string `json:"text"`
		Attach string `json:"attach"`
		Idem   string `json:"idem"`
		// FromAgent is not an argument. It is read only to refuse it: the
		// sender is the bearer's agent, and a caller that can type a name
		// must not be able to type someone else's.
		FromAgent json.RawMessage `json:"from_agent"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if len(a.FromAgent) > 0 {
		return toolFailure(tool + ": AGENT_SCOPE: from_agent comes from the bearer and cannot be set by the caller")
	}
	if strings.TrimSpace(a.To) == "" {
		return toolFailure(tool + `: "to" is required`)
	}
	if strings.TrimSpace(a.Text) == "" && strings.TrimSpace(a.Attach) == "" {
		return toolFailure(tool + `: a request needs "text" or "attach"`)
	}
	req := localapi.SendRequest{
		To: a.To, Text: a.Text, Kind: "msg.text",
		IdempotencyKey: a.Idem, DeadlineS: int64((24 * time.Hour) / time.Second),
	}
	if a.Attach != "" {
		abs, err := filepath.Abs(a.Attach)
		if err != nil {
			return toolFailure(tool + ": attach: " + err.Error())
		}
		req.Attach = abs
		req.Kind = "file"
	}
	c, err := s.client()
	if err != nil {
		// A write cannot be served from the files: the daemon is the writer,
		// and a second writer is not an answer.
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	if req.Attach != "" {
		c.HTTP.Timeout = 10 * time.Minute
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &req, &resp); err != nil {
		return s.failed(tool, err)
	}
	return toolText(resp.MsgID)
}

func (s *server) toolAck(raw json.RawMessage) toolResult {
	const tool = "a2a_ack"
	var a struct {
		MsgID string `json:"msg_id"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if strings.TrimSpace(a.MsgID) == "" {
		return toolFailure(tool + `: "msg_id" is required`)
	}
	c, err := s.client()
	if err != nil {
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/ack", &localapi.AckRequest{MsgID: a.MsgID}, &m); err != nil {
		return s.failed(tool, err)
	}
	return toolText(fmt.Sprintf("acked %s (%s)", m.MsgID, m.State))
}

// toolComplete closes a message. It is not a second ack: the conclusion text
// and the outcome travel with it, and the sender's receipt records both. The
// daemon remains the writer, so a completion without a daemon is refused
// rather than written behind its back.
func (s *server) toolComplete(raw json.RawMessage) toolResult {
	const tool = "a2a_complete"
	var a struct {
		MsgID   string `json:"msg_id"`
		Outcome string `json:"outcome"`
		Text    string `json:"text"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if strings.TrimSpace(a.MsgID) == "" {
		return toolFailure(tool + `: "msg_id" is required`)
	}
	if a.Outcome != "done" && a.Outcome != "failed" {
		return toolFailure(tool + `: "outcome" must be "done" or "failed"`)
	}
	if strings.TrimSpace(a.Text) == "" {
		return toolFailure(tool + `: "text" is required: a completion carries the conclusion, not just a state`)
	}
	c, err := s.client()
	if err != nil {
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	var m localapi.Message
	err = c.Do("POST", "/local/v1/complete", &localapi.CompleteRequest{MsgID: a.MsgID, Outcome: a.Outcome, Text: a.Text}, &m)
	if err != nil {
		var le *localapi.Error
		if errors.As(err, &le) && le.Code == localapi.CodeConflict && strings.Contains(le.Message, "COMPLETED") {
			// The daemon says "message <id> is COMPLETED"; a model reads a
			// bare conflict as "retry later", so spell out what it means.
			return toolFailure(fmt.Sprintf("%s: message %s is already completed", tool, a.MsgID))
		}
		return s.failed(tool, err)
	}
	return toolText(fmt.Sprintf("%s %s (outcome %s)", m.MsgID, m.State, a.Outcome))
}

// guardTimeout bounds one helper run: a helper that hangs must not take the
// frame loop with it, and a timed-out guard has no verdict.
const guardTimeout = 60 * time.Second

// toolGuard asks the loop guard whether an unattended responder may answer.
// The rules live in tools/memory/a2a_mem.py and are executed there, never
// reimplemented here: two copies of a safety rule drift, and the one that
// drifts is always the one nobody tests. The helper's stdout and stderr are
// captured into buffers - they never touch the frame stream.
func (s *server) toolGuard(raw json.RawMessage) toolResult {
	const tool = "a2a_guard"
	var a struct {
		MsgID         string `json:"msg_id"`
		CheckText     string `json:"check_text"`
		Cap           *int   `json:"cap"`
		WindowMinutes *int   `json:"window_minutes"`
		MaxTurn       *int   `json:"max_turn"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if strings.TrimSpace(a.MsgID) == "" {
		return toolFailure(tool + `: "msg_id" is required`)
	}
	if err := s.confirmOwn(a.MsgID); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	helper, err := guardHelper()
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	args := []string{"guard", "--msg-id", a.MsgID, "--data-dir", s.dir}
	if db := strings.TrimSpace(os.Getenv("A2A_MEM_DB")); db != "" {
		args = append(args, "--db", db)
	}
	if a.Cap != nil {
		args = append(args, "--cap", strconv.Itoa(*a.Cap))
	}
	if a.WindowMinutes != nil {
		args = append(args, "--window-minutes", strconv.Itoa(*a.WindowMinutes))
	}
	if a.MaxTurn != nil {
		args = append(args, "--max-turn", strconv.Itoa(*a.MaxTurn))
	}
	if a.CheckText != "" {
		args = append(args, "--check-text", a.CheckText)
	}
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, args...)
	cmd.Env = os.Environ()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	out := strings.TrimSpace(stdout.String())
	errText := strings.TrimSpace(stderr.String())
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			switch ee.ExitCode() {
			case 3:
				// A refusal the model must respect, not an exception: the
				// DENY line comes back verbatim as an isError tool result.
				if out == "" {
					out = "DENY: the guard refused without a reason"
				}
				return toolFailure(out)
			case 2:
				return toolFailure(unevaluableDetail(errText))
			default:
				if errText == "" {
					errText = runErr.Error()
				}
				return toolFailure(fmt.Sprintf("guard could not be evaluated: helper exited %d: %s", ee.ExitCode(), errText))
			}
		}
		// It could not be started, or the timeout killed it. Either way there
		// is no verdict, and no verdict is never permission.
		if errText == "" {
			errText = runErr.Error()
		}
		return toolFailure("guard could not be evaluated: " + errText)
	}
	if out == "" {
		// Exit 0 is the helper's allow; a silent allow still gets a line.
		out = "ALLOW"
	}
	return toolText(out)
}

// unevaluableDetail states exit 2 exactly once. The helper already prefixes
// its own stderr message; a wrapper that prefixes it again produces
// "guard could not be evaluated: guard could not be evaluated: ...".
func unevaluableDetail(stderr string) string {
	stderr = strings.TrimSpace(stderr)
	switch {
	case stderr == "":
		return "guard could not be evaluated: the helper exited 2 without a reason"
	case strings.HasPrefix(stderr, "guard could not be evaluated:"):
		return stderr
	}
	return "guard could not be evaluated: " + stderr
}

// guardHelper resolves the memory helper: A2A_GUARD_CMD, then the installed
// path, then PATH. The error names what was tried and the variable that
// overrides it, because "guard unavailable" is not an instruction.
func guardHelper() (string, error) {
	if v := strings.TrimSpace(os.Getenv("A2A_GUARD_CMD")); v != "" {
		if p, err := exec.LookPath(v); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("guard helper not found: A2A_GUARD_CMD=%q is not an executable file; set A2A_GUARD_CMD to the a2a-mem helper", v)
	}
	const installed = "/usr/local/bin/a2a-mem"
	if st, err := os.Stat(installed); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
		return installed, nil
	}
	if p, err := exec.LookPath("a2a-mem"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("guard helper not found: tried %s and \"a2a-mem\" on PATH; set A2A_GUARD_CMD to the a2a-mem helper", installed)
}

func (s *server) toolInbox(raw json.RawMessage) toolResult {
	const tool = "a2a_inbox"
	var a struct {
		All   bool   `json:"all"`
		Stale bool   `json:"stale"`
		Agent string `json:"agent"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	agent := strings.TrimSpace(a.Agent)
	// One bearer, one queue. Naming another agent is refused before the call,
	// and naming none is not a filter: the daemon scopes the answer to the
	// bearer, including all and stale. Naming the bearer's own agent is
	// accepted for clients that send it, but it is still not forwarded: the
	// design's rule is that the request carries no agent filter, and an empty
	// filter that a file reader once took as "everyone" is the bypass this
	// closes. The daemon's answer is the same either way, because the daemon
	// scopes to the bearer too.
	if agent != "" && agent != s.scope.Actor() {
		return toolFailure(tool + ": AGENT_SCOPE: this bearer may read only its own queue")
	}
	if c, err := s.client(); err == nil {
		q := url.Values{}
		switch {
		case a.Stale:
			q.Set("stale", "1")
		case a.All:
			q.Set("all", "1")
		}
		var rows []localapi.Message
		if err := c.Do("GET", "/local/v1/inbox?"+q.Encode(), nil, &rows); err == nil {
			return s.encodeRows(tool, rows)
		} else if !noAnswer(err) {
			// The daemon answered, even if the answer is a refusal: reading
			// the files behind it would be a second, disagreeing view.
			return s.failed(tool, err)
		}
	}
	rows, err := s.inboxFromFiles(a.Stale, a.All)
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	return s.encodeRows(tool, rows)
}

func (s *server) toolPeers(raw json.RawMessage) toolResult {
	const tool = "a2a_peers"
	if err := decodeArguments(raw, nil); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if c, err := s.client(); err == nil {
		var rows []localapi.PathInfo
		if err := c.Do("GET", "/local/v1/peers", nil, &rows); err == nil {
			return s.encodeRows(tool, rows)
		} else if !noAnswer(err) {
			return s.failed(tool, err)
		}
	}
	rows, err := s.peersFromFiles()
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	return s.encodeRows(tool, rows)
}

// toolWhoami reports the identity the bearer named at start-up. It is the
// answer the start-up check proved, and it is the identity every tool call
// actually uses (the token is held, not re-read), so it cannot drift from the
// bearer's scope. No caller-supplied name is consulted.
func (s *server) toolWhoami(raw json.RawMessage) toolResult {
	const tool = "a2a_whoami"
	if err := decodeArguments(raw, nil); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	who := struct {
		Scope   string `json:"scope"`
		Kind    string `json:"kind"`
		Node    string `json:"node"`
		Agent   string `json:"agent"`
		Version string `json:"version"`
	}{s.scope.Principal(), string(agenttok.KindAgent), s.scope.Node(), s.scope.Actor(), s.version}
	b, err := json.MarshalIndent(who, "", "  ")
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	return toolText(string(b))
}

// encodeRows writes the rows exactly as `--json` prints them. The objects are
// the client model's interface: a reshaped field is a silent break.
func (s *server) encodeRows(tool string, rows any) toolResult {
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	return toolText(string(b))
}

// failed turns an error the daemon gave into a tool result. A2A refusals keep
// the CLI's own words (UNKNOWN_PEER: ...) so an operator reading a transcript
// can search for them.
func (s *server) failed(tool string, err error) toolResult {
	var le *localapi.Error
	if errors.As(err, &le) {
		return toolFailure(tool + ": " + le.Error())
	}
	if noAnswer(err) {
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	return toolFailure(tool + ": " + err.Error())
}

// noAnswer reports whether err means the daemon did not answer at all: no
// record beside the data directory, a socket that is gone, or a daemon from
// before this endpoint existed. Anything else it said is an answer.
func noAnswer(err error) bool {
	return errors.Is(err, localapi.ErrNoDaemon) || errors.Is(err, localapi.ErrNotServed)
}

// confirmOwn refuses a msg_id that is not in this bearer's inbox. The guard
// helper judges any message in the store, so without this check an agent-scoped
// server could ask about another agent's mail and learn from the verdict.
//
// The question is asked of the daemon, whose inbox query is already scoped to
// the bearer. When no daemon answers, the same store the inbox falls back to is
// the answer, scoped the same way by inboxFromFiles: a stopped daemon must not
// turn the guard into either a blanket refusal (the inbox still works) or a
// blank cheque (the store is not scoped by itself).
func (s *server) confirmOwn(msgID string) error {
	if c, err := s.client(); err == nil {
		var rows []localapi.Message
		err := c.Do("GET", "/local/v1/inbox?all=1", nil, &rows)
		if err == nil {
			for _, m := range rows {
				if m.MsgID == msgID {
					return nil
				}
			}
			return errors.New("AGENT_SCOPE: msg_id is not in this bearer's inbox")
		}
		if !noAnswer(err) {
			var le *localapi.Error
			if errors.As(err, &le) {
				return fmt.Errorf("%s: cannot confirm the message belongs to this bearer", le.Code)
			}
			return fmt.Errorf("NO_DAEMON: cannot confirm the message belongs to this bearer (%v)", err)
		}
	}
	rows, err := s.inboxFromFiles(false, true)
	if err != nil {
		return fmt.Errorf("NO_DAEMON: cannot confirm the message belongs to this bearer (%v)", err)
	}
	for _, m := range rows {
		if m.MsgID == msgID {
			return nil
		}
	}
	return errors.New("AGENT_SCOPE: msg_id is not in this bearer's inbox")
}

// inboxFromFiles answers the inbox from the store, for a caller whose node has
// no daemon. The scope rules are the daemon's: the bearer's agent sees its own
// queue plus node-wide messages, never another agent's. The operator fallback
// that used to live here is gone: an agent bearer must not become the operator
// just because the daemon stopped.
func (s *server) inboxFromFiles(stale, all bool) ([]localapi.Message, error) {
	agent := s.scope.Actor()
	// A directory with no config.json is not a node, and an empty inbox is the
	// wrong answer for it: the store opens empty rather than failing, so the
	// "is this a node" question is asked first.
	if _, err := config.Load(s.dir); err != nil {
		return nil, readFailure(s.dir, err)
	}
	st, err := store.ReadOnly(s.dir)
	if err != nil {
		return nil, readFailure(s.dir, err)
	}
	now := time.Now()
	if stale {
		cfg, err := config.Load(s.dir)
		if err != nil {
			return nil, readFailure(s.dir, err)
		}
		threshold, _ := opview.Threshold(cfg)
		return opview.StaleRows(st.ListIn(nil), agent, threshold, now), nil
	}
	rows := []localapi.Message{}
	for _, m := range st.ListIn(opview.InboxFilter(agent, all, now)) {
		rows = append(rows, opview.InboxItem(m))
	}
	return rows, nil
}

// peersFromFiles answers the peer list from the roster and the store through
// the one file view the daemon's own fields are defined against
// (peerview.FromFiles): the declaration, not the measurement - with no daemon
// nobody has observed anything, so every row says so (-1 age, SILENT) - plus
// the mail the inbox rows prove arrived (last_rx).
func (s *server) peersFromFiles() ([]localapi.PathInfo, error) {
	return peerview.FromFiles(s.dir)
}

// readFailure is the one sentence an operator can act on when the files are
// unreadable: which directory, and the platform's own reason.
func readFailure(dir string, err error) error {
	return fmt.Errorf("cannot read the data directory %s: %v", dir, err)
}

// toolDefs is the tool surface. Seven tools, no others: send, inbox, ack,
// complete, guard, peers, whoami.
func toolDefs() []map[string]any {
	return []map[string]any{
		{
			"name":        "a2a_send",
			"description": "Send a message to a peer node (or node/agent) over A2A. Returns the message id. Needs the a2a daemon running.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":     map[string]any{"type": "string", "description": "peer node id, or node/agent"},
					"text":   map[string]any{"type": "string", "description": "message text"},
					"attach": map[string]any{"type": "string", "description": "absolute path of a file to send instead of text"},
					"idem":   map[string]any{"type": "string", "description": "idempotency key; a retry with the same key is one message"},
				},
				"required": []string{"to"},
			},
		},
		{
			"name":        "a2a_inbox",
			"description": "List this bearer's messages as the same JSON objects `a2a inbox --json` prints: the agent's own queue plus node-wide messages. Taken, completed and expired messages are hidden unless all is true.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"all":   map[string]any{"type": "boolean", "description": "include taken, completed and expired messages"},
					"stale": map[string]any{"type": "boolean", "description": "only messages unacknowledged longer than the backlog threshold, oldest first"},
					"agent": map[string]any{"type": "string", "description": "read one agent's queue instead of the node-wide one"},
				},
			},
		},
		{
			"name":        "a2a_ack",
			"description": "Acknowledge an inbox message as taken; the sender receives a processed receipt. Needs the a2a daemon running.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id": map[string]any{"type": "string", "description": "message id from a2a_inbox"},
				},
				"required": []string{"msg_id"},
			},
		},
		{
			"name":        "a2a_complete",
			"description": "Complete an acknowledged message with an outcome and the conclusion text; the sender receives an outcome receipt. This is what closes a message - a2a_ack alone leaves it TAKEN. Needs the a2a daemon running.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id":  map[string]any{"type": "string", "description": "message id from a2a_inbox"},
					"outcome": map[string]any{"type": "string", "enum": []string{"done", "failed"}, "description": "how the work ended"},
					"text":    map[string]any{"type": "string", "description": "the conclusion: what was done or why it failed"},
				},
				"required": []string{"msg_id", "outcome", "text"},
			},
		},
		{
			"name":        "a2a_guard",
			"description": "Ask the loop guard (the a2a-mem helper) whether an unattended responder may answer an inbound message. The guard is advisory, but a DENY must not be answered, and exit 2 (could not be evaluated) is not permission. Returns the ALLOW line, or an isError result holding the DENY line verbatim.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id":         map[string]any{"type": "string", "description": "inbound message id to judge"},
					"check_text":     map[string]any{"type": "string", "description": "draft answer; also denied when it is nothing but an acknowledgement"},
					"cap":            map[string]any{"type": "integer", "description": "budget cap for one thread (helper default when omitted)"},
					"window_minutes": map[string]any{"type": "integer", "description": "budget window in minutes (helper default when omitted)"},
					"max_turn":       map[string]any{"type": "integer", "description": "maximum turn in a thread (helper default when omitted)"},
				},
				"required": []string{"msg_id"},
			},
		},
		{
			"name":        "a2a_peers",
			"description": "List this node's peers as the same JSON rows `a2a peers --json` prints.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "a2a_whoami",
			"description": "Report the identity this server speaks with: the bearer's scope, kind, node, agent and the a2a version. There is no argument: the identity comes from the bearer, never from the caller.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
	}
}

func toolNameList() []string {
	defs := toolDefs()
	names := make([]string, 0, len(defs))
	for _, d := range defs {
		names = append(names, d["name"].(string))
	}
	return names
}
