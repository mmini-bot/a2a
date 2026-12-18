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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/attach"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/l3scan"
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
	// AttachRoots are the directories an attachment may be read from.
	// Repeatable; empty disables attach entirely. Each is resolved once,
	// with EvalSymlinks, before the first frame is read.
	AttachRoots []string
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
	roots, err := attach.ResolveRoots(opts.AttachRoots)
	if err != nil {
		return fmt.Errorf("--attach-root: %v", err)
	}
	s := &server{dir: opts.DataDir, token: token, scope: scope, version: opts.Version, log: opts.Stderr, attachRoots: roots}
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
	// attachRoots is the resolved --attach-root list. Empty disables attach.
	attachRoots []attach.Root
	// verdicts holds one ALLOW per message, bound to the exact draft bytes
	// and usable once. lastAllowed keeps the hash (or L3 outcome code) of the
	// body that was actually sent, so a later complete still verifies after
	// the verdict was consumed. Both maps are per process: two MCP clients do
	// not share authorisations.
	verdicts    map[string]verdict
	lastAllowed map[string]allowed
	// now is overridable in tests; nil means time.Now.
	now func() time.Time
}

// guardTTL is how long an ALLOW waits to be used. It does not widen what the
// ALLOW authorises: the hash still has to match byte for byte, once.
const guardTTL = 10 * time.Minute

type verdict struct {
	hash string
	at   time.Time
}

// allowed is the body a verdict actually authorised when it was spent. value
// is sha256 hex for prose, or the outcome code for an L3 document; l3 says
// which comparison applies at completion.
type allowed struct {
	value string
	l3    bool
}

func (s *server) nowTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *server) storeVerdict(msgID, hash string) {
	if s.verdicts == nil {
		s.verdicts = map[string]verdict{}
	}
	s.verdicts[msgID] = verdict{hash: hash, at: s.nowTime()}
}

// peekVerdict returns an unexpired verdict without consuming it. A mismatched
// draft is refused but does not burn the authorisation.
func (s *server) peekVerdict(msgID string) (verdict, bool) {
	v, ok := s.verdicts[msgID]
	if !ok {
		return verdict{}, false
	}
	if s.nowTime().Sub(v.at) > guardTTL {
		delete(s.verdicts, msgID)
		return verdict{}, false
	}
	return v, true
}

func (s *server) consumeVerdict(msgID string) { delete(s.verdicts, msgID) }

func (s *server) markAllowed(msgID string, a allowed) {
	if s.lastAllowed == nil {
		s.lastAllowed = map[string]allowed{}
	}
	s.lastAllowed[msgID] = a
}

// allowedFor reports the body a spent ALLOW authorised. It has no expiry on
// purpose: the body was sent, and a conclusion may legitimately be filed long
// after the send. The TTL governs a verdict waiting to be used, not a fact
// about what was already sent.
func (s *server) allowedFor(msgID string) (allowed, bool) {
	a, ok := s.lastAllowed[msgID]
	return a, ok
}

// draftBytes is the exact byte string the guard saw and the hash binds. On an
// L3 row the draft is an outcome document and is canonicalised first: the
// bytes that would be signed are the contract, not the client's spelling of
// them. On every other row the bytes pass through verbatim, even if they
// happen to look like JSON with a schema member: prose is prose, and the class
// comes from the stored row, never from the draft's own claim.
func draftBytes(check string, l3 bool) []byte {
	raw := []byte(check)
	if l3 {
		if canon, err := jcs.Transform(raw); err == nil {
			return canon
		}
	}
	return raw
}

func bodyHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
		To        string          `json:"to"`
		Text      string          `json:"text"`
		Attach    string          `json:"attach"`
		Idem      string          `json:"idem"`
		InReplyTo string          `json:"in_reply_to"`
		Corr      string          `json:"corr"`
		DataClass string          `json:"data_class"`
		Ref       json.RawMessage `json:"ref"`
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
	switch a.DataClass {
	case "", "L0", "L1", "L2", "L3":
	default:
		return toolFailure(tool + ": BAD_ARGS: data_class must be empty, L0, L1, L2 or L3")
	}
	l3 := a.DataClass == "L3"
	// The stored parent decides whether this is an L3 thread, not only the
	// caller's declaration. A reply that omits data_class must not take the
	// prose path and reach the attachment read before anything refuses it; an
	// inbox row that cannot be read leaves the caller's class in force and the
	// daemon still enforces the thread.
	replyL3 := false
	if a.InReplyTo != "" {
		if m, rerr := s.ownMessage(a.InReplyTo); rerr == nil {
			replyL3 = l3scan.StoredIsL3(m.ContentType)
		} else if !errors.Is(rerr, errNotInInbox) {
			// The row could not be read for a reason other than absence: do not
			// guess the class and fall through to the prose path.
			return toolFailure(tool + ": " + rerr.Error())
		}
	}
	if replyL3 && !l3 {
		return toolFailure(tool + ": L3_PAYLOAD_FORBIDDEN: this message is an L3 thread; declare data_class L3 and send an outcome document")
	}
	text := a.Text
	if l3 {
		// L3 is a reference document, not prose, and never bytes. The attach
		// path is refused here, before it is opened: an L3 send must not
		// read a vault path just to have the daemon refuse it later.
		if strings.TrimSpace(a.Attach) != "" {
			return toolFailure(tool + ": L3_PAYLOAD_FORBIDDEN: an L3 message may not carry an attachment; nothing was read or sent")
		}
		if strings.TrimSpace(text) != "" {
			return toolFailure(tool + ": L3_PAYLOAD_FORBIDDEN: an L3 message carries a reference document in ref, not text")
		}
		ref := bytes.TrimSpace(a.Ref)
		if len(ref) == 0 {
			return toolFailure(tool + `: "ref" is required with data_class L3`)
		}
		if ref[0] != '{' {
			return toolFailure(tool + `: BAD_ARGS: "ref" must be a JSON object (the reference or outcome document)`)
		}
		canon, err := jcs.Transform(ref)
		if err != nil {
			return toolFailure(tool + `: BAD_ARGS: "ref" is not a canonicalisable JSON document`)
		}
		text = string(canon)
	} else {
		if len(bytes.TrimSpace(a.Ref)) > 0 {
			return toolFailure(tool + `: BAD_ARGS: "ref" is only meaningful with data_class "L3"`)
		}
		if strings.TrimSpace(text) == "" && strings.TrimSpace(a.Attach) == "" {
			return toolFailure(tool + `: a request needs "text" or "attach"`)
		}
	}
	req := localapi.SendRequest{
		To: a.To, Text: text, Kind: "msg.text",
		IdempotencyKey: a.Idem, InReplyTo: a.InReplyTo, CorrelationID: a.Corr,
		DataClass: a.DataClass, DeadlineS: int64((24 * time.Hour) / time.Second),
	}
	if a.InReplyTo != "" && strings.TrimSpace(a.Attach) != "" {
		// Refused before the file is read: a reply is authorised by the guard,
		// and the guard binds text, not bytes.
		return toolFailure(tool + ": BAD_ARGS: a guarded reply carries text; an attachment cannot be authorised by the guard")
	}
	if strings.TrimSpace(a.Attach) != "" {
		// The server opens the file itself, under its own root, and sends
		// the bytes: a path the daemon would open later is a different
		// object by then.
		data, name, err := attach.ReadAll(s.attachRoots, a.Attach)
		if err != nil {
			return toolFailure(tool + ": ATTACH_DENIED: " + s.attachSentence(err))
		}
		req.AttachData = base64.StdEncoding.EncodeToString(data)
		req.AttachName = name
		req.Kind = "file"
	}
	if a.InReplyTo != "" {
		// A reply is authorised by an ALLOW bound to these exact bytes. No
		// verdict, no send; a different draft is not the one that was
		// checked. The verdict is spent on this one body.
		v, ok := s.peekVerdict(a.InReplyTo)
		if !ok {
			return toolFailure(tool + ": GUARD_REQUIRED: call a2a_guard for the draft before sending a reply")
		}
		if v.hash != bodyHash([]byte(req.Text)) {
			return toolFailure(tool + ": GUARD_DENIED: the ALLOW was for a different draft; send exactly the text that was checked")
		}
		var auth allowed
		if l3 {
			o, _, err := l3scan.ValidateOutcome([]byte(req.Text))
			if err != nil {
				return toolFailure(tool + ": L3_PAYLOAD_FORBIDDEN: a reply in an L3 thread carries an outcome document")
			}
			auth = allowed{value: o.Outcome, l3: true}
		} else {
			auth = allowed{value: bodyHash([]byte(req.Text))}
		}
		s.consumeVerdict(a.InReplyTo)
		c, err := s.client()
		if err != nil {
			return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
		}
		c.HTTP.Timeout = 10 * time.Minute
		var resp localapi.SendResponse
		if err := c.Do("POST", "/local/v1/send", &req, &resp); err != nil {
			return s.failed(tool, err)
		}
		// Retained after the verdict is spent: complete-after-send compares
		// against the body that was actually sent, and nothing else.
		s.markAllowed(a.InReplyTo, auth)
		return toolText(resp.MsgID)
	}
	c, err := s.client()
	if err != nil {
		// A write cannot be served from the files: the daemon is the writer,
		// and a second writer is not an answer.
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	if req.AttachData != "" {
		c.HTTP.Timeout = 10 * time.Minute
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &req, &resp); err != nil {
		return s.failed(tool, err)
	}
	return toolText(resp.MsgID)
}

// attachSentence is the fixed refusal for an attachment. The caller's path is
// never repeated: it is input, and the operator already knows which root they
// configured.
func (s *server) attachSentence(err error) string {
	switch {
	case errors.Is(err, attach.ErrUnsupported):
		return "attachments are not supported on this platform"
	case len(s.attachRoots) == 0:
		return "attach is disabled: start the server with --attach-root <dir>"
	case errors.Is(err, attach.ErrDenied):
		return "the file is not inside an --attach-root as a regular, single-linked file reached without a symlink or '..' component"
	}
	return "the attachment could not be opened"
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
	switch a.Outcome {
	case "done", "failed", "rejected":
	default:
		return toolFailure(tool + `: "outcome" must be "done", "failed" or "rejected"`)
	}
	m, err := s.ownMessage(a.MsgID)
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	l3 := l3scan.StoredIsL3(m.ContentType)
	approvedByVerdict := ""
	if l3 {
		if a.Outcome == "rejected" {
			// A receiver may reject a reference before any outcome exists,
			// and after: empty text or one fixed reason code, never prose.
			if !l3scan.ValidRejectReason(a.Text) {
				return toolFailure(tool + ": GUARD_REQUIRED: a rejected L3 completion carries empty text or a fixed reason code")
			}
		} else {
			// The authorised thing on an L3 thread is the outcome code, not
			// a hash: the document hash and the code differ by construction.
			auth, ok := s.allowedFor(a.MsgID)
			if !ok || !auth.l3 {
				return toolFailure(tool + ": GUARD_REQUIRED: no ALLOW authorises an outcome for this L3 message")
			}
			if auth.value != a.Text {
				return toolFailure(tool + ": GUARD_DENIED: the completion text is not the outcome that was authorised")
			}
			if a.Outcome != auth.value {
				return toolFailure(tool + ": GUARD_DENIED: the outcome field must be the authorised code, not a different state")
			}
		}
	} else {
		if a.Outcome == "rejected" {
			if !l3scan.ValidRejectReason(a.Text) {
				return toolFailure(tool + ": GUARD_REQUIRED: a rejected completion carries empty text or a fixed reason code")
			}
		} else {
			if strings.TrimSpace(a.Text) == "" {
				return toolFailure(tool + `: "text" is required: a completion carries the conclusion, not just a state`)
			}
			h := bodyHash([]byte(a.Text))
			// The body that was sent is the authority on what the conclusion
			// may be; a newer verdict is for the next send, not a replacement
			// for the one already spent. Only when nothing was sent does a
			// fresh ALLOW let a conclusion through, and it is spent here.
			if auth, ok := s.allowedFor(a.MsgID); ok {
				if auth.l3 || auth.value != h {
					return toolFailure(tool + ": GUARD_DENIED: the conclusion is not the body that was allowed and sent")
				}
			} else if v, ok := s.peekVerdict(a.MsgID); ok {
				if v.hash != h {
					return toolFailure(tool + ": GUARD_DENIED: the conclusion is not the draft that was allowed")
				}
				s.consumeVerdict(a.MsgID)
				approvedByVerdict = h
			} else {
				// No ALLOW, and no matching sent body: there is no
				// default-allow path for a conclusion with content.
				return toolFailure(tool + ": GUARD_REQUIRED: call a2a_guard for the conclusion before completing")
			}
		}
	}
	c, err := s.client()
	if err != nil {
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	var m2 localapi.Message
	err = c.Do("POST", "/local/v1/complete", &localapi.CompleteRequest{MsgID: a.MsgID, Outcome: a.Outcome, Text: a.Text}, &m2)
	if err != nil {
		var le *localapi.Error
		if errors.As(err, &le) && le.Code == localapi.CodeConflict && strings.Contains(le.Message, "COMPLETED") {
			// The daemon says "message <id> is COMPLETED"; a model reads a
			// bare conflict as "retry later", so spell out what it means.
			return toolFailure(fmt.Sprintf("%s: message %s is already completed", tool, a.MsgID))
		}
		return s.failed(tool, err)
	}
	if approvedByVerdict != "" {
		// Recorded only after the daemon accepted it: a failed POST must not
		// leave a "sent body" that a later completion could rely on.
		s.markAllowed(a.MsgID, allowed{value: approvedByVerdict})
	}
	return toolText(fmt.Sprintf("%s %s (outcome %s)", m2.MsgID, m2.State, a.Outcome))
}

// guardOutputCap bounds what one helper run may write. A helper that streams
// without end must not exhaust memory before the timeout can stop it.
const guardOutputCap = 64 << 10

// cappedBuffer keeps at most max bytes and records that more arrived; Write
// still reports success so the child is not killed by a broken pipe before
// the frame loop has decided the run is unevaluable.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) <= room {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
			c.over = true
		}
	} else {
		c.over = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string { return c.buf.String() }

// guardTimeout bounds one helper run: a helper that hangs must not take the
// frame loop with it, and a timed-out guard has no verdict. guardWaitDelay is
// the extra grace before exec closes the pipes: a grandchild that inherited
// stdout must not keep Run waiting after the helper itself was killed. Both
// are variables only so a test can shorten them.
var (
	guardTimeout   = 60 * time.Second
	guardWaitDelay = 2 * time.Second
)

// toolGuard asks the loop guard whether an unattended responder may answer.
// The rules live in tools/memory/a2a_mem.py and are executed there, never
// reimplemented here. The draft goes on stdin: argv is visible in ps and in
// crash reports. Only exit 0 is ALLOW, and an ALLOW is bound to the exact
// bytes that were checked and can be spent once.
func (s *server) toolGuard(raw json.RawMessage) toolResult {
	const tool = "a2a_guard"
	var a struct {
		MsgID     string `json:"msg_id"`
		CheckText string `json:"check_text"`
		// Removed arguments are refused, not ignored: a model must not be
		// able to raise its own budget by asking the guard for one.
		Cap           json.RawMessage `json:"cap"`
		WindowMinutes json.RawMessage `json:"window_minutes"`
		MaxTurn       json.RawMessage `json:"max_turn"`
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	if strings.TrimSpace(a.MsgID) == "" {
		return toolFailure(tool + `: "msg_id" is required`)
	}
	if len(a.Cap) > 0 || len(a.WindowMinutes) > 0 || len(a.MaxTurn) > 0 {
		return toolFailure(tool + ": BAD_ARGS: cap, window_minutes and max_turn are not arguments; limits come from the node configuration")
	}
	if strings.TrimSpace(a.CheckText) == "" {
		return toolFailure(tool + `: "check_text" is required: the guard judges the exact draft, and a reply is authorised by nothing else`)
	}
	m, err := s.ownMessage(a.MsgID)
	if err != nil {
		return toolFailure(tool + ": " + err.Error())
	}
	// A fresh check replaces any pending authorisation. Clearing first means a
	// later DENY, an unevaluable run or a timeout cannot leave an earlier
	// ALLOW spendable: the latest verdict for a message is the only one.
	s.consumeVerdict(a.MsgID)
	helper, err := guardHelper()
	if err != nil {
		return toolFailure(tool + ": GUARD_UNEVALUABLE: " + err.Error())
	}
	draft := draftBytes(a.CheckText, l3scan.StoredIsL3(m.ContentType))
	args := []string{"guard", "--msg-id", a.MsgID, "--data-dir", s.dir, "--check-text-file", "-"}
	if db := strings.TrimSpace(os.Getenv("A2A_MEM_DB")); db != "" {
		args = append(args, "--db", db)
	}
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, args...)
	cmd.Env = os.Environ()
	cmd.WaitDelay = guardWaitDelay
	cmd.Stdin = bytes.NewReader(draft)
	var stdout, stderr cappedBuffer
	stdout.max, stderr.max = guardOutputCap, guardOutputCap
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if stdout.over || stderr.over {
		return toolFailure(fmt.Sprintf("%s: GUARD_UNEVALUABLE: the helper wrote more than %d bytes", tool, guardOutputCap))
	}
	out := strings.TrimSpace(stdout.String())
	errText := strings.TrimSpace(stderr.String())
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return toolFailure(fmt.Sprintf("%s: GUARD_UNEVALUABLE: the helper did not finish within %s", tool, guardTimeout))
		}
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
			case 4:
				// A pure acknowledgement is ordinary traffic, not an
				// authorisation. No verdict is stored.
				return toolFailure(tool + ": GUARD_DENIED: the helper judged the draft a pure acknowledgement; it cannot authorise a reply")
			case 2:
				return toolFailure(tool + ": GUARD_UNEVALUABLE: " + unevaluableDetail(errText))
			default:
				if errText == "" {
					errText = runErr.Error()
				}
				return toolFailure(fmt.Sprintf("%s: GUARD_UNEVALUABLE: helper exited %d: %s", tool, ee.ExitCode(), errText))
			}
		}
		if errText == "" {
			errText = runErr.Error()
		}
		return toolFailure(tool + ": GUARD_UNEVALUABLE: " + errText)
	}
	if out == "" {
		// Exit 0 is the helper's allow; a silent allow still gets a line.
		out = "ALLOW"
	}
	// Only this path stores a verdict, and it is bound to the bytes that were
	// handed to the helper.
	s.storeVerdict(a.MsgID, bodyHash(draft))
	return toolText(out)
}

// unevaluableDetail states the helper's own exit-2 sentence exactly once.
func unevaluableDetail(stderr string) string {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return "the helper exited 2 without a reason"
	}
	return stderr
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
			return s.encodeRows(tool, redactRows(rows))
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
	return s.encodeRows(tool, redactRows(rows))
}

// redactRows withholds an L3 row's text when the body does not match the
// marker type it was stored under. The check is per type: applying the
// reference shape to an outcome row would redact every outcome. A near-miss
// marker is treated as L3 (StoredIsL3), and an unparsable body is withheld:
// a malformed L3 body is not shown to a model, and an empty string is the only
// honest answer when the class says "this was not prose".
func redactRows(rows []localapi.Message) []localapi.Message {
	for i := range rows {
		m := &rows[i]
		if !l3scan.StoredIsL3(m.ContentType) {
			continue
		}
		marker, err := l3scan.MarkerOf(m.ContentType)
		if err != nil {
			m.Text, m.Redacted = "", "l3_shape_invalid"
			continue
		}
		switch marker {
		case l3scan.MarkerRef:
			var probe struct {
				Purpose string `json:"purpose"`
			}
			_ = json.Unmarshal([]byte(m.Text), &probe)
			if _, _, verr := l3scan.ValidateReference([]byte(m.Text), map[string]bool{probe.Purpose: true}); verr != nil {
				m.Text, m.Redacted = "", "l3_shape_invalid"
			}
		case l3scan.MarkerOutcome:
			if _, _, verr := l3scan.ValidateOutcome([]byte(m.Text)); verr != nil {
				m.Text, m.Redacted = "", "l3_shape_invalid"
			}
		default:
			m.Text, m.Redacted = "", "l3_shape_invalid"
		}
	}
	return rows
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
	_, err := s.ownMessage(msgID)
	return err
}

// errNotInInbox is the one lookup outcome that means "looked, and this bearer
// does not hold the message". Every other error means the lookup itself failed,
// and the class of the thread is unknown.
var errNotInInbox = errors.New("AGENT_SCOPE: msg_id is not in this bearer's inbox")

// ownMessage returns the inbox row this bearer holds for msgID. The guard
// helper judges any message in the store, so without this check an agent-scoped
// server could ask about another agent's mail and learn from the verdict; the
// same lookup tells complete whether the row is an L3 marker. The question is
// asked of the daemon, whose inbox query is already scoped to the bearer. When
// no daemon answers, the same store the inbox falls back to is the answer,
// scoped the same way by inboxFromFiles: a stopped daemon must not turn the
// guard into either a blanket refusal (the inbox still works) or a blank
// cheque (the store is not scoped by itself).
func (s *server) ownMessage(msgID string) (*localapi.Message, error) {
	if c, err := s.client(); err == nil {
		var rows []localapi.Message
		err := c.Do("GET", "/local/v1/inbox?all=1", nil, &rows)
		if err == nil {
			for i := range rows {
				if rows[i].MsgID == msgID {
					return &rows[i], nil
				}
			}
			return nil, errNotInInbox
		}
		if !noAnswer(err) {
			var le *localapi.Error
			if errors.As(err, &le) {
				return nil, fmt.Errorf("%s: cannot confirm the message belongs to this bearer", le.Code)
			}
			return nil, fmt.Errorf("NO_DAEMON: cannot confirm the message belongs to this bearer (%v)", err)
		}
	}
	rows, err := s.inboxFromFiles(false, true)
	if err != nil {
		return nil, fmt.Errorf("NO_DAEMON: cannot confirm the message belongs to this bearer (%v)", err)
	}
	for i := range rows {
		if rows[i].MsgID == msgID {
			return &rows[i], nil
		}
	}
	return nil, errNotInInbox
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
			"description": "Send a message to a peer node (or node/agent) over A2A. Returns the message id. Needs the a2a daemon running. A reply (in_reply_to) needs a prior a2a_guard ALLOW for exactly this text; the ALLOW is spent once. data_class \"L3\" sends the reference document in ref, never text or an attachment.",
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":          map[string]any{"type": "string", "description": "peer node id, or node/agent"},
					"text":        map[string]any{"type": "string", "description": "message text; refused with data_class L3"},
					"attach":      map[string]any{"type": "string", "description": "path of a file to send; must be inside an --attach-root, and the server sends its bytes"},
					"idem":        map[string]any{"type": "string", "description": "idempotency key; a retry with the same key is one message"},
					"in_reply_to": map[string]any{"type": "string", "description": "msg id of the message this answers; requires a matching a2a_guard ALLOW"},
					"corr":        map[string]any{"type": "string", "description": "correlation id"},
					"data_class":  map[string]any{"type": "string", "enum": []string{"L0", "L1", "L2", "L3"}, "description": "declared payload class; L3 is reference-only"},
					"ref":         map[string]any{"type": "object", "description": "the full L3 reference or outcome document, required with data_class L3"},
				},
				"required": []string{"to"},
			},
		},
		{
			"name":        "a2a_inbox",
			"description": "List this bearer's messages as the same JSON objects `a2a inbox --json` prints: the agent's own queue plus node-wide messages. Taken, completed and expired messages are hidden unless all is true.",
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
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
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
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
			"description": "Complete an acknowledged message with an outcome and the conclusion text; the sender receives an outcome receipt. This is what closes a message - a2a_ack alone leaves it TAKEN. A done/failed conclusion needs an a2a_guard ALLOW for exactly that text. outcome \"rejected\" needs no ALLOW but its text must be empty or a fixed reason code (ref_unavailable, approval_pending, approval_denied, out_of_scope). Needs the a2a daemon running.",
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id":  map[string]any{"type": "string", "description": "message id from a2a_inbox"},
					"outcome": map[string]any{"type": "string", "enum": []string{"done", "failed", "rejected"}, "description": "how the work ended"},
					"text":    map[string]any{"type": "string", "description": "the conclusion; required for done/failed, and must be the draft that was allowed. Optional for rejected (a fixed reason code)."},
				},
				"required": []string{"msg_id", "outcome"},
			},
		},
		{
			"name":        "a2a_guard",
			"description": "Ask the loop guard (the a2a-mem helper) whether an unattended responder may send this exact draft. check_text is required and goes to the helper on stdin. Only exit 0 is ALLOW; a DENY, an unevaluable helper or any other exit is never permission. An ALLOW authorises that exact text for one send.",
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"msg_id":     map[string]any{"type": "string", "description": "inbound message id to judge"},
					"check_text": map[string]any{"type": "string", "description": "the exact draft; it is judged and bound byte for byte"},
				},
				"required": []string{"msg_id", "check_text"},
			},
		},
		{
			"name":        "a2a_peers",
			"description": "List this node's peers as the same JSON rows `a2a peers --json` prints.",
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "a2a_whoami",
			"description": "Report the identity this server speaks with: the bearer's scope, kind, node, agent and the a2a version. There is no argument: the identity comes from the bearer, never from the caller.",
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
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
