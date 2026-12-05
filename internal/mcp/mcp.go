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
// Four tools, no others: send, inbox, ack, peers. There is no delete, no
// roster, no key and no service control. An adapter that can do everything is
// an adapter nobody can reason about, and this one is reachable by a model.
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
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
	// Version is the a2a build version reported in initialize.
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
func Serve(in io.Reader, out io.Writer, opts Options) error {
	s := &server{dir: opts.DataDir, version: opts.Version, log: opts.Stderr}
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
	dir     string
	version string
	log     io.Writer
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
		"instructions":    "A2A moves messages between nodes. Send to a peer, read this node's inbox, acknowledge what is taken, list peers.",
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
	case "a2a_peers":
		return s.toolPeers(p.Arguments)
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
	}
	if err := decodeArguments(raw, &a); err != nil {
		return toolFailure(tool + ": " + err.Error())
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
	c, err := localapi.NewClient(s.dir)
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
	c, err := localapi.NewClient(s.dir)
	if err != nil {
		return toolFailure(fmt.Sprintf("%s: no daemon is serving %s (%v): start the service and try again", tool, s.dir, err))
	}
	var m localapi.Message
	if err := c.Do("POST", "/local/v1/ack", &localapi.AckRequest{MsgID: a.MsgID}, &m); err != nil {
		return s.failed(tool, err)
	}
	return toolText(fmt.Sprintf("acked %s (%s)", m.MsgID, m.State))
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
	if c, err := localapi.NewClient(s.dir); err == nil {
		q := url.Values{}
		if a.Agent != "" {
			q.Set("agent", a.Agent)
		}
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
	rows, err := s.inboxFromFiles(a.Stale, a.All, a.Agent)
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
	if c, err := localapi.NewClient(s.dir); err == nil {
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

// inboxFromFiles answers the inbox from the store, for a caller whose node has
// no daemon. The scope rules are the daemon's: a caller that named no agent
// reads for the operator.
func (s *server) inboxFromFiles(stale, all bool, agent string) ([]localapi.Message, error) {
	if agent == "" {
		agent = agenttok.OperatorAgent
	}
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

// toolDefs is the tool surface. Four tools, no others: send, inbox, ack,
// peers.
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
			"description": "List this node's messages as the same JSON objects `a2a inbox --json` prints. Taken, completed and expired messages are hidden unless all is true.",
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
			"name":        "a2a_peers",
			"description": "List this node's peers as the same JSON rows `a2a peers --json` prints.",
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
