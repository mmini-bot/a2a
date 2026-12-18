// Package googlea2a is a separate gateway from the public A2A protocol onto
// this project's signed envelopes. It is not the daemon's peer listener and
// it is not the local MCP server. With no listen address the daemon does not
// start it, and the native protocol is unchanged.
package googlea2a

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// SupportedMethod is the one JSON-RPC method this gateway implements.
// SendMessage is accepted as an alias for the same call.
const (
	SupportedMethod = "message/send"
	aliasMethod     = "SendMessage"
)

// Sender turns one text message into a native signed envelope. The gateway
// does not sign envelopes itself; the daemon's send path does, so roster,
// encryption, and the local sender checks stay in one place.
type Sender func(ctx context.Context, peer, text string) (msgID, state string, err error)

// Config is the gateway. Listen empty means the gateway is off.
type Config struct {
	Listen      string
	Token       []byte
	NodeID      string
	Agent       string
	DefaultPeer string
	Version     string
}

// Start listens until ctx is cancelled. It returns after the listener is
// bound. A cancelled ctx closes the listener.
func Start(ctx context.Context, cfg Config, send Sender) (*http.Server, error) {
	if strings.TrimSpace(cfg.Listen) == "" {
		return nil, errors.New("google a2a gateway: listen address is empty")
	}
	if len(cfg.Token) == 0 || cfg.NodeID == "" || cfg.Agent == "" || send == nil {
		return nil, errors.New("google a2a gateway: token, node, agent, and sender are required")
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	h := &handler{cfg: cfg, send: send, cardURL: "http://" + ln.Addr().String() + "/"}
	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

type handler struct {
	cfg     Config
	send    Sender
	cardURL string
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/.well-known/agent-card.json" || r.URL.Path == "/.well-known/agent.json"):
		h.agentCard(w)
	case r.Method == http.MethodPost && (r.URL.Path == "/" || r.URL.Path == "/rpc"):
		h.rpc(w, r)
	default:
		http.Error(w, "this gateway serves the agent card and message/send only", http.StatusNotFound)
	}
}

func (h *handler) agentCard(w http.ResponseWriter) {
	card := map[string]any{
		"protocolVersion": "1.0",
		"name":            h.cfg.NodeID + "/" + h.cfg.Agent,
		"description":     "Gateway from the public A2A protocol into this node's signed envelopes. message/send is implemented. Other methods return a JSON-RPC error.",
		"url":             h.cardURL,
		"version":         h.cfg.Version,
		"capabilities": map[string]any{
			"streaming":              false,
			"pushNotifications":      false,
			"stateTransitionHistory": false,
		},
		"defaultInputModes":  []string{"text/plain"},
		"defaultOutputModes": []string{"text/plain"},
		"skills": []map[string]any{{
			"id":          "send-message",
			"name":        "Send a text message",
			"description": "Maps message/send onto one signed native envelope.",
			"tags":        []string{"message"},
		}},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(card)
}

func (h *handler) rpc(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		writeRPC(w, nil, rpcError(-32001, "a bearer token is required"))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeRPC(w, nil, rpcError(-32700, "the request body is larger than 1 MiB or could not be read"))
		return
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeRPC(w, nil, rpcError(-32600, "the body is not a JSON-RPC 2.0 request"))
		return
	}
	if req.Method != SupportedMethod && req.Method != aliasMethod {
		writeRPC(w, req.ID, rpcError(-32601,
			"method "+req.Method+" is not implemented; this gateway implements message/send only"))
		return
	}
	peer, text, ctxID, err := textMessage(req.Params, h.cfg.DefaultPeer)
	if err != nil {
		writeRPC(w, req.ID, rpcError(-32602, err.Error()))
		return
	}
	msgID, state, err := h.send(r.Context(), peer, text)
	if err != nil {
		writeRPC(w, req.ID, rpcError(-32000, err.Error()))
		return
	}
	writeRPC(w, req.ID, map[string]any{
		"task": map[string]any{
			"id":        msgID,
			"contextId": ctxID,
			"status":    map[string]any{"state": "submitted"},
			"metadata": map[string]any{
				"native_msg_id": msgID,
				"native_state":  state,
				"peer":          peer,
			},
		},
	})
}

func (h *handler) authorized(r *http.Request) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got == r.Header.Get("Authorization") {
		return false
	}
	if len(got) != len(h.cfg.Token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), h.cfg.Token) == 1
}

func textMessage(params json.RawMessage, defaultPeer string) (peer, text, contextID string, err error) {
	var p struct {
		Message struct {
			ContextID string `json:"contextId"`
			Parts     []struct {
				Kind string `json:"kind"`
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"parts"`
			Metadata struct {
				Peer string `json:"peer"`
			} `json:"metadata"`
		} `json:"message"`
	}
	if json.Unmarshal(params, &p) != nil {
		return "", "", "", errors.New("params.message is required")
	}
	peer = p.Message.Metadata.Peer
	if peer == "" {
		peer = defaultPeer
	}
	if peer == "" {
		return "", "", "", errors.New("message.metadata.peer is required; this gateway does not choose a recipient")
	}
	var b strings.Builder
	for _, part := range p.Message.Parts {
		if part.Kind != "" && part.Type != "" && part.Kind != part.Type {
			return "", "", "", errors.New("a part cannot set kind and type to different values")
		}
		kind := part.Kind
		if kind == "" {
			kind = part.Type
		}
		if kind != "text" {
			return "", "", "", errors.New("only text parts are supported")
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(part.Text)
	}
	if b.Len() == 0 {
		return "", "", "", errors.New("message/send needs at least one text part")
	}
	return peer, b.String(), p.Message.ContextID, nil
}

func rpcError(code int, message string) map[string]any {
	return map[string]any{"code": code, "message": message}
}

func writeRPC(w http.ResponseWriter, id any, resultOrError any) {
	resp := map[string]any{"jsonrpc": "2.0", "id": id}
	if m, ok := resultOrError.(map[string]any); ok {
		if _, isErr := m["code"]; isErr {
			resp["error"] = m
		} else {
			resp["result"] = m
		}
	} else {
		resp["result"] = resultOrError
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
