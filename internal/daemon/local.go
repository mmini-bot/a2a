package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/attach"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/doctor"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/service"
	"github.com/mmini-bot/a2a/internal/store"
)

// bindLocalAPI binds the local API on loopback only and builds its server,
// without serving and without writing anything. The daemon start binds every
// required listener first and publishes the start record only when they are all
// up (batch twenty-nine, items 5 and 6); a test that wants a served API calls
// startLocalAPI.
func (n *Node) bindLocalAPI() (net.Listener, *http.Server, error) {
	host, _, err := net.SplitHostPort(n.cfg.APIAddr)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, nil, fmt.Errorf("local API must bind to loopback, got %q", n.cfg.APIAddr)
	}
	ln, err := net.Listen("tcp", n.cfg.APIAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("local API: %w", err)
	}
	// This process's own start time, reported with every response (batch
	// twenty-nine, item 7). Read once, here, before any request can be served.
	if t, terr := service.ProcessStart(os.Getpid()); terr == nil {
		n.selfStarted = t.UTC().Format(time.RFC3339)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /local/v1/send", n.local(n.apiSend))
	mux.HandleFunc("POST /local/v1/credentials/issue", n.local(n.apiCredentialIssue))
	mux.HandleFunc("POST /local/v1/credentials/revoke", n.local(n.apiCredentialRevoke))
	mux.HandleFunc("POST /local/v1/credentials/check", n.local(n.apiCredentialCheck))
	mux.HandleFunc("GET /local/v1/credentials", n.local(n.apiCredentialList))
	n.registerDelegationOperatorRoutes(mux)
	mux.HandleFunc("GET /local/v1/inbox", n.local(n.apiInbox))
	mux.HandleFunc("GET /local/v1/backlog", n.local(n.apiBacklog))
	mux.HandleFunc("POST /local/v1/ack", n.local(n.apiAck))
	mux.HandleFunc("POST /local/v1/complete", n.local(n.apiComplete))
	mux.HandleFunc("GET /local/v1/status", n.local(n.apiStatus))
	mux.HandleFunc("GET /local/v1/whoami", n.local(n.apiWhoami))
	mux.HandleFunc("GET /local/v1/peers", n.local(n.apiPeers))
	mux.HandleFunc("GET /local/v1/reach/{peer}", n.local(n.apiReach))
	mux.HandleFunc("GET /local/v1/health", n.local(n.apiHealth))
	mux.HandleFunc("POST /local/v1/cleanup", n.local(n.apiCleanup))
	mux.HandleFunc("POST /local/v1/blob/gc", n.local(n.apiBlobGC))
	mux.HandleFunc("GET /local/v1/relay", n.local(n.apiRelayStatus))
	mux.HandleFunc("POST /local/v1/relay/drain", n.local(n.apiRelayDrain))
	mux.HandleFunc("POST /local/v1/relay/retire", n.local(n.apiRelayRetire))
	// The stop a supervisor cannot always deliver (batch thirty-two). Windows
	// has no SIGTERM, so the console SIGTERM and the SCM's Stop control are
	// not a channel every platform shares; this endpoint is.
	mux.HandleFunc("POST /local/v1/stop", n.local(n.apiStop))
	mux.HandleFunc("GET /local/v1/conns", n.local(func(*http.Request) (any, error) { return n.conns.Snapshot(), nil }))
	mux.HandleFunc("POST /local/v1/blob/put", n.local(n.apiBlobPut))
	mux.HandleFunc("POST /local/v1/blob/get", n.local(n.apiBlobGet))
	mux.HandleFunc("GET /local/v1/blobstats", n.local(func(*http.Request) (any, error) { return n.blobStats(), nil }))
	// The operator's read-only views: the daemon owns the files, so the daemon
	// answers the questions about them (operations.md, 5.4). A bearer scoped to
	// one agent is refused: these are the operator's questions, and the answer
	// is the node's whole inventory, not one agent's queue.
	mux.HandleFunc("GET /local/v1/keys", n.local(n.apiKeys))
	mux.HandleFunc("GET /local/v1/delegation/{msg}", n.local(n.apiDelegation))
	mux.HandleFunc("GET /local/v1/delegation/ledger", n.local(n.apiLedger))
	mux.HandleFunc("POST /local/v1/delegation/grant", n.local(n.apiGrant))
	mux.HandleFunc("POST /local/v1/delegation/record", n.local(n.apiRecord))
	mux.HandleFunc("GET /local/v1/roster", n.local(n.apiRoster))
	mux.HandleFunc("GET /local/v1/agents", n.local(n.apiAgents))
	mux.HandleFunc("POST /local/v1/agents/keygen", n.local(n.apiAgentKeygen))
	mux.HandleFunc("GET /local/v1/doctor", n.local(n.apiDoctor))
	// The A4b bench's replay route is compiled in only for bench builds
	// (-tags a2atest), never for a shipping binary; see test_ingress.go.
	registerTestIngress(mux, n)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	return ln, srv, nil
}

// serveLocalAPI serves on a bound listener and hands run/ to the operator.
func (n *Node) serveLocalAPI(ln net.Listener, srv *http.Server) {
	go srv.Serve(ln)
	// The address, the bearer and the lock are the operator's door; the rest of
	// the data directory stays the daemon's.
	n.handRunDirToOperator()
}

// startLocalAPI binds, publishes the run files and serves: the shape a test
// that wants a reachable local API uses. A record that cannot be written is
// one warning and the node keeps serving - a node that moves messages without
// saying where it is beats a node that refuses to start because a file would
// not land (batch twenty-eight). Doctor reports the record as unavailable.
func (n *Node) startLocalAPI() (*http.Server, error) {
	ln, srv, err := n.bindLocalAPI()
	if err != nil {
		return nil, err
	}
	if err := n.writeRunFiles(ln.Addr()); err != nil {
		n.warn("the run record could not be written; the daemon is serving, but a command without --data-dir cannot find it from the record",
			"path", service.RunRecordPath(n.dataDir), "err", err.Error())
	}
	n.serveLocalAPI(ln, srv)
	return srv, nil
}

// handRunDirToOperator gives run/ to the account that owns the data directory.
//
// On macOS the daemon runs as root, because a launchd job cannot be granted the
// Local Network permission any other way (operations.md, 5.4). Everything it
// writes is then root's - which is the point: the CLI must ask the daemon
// instead of reading the data. But run/ is not data, it is the door: the
// loopback address, the operator's bearer token, and the lock that says a
// daemon is running. A root-only run/ leaves the operator unable to reach the
// node it owns, so this one directory, and only this one, is handed over.
func (n *Node) handRunDirToOperator() {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := ownerOf(n.dataDir)
	if !ok || uid == 0 {
		return
	}
	run := filepath.Join(n.dataDir, "run")
	if err := os.Chown(run, uid, gid); err != nil {
		n.log.Warn("run/ could not be handed to the account that owns the data directory: the operator's CLI will not reach this daemon",
			"dir", run, "uid", uid, "err", err.Error())
		return
	}
	for _, name := range []string{"api.addr", "api.token", "data_dir", "instance.json", "daemon.lock",
		ReadyName, service.RunMarkerName, service.ConfigRefusalName} {
		p := filepath.Join(run, name)
		if err := os.Chown(p, uid, gid); err != nil && !os.IsNotExist(err) {
			n.log.Warn("a run file could not be handed to the operator", "file", p, "uid", uid, "err", err.Error())
		}
	}
	n.log.Info("run/ belongs to the account that owns the data directory", "uid", uid, "gid", gid)
}

// apiKeys is GET /local/v1/keys: the retained-key view.
func (n *Node) apiKeys(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a keys retained"); err != nil {
		return nil, err
	}
	rep, err := opview.Keys(n.dataDir)
	if err != nil {
		return nil, apiErr(localapi.CodeInternal, "%v", err)
	}
	return rep, nil
}

// apiDelegation is GET /local/v1/delegation/{msg}: the chain one message's data
// moved under. A refusal (no such message, no link, a broken chain) is the
// answer and keeps its code.
func (n *Node) apiDelegation(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a delegation show"); err != nil {
		return nil, err
	}
	v, err := opview.Chain(n.dataDir, r.PathValue("msg"))
	if err != nil {
		var le *localapi.Error
		if errors.As(err, &le) {
			return nil, le
		}
		return nil, apiErr(localapi.CodeInternal, "%v", err)
	}
	return v, nil
}

// apiRoster is GET /local/v1/roster: the installed roster document, byte for
// byte as it is stored (it is what is signed).
func (n *Node) apiRoster(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a roster show"); err != nil {
		return nil, err
	}
	doc, err := opview.Roster(n.dataDir)
	if err != nil {
		var le *localapi.Error
		if errors.As(err, &le) {
			return nil, le
		}
		return nil, apiErr(localapi.CodeInternal, "%v", err)
	}
	return doc, nil
}

// apiDoctor is GET /local/v1/doctor: the deployment gate, answered by the
// process that owns the files and holds the network path. The version is the
// one the asking binary reports, so a CLI that is newer than the running daemon
// is caught by name.
func (n *Node) apiDoctor(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a doctor"); err != nil {
		return nil, err
	}
	version := r.URL.Query().Get("version")
	if version == "" {
		version = n.version
	}
	return doctor.RunInDaemon(n.dataDir, version), nil
}

// apiStop is POST /local/v1/stop: the daemon performs the same orderly stop
// that a console SIGTERM and the SCM's Stop control perform, so a caller on a
// platform with no SIGTERM (Windows) can still ask for one instead of killing
// the process (batch thirty-two). The operator's bearer only: stopping a node
// is not one agent's decision. No body; 202 before the stop begins.
func (n *Node) apiStop(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a stop"); err != nil {
		return nil, err
	}
	if n.stopFn == nil {
		return nil, apiErr(localapi.CodeConflict,
			"this daemon has no run loop of its own (it was not started by daemon.Run), so it cannot be asked to stop through the local API")
	}
	return accepted{
		Body: map[string]any{"stopping": true, "pid": os.Getpid()},
		After: func() {
			n.stopOnce.Do(n.stopFn)
		},
	}, nil
}

// operatorOnly refuses a bearer scoped to a principal other than the legacy
// operator. These views are the operator's: the node's key history, its roster
// document, its health. They are not one agent's queue, and an agent token that
// could read them would be a second operator by accident.
func operatorOnly(r *http.Request, what string) error {
	if p := principalOf(r); !p.IsOperator() {
		return apiErr(localapi.CodeAgentScope,
			"%s answers the operator: this bearer is scoped to %s (use run/api.token)", what, p.Describe())
	}
	return nil
}

type apiFunc func(r *http.Request) (any, error)

// accepted is what a handler returns when the operation has been accepted and
// will be carried out after the answer is written: POST /local/v1/stop answers
// 202 and only then stops the daemon, so the caller is not left holding a
// connection that dies before its answer arrives.
type accepted struct {
	Body  any
	After func()
}

// principalKey carries the principal a request's bearer token is scoped to.
type principalKey struct{}

// principalOf returns the principal the request's token is scoped to. The
// local() wrapper has already refused a request with no usable token, so this
// is never the zero scope inside a handler.
func principalOf(r *http.Request) agenttok.Scope {
	if p, ok := r.Context().Value(principalKey{}).(agenttok.Scope); ok {
		return p
	}
	return agenttok.Scope{}
}

// agentOf returns the actor the bearer names: the agent name, the human id, or
// "operator". Queue ownership and from_agent are both written in that short
// form; the node part of an agent principal is already the envelope's from.
func agentOf(r *http.Request) string { return principalOf(r).Actor() }

// local wraps one local API handler. The bearer token must resolve to exactly
// one principal (SPEC 3, review finding 19); the principal it names travels
// with the request, and the handlers that can act for an agent refuse to act
// for a different one.
func (n *Node) local(f apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Which process answered, on every response - a refusal included. A
		// reader that compares this with the supervisor's PID is how "the
		// daemon is healthy" stops being a statement about two processes
		// (batch twenty-nine, item 7).
		w.Header().Set(localapi.HeaderPID, strconv.Itoa(os.Getpid()))
		if n.selfStarted != "" {
			w.Header().Set(localapi.HeaderStarted, n.selfStarted)
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var p agenttok.Scope
		var ok bool
		if n.agents != nil {
			p, ok = n.agents.Scope(got)
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, &localapi.Error{Code: "UNAUTHORIZED", Message: "bad or missing token"})
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
		v, err := f(r)
		if err != nil {
			var e *localapi.Error
			if !errors.As(err, &e) {
				e = &localapi.Error{Code: localapi.CodeInternal, Message: err.Error()}
			}
			writeJSON(w, statusForCode(e.Code), e)
			return
		}
		if a, ok := v.(accepted); ok {
			writeJSON(w, http.StatusAccepted, a.Body)
			// The answer goes out before the work the answer promises: a
			// client that gets 202 has been told the daemon will stop, and
			// shutting down first would kill the connection delivering it.
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if a.After != nil {
				go a.After()
			}
			return
		}
		writeJSON(w, http.StatusOK, v)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiErr(code, format string, a ...any) error {
	return &localapi.Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// statusForCode is the HTTP status that carries one local API error code.
// Unknown codes keep the historical 400. The two L3 policy refusals are 422
// (HTTP 422, design section 4.3), not 400: the request is understood and is
// refused by policy, which an adapter can tell apart.
func statusForCode(code string) int {
	switch code {
	case localapi.CodeAgentScope, localapi.CodeDisabledByProfile:
		return http.StatusForbidden
	case localapi.CodeUnroutable, localapi.CodeNoCurrentPath, localapi.CodeConflict,
		localapi.CodeAlreadyCompleted, localapi.CodeStalePredecessor, localapi.CodeRevisionConflict,
		localapi.CodeRequestConflict:
		return http.StatusConflict
	case localapi.CodeNotFound, localapi.CodeUnknownPeer:
		return http.StatusNotFound
	case localapi.CodeInternal, localapi.CodeIntegrityFailure:
		return http.StatusInternalServerError
	case localapi.CodeInvalidSuccessor:
		return http.StatusBadRequest
	case localapi.CodeL3PayloadForbidden, localapi.CodeL3ReceiverUnverified:
		return http.StatusUnprocessableEntity
	case localapi.CodeL1L2PublicPathForbidden:
		return http.StatusUnprocessableEntity
	case localapi.CodeAttachDenied:
		return http.StatusForbidden
	case localapi.CodeQueueFull:
		return http.StatusTooManyRequests
	}
	return http.StatusBadRequest
}

func decode(r *http.Request, v any) error {
	return decodeLimit(r, v, 2*envelope.MaxInlinePayload)
}

// decodeLimit is decode with an explicit body bound. The send endpoint needs a
// larger one because attach_data carries up to 8 MiB base64-encoded; every
// other endpoint keeps the inline limit.
func decodeLimit(r *http.Request, v any, limit int64) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, limit)).Decode(v); err != nil {
		// A syntax error names the byte offset, never the byte: the body may
		// hold anything, including a value this node must not repeat.
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return apiErr(localapi.CodeBadRequest, "bad JSON at byte %d", se.Offset)
		}
		return apiErr(localapi.CodeBadRequest, "the request body is not valid JSON")
	}
	return nil
}

func (n *Node) apiSend(r *http.Request) (any, error) {
	var req localapi.SendRequest
	// attach_data is up to 8 MiB of bytes, which is roughly 10.7 MiB once
	// base64-encoded; the text field may sit beside it and JSON can expand one
	// byte to six (\u0000), so the body bound must cover both before JSON
	// decoding reads it. Every other endpoint keeps the inline limit.
	if err := decodeLimit(r, &req, int64(attach.MaxBytes)*4/3+6*envelope.MaxInlinePayload+(64<<10)); err != nil {
		return nil, err
	}
	if req.Broadcast || req.To == "*" {
		return n.apiBroadcast(r, req)
	}
	return n.sendDecoded(r, req)
}

func (n *Node) sendDecoded(r *http.Request, req localapi.SendRequest) (any, error) {
	return n.sendDecodedTracked(r, req, nil, nil)
}

func (n *Node) sendDecodedTracked(r *http.Request, req localapi.SendRequest, reusedOut *bool, queueTokenOut *string) (any, error) {
	if req.FromAgent != "" && req.FromAgent != agentOf(r) {
		return nil, apiErr(localapi.CodeAgentScope,
			"this bearer is scoped to %s and cannot send as %q", principalOf(r).Describe(), req.FromAgent)
	}
	req.FromAgent = agentOf(r)
	to, toAgent, _ := strings.Cut(req.To, "/")
	kind := envelope.Kind(req.Kind)
	if kind == "" {
		kind = envelope.KindText
	}
	if mode, _, merr := n.currentDelegationMode(); merr == nil &&
		(mode == delegationprovisioning.ModeContained || mode == delegationprovisioning.ModeReleased) &&
		n.hasDelegationRole(delegationprovisioning.RoleSender) {
		return nil, apiErr(localapi.CodeConflict, "sends are refused in %s mode", mode)
	}
	switch {
	case envelope.IsProtectedKind(kind):
		return nil, apiErr(localapi.CodeBadRequest, "kind %q is not enabled", kind)
	case !envelope.ValidKind(kind) || kind == envelope.KindReceipt:
		return nil, apiErr(localapi.CodeBadRequest, "kind %q cannot be sent in slice 1", kind)
	case req.AttachData != "" && req.Attach != "":
		return nil, apiErr(localapi.CodeBadRequest, "attach and attach_data are mutually exclusive: send one attachment")
	case req.AttachData != "" && kind != envelope.KindFile:
		return nil, apiErr(localapi.CodeBadRequest, "attach_data is an attachment: kind must be file")
	case kind == envelope.KindFile && req.Attach == "" && req.AttachData == "":
		return nil, apiErr(localapi.CodeBadRequest, "kind file needs --attach <path> or attach_data")
	case len(req.Text) > envelope.MaxInlinePayload:
		return nil, apiErr(localapi.CodeTooLarge, "payload %d bytes exceeds the 256 KiB inline limit", len(req.Text))
	case !req.AllowLongText && len(req.Text) > envelope.MaxInlineText:
		return nil, apiErr(localapi.CodeTooLarge,
			"message text is %d bytes, above the %d-byte inline convention (ARCH-383): put the payload in an attachment (--attach or attach_data) and keep the text short; pass --allow-long-text only when the receiver reads the full stored message",
			len(req.Text), envelope.MaxInlineText)
	}
	// The peer is resolved before the payload is classified, so that a refusal
	// never writes a caller-supplied `to` into the audit log (only a roster id
	// can reach that point) and so that an unknown peer keeps answering
	// UNKNOWN_PEER, the precedence this endpoint has always had.
	dest, ok := n.rosterNode(to)
	if !ok || to == n.cfg.NodeID {
		// The destination is not repeated: it is caller text, and a value that
		// looks like an id can still be a credential pasted into the wrong
		// flag. The roster sequence is enough to act on.
		return nil, apiErr(localapi.CodeUnknownPeer, "the destination is not a peer in roster seq %d", n.rs.Seq())
	}
	// L3 classification and payload validation happen here, before anything is
	// stored: no attachment is hashed, no blob written, no row queued for a
	// message the policy refuses. A validated L3 body is replaced by its
	// canonical bytes, and the marker type is forced.
	ls, err := n.classifyL3(&req, kind)
	if err != nil {
		var rf *l3Refuse
		if errors.As(err, &rf) {
			n.auditL3Refusal(req.FromAgent, to, rf)
			return nil, rf.asAPI()
		}
		return nil, err
	}
	// L1/L2 destination-path rule: a declared L1 or L2 payload that is not
	// effective-L3 may be sent only to a peer whose every listen endpoint is a
	// local or overlay literal IP. This runs before any attachment is read or
	// hashed, any blob is written, or any row/idempotency record is created.
	if !ls.effL3 && (req.DataClass == "L1" || req.DataClass == "L2") && !l1l2PathAllowed(dest.Listen) {
		n.audit(map[string]any{
			"side": "sender", "event": "l1l2_public_path_forbidden", "reason": "public_path",
			"peer": to, "from_agent": req.FromAgent, "data_class": req.DataClass,
		})
		return nil, apiErr(localapi.CodeL1L2PublicPathForbidden,
			"%s has a public listen endpoint; an L1 or L2 payload may be sent only to a local or overlay path; nothing queued", to)
	}
	if ls.effL3 {
		req.Text = string(ls.body)
		req.ContentType = ls.media
	}
	// Step 4: the receiver must be one this operator has asserted understands
	// references. This is checked before routing: a policy refusal is not a
	// path problem, and nothing may be queued while it waits for a path.
	if ls.effL3 && !n.l3.receivers[to] {
		rf := &l3Refuse{Code: localapi.CodeL3ReceiverUnverified, Reason: l3scan.ReasonReceiverUnverified,
			Msg: fmt.Sprintf("%s is not on this node's L3 receiver allow-list (A2A_L3_RECEIVERS): this node has no evidence it understands references; nothing queued", to)}
		n.auditL3Refusal(req.FromAgent, to, rf)
		return nil, rf.asAPI()
	}
	mode := n.Mode(to)
	// --require-path fails before anything is written, including when relay is
	// on. A declared gap is UNROUTABLE. A measured gap is NO_CURRENT_PATH.
	// Neither deposits.
	if req.RequirePath && (mode == pairmode.NoPathDeclared || mode == pairmode.NoPathMeasured) {
		if mode == pairmode.NoPathDeclared {
			n.audit(map[string]any{"side": "sender", "event": "unroutable", "peer": to, "kind": kind})
			n.log.Warn("send refused: UNROUTABLE", "peer", to)
			return nil, apiErr(localapi.CodeUnroutable, "no direct path between %s and %s: neither accepts inbound connections; "+
				"this layer does not relay (SPEC 4, D1)", n.cfg.NodeID, to)
		}
		return nil, apiErr(localapi.CodeNoCurrentPath, "no current path to %s (measured); nothing queued", to)
	}
	if mode == pairmode.NoPathDeclared && !n.relayOn() {
		n.audit(map[string]any{"side": "sender", "event": "unroutable", "peer": to, "kind": kind})
		n.log.Warn("send refused: UNROUTABLE", "peer", to)
		return nil, apiErr(localapi.CodeUnroutable, "no direct path between %s and %s: neither accepts inbound connections; "+
			"this layer does not relay (SPEC 4, D1)", n.cfg.NodeID, to)
	}
	dls := req.DeadlineS
	if dls == 0 {
		dls = pairmode.DefaultDeadlineS
	}
	if dls < 1 || dls > pairmode.MaxDeadlineS {
		return nil, apiErr(localapi.CodeBadRequest, "deadline must be 1 s to 7 days")
	}
	if req.Delegation != "" {
		// The link must name a record that exists: a message claiming a chain
		// nobody can show is worse than one with no link at all.
		if n.delegations == nil {
			return nil, apiErr(localapi.CodeBadRequest, "delegation %q: this node has no delegation ledger", req.Delegation)
		}
		if _, ok := n.delegations.RecordRaw(req.Delegation); !ok {
			return nil, apiErr(localapi.CodeBadRequest, "delegation %q is not a recorded re-delegation: a message may only name a record the ledger holds", req.Delegation)
		}
	}
	ct := req.ContentType
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	// The body an idempotency key binds is the plaintext and any attached
	// blobs, addressed to one peer and agent as one kind. Deadline is not part
	// of it: a retry computes "now + duration" again and must still be the
	// same message. The hash is taken before the blob is stored so a conflict
	// does not write a new outbox row or replace the original body.
	// The attachment is resolved once, here, before anything is written. L3
	// traffic was refused above (an L3 message may not carry bytes), so this
	// point is reachable only for non-L3 messages. attach_data is already in
	// memory; a path is opened under A2A_ATTACH_ROOT with the no-symlink walk
	// and that same descriptor is stored - it is never reopened, and it is
	// read exactly once, into the store.
	var attachBytes []byte
	var attachFile *os.File
	attachName := ""
	switch {
	case req.AttachData != "":
		// Bound the allocation before it happens; DecodeString would accept
		// anything the HTTP body allowed. DecodedLen rounds the final padded
		// group up, so allow its two-byte overestimate and check exactly after.
		if n := base64.StdEncoding.DecodedLen(len(req.AttachData)); n > attach.MaxBytes+2 {
			return nil, apiErr(localapi.CodeTooLarge, "attachment is larger than %d bytes", attach.MaxBytes)
		}
		b, derr := base64.StdEncoding.DecodeString(req.AttachData)
		if derr != nil {
			return nil, apiErr(localapi.CodeBadRequest, "attach_data is not valid base64")
		}
		if len(b) == 0 {
			return nil, apiErr(localapi.CodeBadRequest, "attach_data is empty")
		}
		if len(b) > attach.MaxBytes {
			return nil, apiErr(localapi.CodeTooLarge, "attachment is %d bytes; the limit is %d", len(b), attach.MaxBytes)
		}
		attachBytes = b
		attachName = safeAttachName(req.AttachName)
	case req.Attach != "":
		f, oerr := attach.OpenMax(n.attach.roots, req.Attach, blob.MaxSize)
		if oerr != nil {
			return nil, apiErr(localapi.CodeAttachDenied, "%s", attachRefusal(oerr))
		}
		attachFile = f
		defer f.Close()
		attachName = safeAttachName(f.Name())
	}
	var refs []envelope.BlobRef
	var hashes []string
	if attachFile != nil {
		hash, size, perr := blob.PutReader(n.dataDir, attachFile)
		if perr != nil {
			return nil, apiErr(localapi.CodeBadRequest, "attach: the attachment could not be stored")
		}
		refs = []envelope.BlobRef{{Hash: hash, Size: size, ContentType: "application/octet-stream", Name: attachName}}
		hashes = []string{hash}
		n.log.Info("blob stored for send", "hash", hash, "size", size, "name", attachName)
	} else if attachBytes != nil {
		hash, size, perr := blob.PutBytes(n.dataDir, attachBytes)
		if perr != nil {
			return nil, apiErr(localapi.CodeBadRequest, "attach: the attachment could not be stored")
		}
		refs = []envelope.BlobRef{{Hash: hash, Size: size, ContentType: "application/octet-stream", Name: attachName}}
		hashes = []string{hash}
		n.log.Info("blob stored for send", "hash", hash, "size", size, "name", attachName)
	}
	payloadHash := envelope.PayloadHash([]byte(req.Text))
	if req.IdempotencyKey != "" {
		// Checked after the blob store: the store is content-addressed, so a
		// retry writes nothing new, and the check now sees the same hash the
		// envelope will carry. A conflict still writes no outbox row.
		if existing, ok := n.st.FindOutByIdem(req.IdempotencyKey); ok {
			if reusedOut != nil {
				*reusedOut = true
			}
			return n.idemSendResult(existing, to, toAgent, kind, req.FromAgent, payloadHash, req.InReplyTo, req.CorrelationID, ct, hashes)
		}
	}
	// Reserve the native queue capacity before the side-effecting outbox write.
	// A gateway submission arrives with its reservation token already held by
	// the shared controller; direct/local sends reserve from the direct class
	// so gateway occupancy can never take their capacity.
	queue := n.ensureOutboxQueue()
	if queue == nil {
		return nil, apiErr(localapi.CodeInternal, "outbox queue admission unavailable")
	}
	var queueToken string
	ownedReservation := false
	if tok := publicgateway.QueueReservationToken(r.Context()); tok != "" {
		queueToken = tok
	} else {
		var reservation *publicgateway.QueueReservation
		var ok bool
		if publicgateway.IsGatewaySubmission(r.Context()) {
			reservation, ok = queue.ReserveGateway()
		} else {
			reservation, ok = queue.ReserveDirect()
		}
		if !ok || reservation == nil {
			return nil, apiErr(localapi.CodeQueueFull, "outbox queue capacity exhausted")
		}
		queueToken = reservation.Token()
		ownedReservation = true
	}
	releaseOwned := func() {
		if ownedReservation && queueToken != "" {
			queue.ReleaseToken(queueToken)
			ownedReservation = false
		}
	}
	pendingReservation := publicgateway.PendingReservationFromContext(r.Context())
	if pendingReservation != nil && !pendingReservation.EnsureCharged() {
		releaseOwned()
		return nil, publicgateway.ErrPendingQuota
	}
	dl := wallClock(time.Now().Add(time.Duration(dls) * time.Second))
	e, raw, err := n.makeEnvelope(to, kind, []byte(req.Text), ct, envOpts{FromAgent: req.FromAgent, ToAgent: toAgent,
		CorrelationID: req.CorrelationID, InReplyTo: req.InReplyTo, IdempotencyKey: req.IdempotencyKey,
		Delegation: req.Delegation, Deadline: dl, Refs: refs})
	if err != nil {
		releaseOwned()
		if errors.Is(err, ErrAgentKeyMissing) {
			// The agent has no key of its own and this node requires one: a
			// refusal with the sentence that says how to enrol, not a 500.
			return nil, apiErr(localapi.CodeConflict, "%v", err)
		}
		return nil, err
	}
	// The class stored with the row is the class on the wire, read back off the
	// signed payload after classification and reply inheritance (ARCH-341 D2,
	// design 3.6.1). Storing the caller's input instead would let a reply the
	// classifier promoted to L3 be recorded as known non-L3, which is the
	// fail-open the veto exists to prevent. A receipt is written the same way in
	// queueReceipt, so every row this build writes carries a class.
	state := n.initialState(to)
	why := "send (" + string(mode) + ")"
	if state == envelope.WaitingPath {
		why = n.waitingForPeer(to, dl)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: to, Kind: kind, FromAgent: req.FromAgent, ToAgent: toAgent,
		CorrelationID: req.CorrelationID, IdempotencyKey: req.IdempotencyKey, PayloadHash: e.PayloadHash,
		ContentType: e.Payload.ContentType, ContentTypeKnown: true,
		BlobHashes: hashes, CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw, RequirePath: req.RequirePath}
	if state == envelope.WaitingPath {
		o.Reason = why
	}
	o.SetState(state, why)
	// A row that is in place but not proven durable is queued: a restart loads
	// it and sends it, so the caller gets the answer of a successful send (and
	// the daemon logs one WARN). Only a write that did not take effect is
	// disk_low. PutOutNew closes the race with another retry of the same key:
	// the loser does not become a second row.
	stored, reused, err := n.st.PutOutNew(o)
	if reused {
		releaseOwned()
		if reusedOut != nil {
			*reusedOut = true
		}
		return n.idemSendResult(stored, to, toAgent, kind, req.FromAgent, e.PayloadHash, req.InReplyTo, req.CorrelationID, ct, hashes)
	}
	if !n.outboxWritten(e.MsgID, "send", err) {
		releaseOwned()
		return nil, apiErr(localapi.CodeDiskLow, "outbox commit failed: %v", err)
	}
	if queueToken != "" {
		n.trackOutboxQueueToken(e.MsgID, queueToken)
		if queueTokenOut != nil {
			*queueTokenOut = queueToken
		}
		ownedReservation = false
	}
	if pendingReservation != nil {
		n.trackOutboxPendingToken(e.MsgID, pendingReservation)
	}
	n.log.Info("message queued", "msg_id", e.MsgID, "peer", to, "kind", string(kind), "state", string(o.State), "mode", string(mode))
	if o.State == envelope.WaitingPath {
		n.log.Warn("waiting for the peer to come online", "msg_id", e.MsgID, "peer", to, "reason", o.Reason, "deadline", e.Deadline)
	}
	if ls.effL3 {
		// Fields only: no body, no digest. A retry that reused an existing row
		// returned above and is not audited twice.
		n.auditL3Accepted(ls, req.FromAgent, to, e.MsgID)
	}
	// Who asked for this send. The caller's principal was known all along (the
	// bearer names it) but never recorded, so "a node emitted twelve messages at
	// once - who wrote them?" had no answer from the machine: audit.log carried
	// the message and not the author. Fields only, no body, and the peer is not
	// repeated from caller text: it is already resolved against the roster above.
	n.st.Audit(map[string]any{
		"side":       "sender",
		"event":      "local_api_send",
		"msg_id":     e.MsgID,
		"peer":       to,
		"kind":       string(kind),
		"principal":  principalOf(r).Principal(),
		"remote":     r.RemoteAddr,
		"user_agent": r.UserAgent(),
	})
	n.wakePeer(to)
	return &localapi.SendResponse{MsgID: e.MsgID, State: string(o.State), Deadline: e.Deadline, Path: n.pathInfo(to)}, nil
}

// idemSendResult answers a local send whose idempotency key is already queued.
// The same body returns that message's id and status and does not wake the
// peer again. A different body, recipient, kind, or sending agent returns the
// original id as a conflict and does not enqueue or overwrite anything.
func (n *Node) idemSendResult(existing *store.OutRecord, to, toAgent string, kind envelope.Kind, fromAgent, payloadHash, inReplyTo, corr, ct string, blobs []string) (any, error) {
	sameThread := false
	if e, perr := envelope.Parse(existing.Envelope); perr == nil {
		sameThread = e.Kind == existing.Kind && !envelope.IsProtectedKind(e.Kind) && e.InReplyTo == inReplyTo && e.Payload != nil && e.Payload.ContentType == ct
	}
	if sameThread && existing.Peer == to && existing.ToAgent == toAgent && existing.Kind == kind &&
		existing.CorrelationID == corr &&
		existing.FromAgent == fromAgent && existing.PayloadHash == payloadHash && sameStrings(existing.BlobHashes, blobs) {
		return &localapi.SendResponse{
			MsgID: existing.MsgID, State: string(existing.State),
			Deadline: ids.Format(existing.Deadline), Path: n.pathInfo(to),
		}, nil
	}
	return nil, &localapi.Error{
		Code:  localapi.CodeConflict,
		MsgID: existing.MsgID,
		Message: fmt.Sprintf("idempotency key %q already belongs to %s; a different body was not sent and the original message was left unchanged",
			existing.IdempotencyKey, existing.MsgID),
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (n *Node) apiBlobPut(r *http.Request) (any, error) {
	var req localapi.BlobPutRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	hash, size, err := blob.Put(n.dataDir, req.Path)
	if err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "%v", err)
	}
	return localapi.BlobRef{Hash: hash, Size: size, Name: filepath.Base(req.Path)}, nil
}

// apiBlobGet copies a verified blob out; only blobs that passed SHA-256
// verification are ever in the store.
func (n *Node) apiBlobGet(r *http.Request) (any, error) {
	var req localapi.BlobGetRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if !blob.ValidHash(req.Hash) || req.Dest == "" {
		return nil, apiErr(localapi.CodeBadRequest, "need hash sha256:<hex> and dest")
	}
	if !blob.Has(n.dataDir, req.Hash) {
		return nil, apiErr(localapi.CodeNotFound, "no verified blob %s", req.Hash)
	}
	size, err := blob.CopyOut(n.dataDir, req.Hash, req.Dest)
	if err != nil {
		return nil, err
	}
	return localapi.BlobRef{Hash: req.Hash, Size: size, Name: req.Dest}, nil
}

func (n *Node) apiInbox(r *http.Request) (any, error) {
	self := agentOf(r)
	q := r.URL.Query()
	agent, all, stale := q.Get("agent"), q.Get("all") != "", q.Get("stale") != ""
	if stale {
		// The same scope rules as the inbox itself: one bearer, one agent,
		// with the operator the one exception (and it is not silent there).
		if agent != "" && agent != self && self != agenttok.OperatorAgent {
			return nil, apiErr(localapi.CodeAgentScope,
				"this bearer is scoped to %s and cannot read the queue of %q", principalOf(r).Describe(), agent)
		}
		if agent == "" {
			agent = self
		}
	}
	privileged := false
	if !stale {
		if agent != "" && agent != self {
			// One bearer, one agent - with one exception that is not silent: the
			// human operator (root on this host, holding run/api.token) may read
			// any local queue, and the read is audited naming both the reader and
			// the queue's owner. Looking must not depend on borrowing an agent's
			// credential, because a borrowed credential makes the audit trail lie
			// about who read what (Mark's ruling, batch 8; SPEC 9).
			if self != agenttok.OperatorAgent {
				return nil, apiErr(localapi.CodeAgentScope,
					"this bearer is scoped to %s and cannot read the queue of %q", principalOf(r).Describe(), agent)
			}
			privileged = true
		} else {
			// A scoped token sees its own queue plus node-wide messages; it does
			// not see another agent's mail just because it left the filter empty.
			agent = self
		}
	}
	// read is the one projection the ordinary answer and every wake of a long
	// poll share: the wait re-evaluates the same filter, so a message for
	// another agent cannot end it.
	read := func(now time.Time) []localapi.Message {
		if stale {
			return n.staleInbox(agent)
		}
		res := []localapi.Message{}
		visible := opview.InboxFilter(agent, all, now)
		for _, m := range n.st.ListIn(visible) {
			item := opview.InboxItem(m)
			if len(m.BlobRefs) > 0 && (m.State == envelope.RxAccepted || m.State == envelope.RxBlobWaiting) {
				item.BlobWait, item.BlobWaitAgeS = n.InboundWait(m, now)
			}
			res = append(res, item)
		}
		return res
	}
	// finish is the one exit: the audit names the request once, however many
	// times the wait looked, and only a request that asked to wait gets the
	// object that carries the timeout mark.
	finish := func(res []localapi.Message, waited, timedOut bool) any {
		if privileged {
			n.audit(map[string]any{"side": "receiver", "event": "privileged_read",
				"reader": self, "owner": agent, "messages": len(res), "all_states": all})
		}
		if !waited {
			return res
		}
		if res == nil {
			res = []localapi.Message{}
		}
		return &localapi.InboxWaitResponse{Messages: res, TimedOut: timedOut}
	}
	waitS := 0
	if v := q.Get("wait"); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil {
			return nil, apiErr(localapi.CodeBadRequest, "wait must be a whole number of seconds, got %q", v)
		}
		waitS = localapi.ClampInboxWaitS(secs)
	}
	if waitS == 0 {
		return finish(read(time.Now()), false, false), nil
	}
	res, timedOut, err := n.waitInbox(r.Context(), read, waitS)
	if err != nil {
		// The caller left and its connection with it: there is nobody to
		// answer, and this is not a failure of the inbox.
		return nil, apiErr(localapi.CodeBadRequest, "the wait ended without an answer: %v", err)
	}
	return finish(res, true, timedOut), nil
}

// waitInbox is the long poll behind GET /local/v1/inbox?wait=. It returns as
// soon as read finds a row, when the wait elapses, or when the client goes
// away; timedOut says which of the first two ended it, and a disconnect is an
// error because it has no answer.
func (n *Node) waitInbox(ctx context.Context, read func(time.Time) []localapi.Message, waitS int) ([]localapi.Message, bool, error) {
	deadline := time.Now().Add(time.Duration(waitS) * time.Second)
	timer := time.NewTimer(time.Duration(waitS) * time.Second)
	defer timer.Stop()
	for {
		// Subscribe before reading. A commit after this line is caught by the
		// read below or by the closed channel it leaves behind; a commit
		// before it is already visible to the read.
		wake := n.inboxWake.wait()
		if res := read(time.Now()); len(res) > 0 {
			return res, false, nil
		}
		if !time.Now().Before(deadline) {
			return nil, true, nil
		}
		select {
		case <-wake:
			// Look again. The arrival may be another agent's message, in which
			// case the filter still matches nothing and the wait goes on.
		case <-timer.C:
			// The clock ran out. One last read catches a commit that landed
			// between the read above and the timer.
			if res := read(time.Now()); len(res) > 0 {
				return res, false, nil
			}
			return nil, true, nil
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// staleInbox lists the messages that have waited past the backlog threshold,
// oldest first, with the sender, the kind and when each became readable. It is
// the same set `a2a doctor` counts and `a2a peers` summarizes (batch
// twenty-four, item B): visibility of a message that was delivered and never
// read, without a new state or a new wire field.
func (n *Node) staleInbox(agent string) []localapi.Message {
	threshold, _ := opview.Threshold(n.cfg)
	rows := n.st.ListIn(nil)
	return opview.StaleRows(rows, agent, threshold, time.Now())
}

// findInbox resolves the ID within the bearer's scope. Only the sender and
// ID together identify a row. Check ambiguity before any state or claim checks.
func (n *Node) findInbox(r *http.Request, id string) (*store.InRecord, error) {
	return resolveInbox(n.st.FindInAll(id), id, agentOf(r))
}

func resolveInbox(rows []*store.InRecord, id, agent string) (*store.InRecord, error) {
	var match *store.InRecord
	var foreign bool
	for _, m := range rows {
		if !ordinaryIn(m) || m.Kind == envelope.KindReceipt || m.Rejected {
			continue
		}
		if m.ToAgent != "" && m.ToAgent != agent {
			foreign = true
			continue
		}
		if match != nil {
			return nil, apiErr(localapi.CodeConflict, "ambiguous inbox message %s: multiple senders in this bearer's scope", id)
		}
		match = m
	}
	if match != nil {
		return match, nil
	}
	if foreign {
		return nil, apiErr(localapi.CodeAgentScope, "message is outside this bearer's scope")
	}
	return nil, apiErr(localapi.CodeNotFound, "no inbox message %s", id)
}

// commitScopedReceipt repeats the caller's selection under the mutation
// lock. A delivery or purge since findInbox must not change which sender
// an unqualified ID selects, or leave more than one authorized sender.
func (n *Node) commitScopedReceipt(m *store.InRecord, caller, stage, outcome, detail string, fn func(*store.InRecord) error) error {
	check := func(tx *store.InboxTx) error {
		current, err := resolveInbox(tx.FindInAll(m.MsgID), m.MsgID, caller)
		if err != nil {
			return err
		}
		if current.From != m.From || current.ToAgent != m.ToAgent {
			return apiErr(localapi.CodeConflict, "inbox selection changed for message %s", m.MsgID)
		}
		return nil
	}
	return n.commitReceipt(m.From, m.MsgID, stage, outcome, detail, check, fn)
}

// inboxResult reads back only the row authorized by findInbox, even if another
// sender has since delivered a message with the same ID.
func (n *Node) inboxResult(m *store.InRecord) (any, error) {
	var updated *store.InRecord
	_ = n.st.WithInbox(func(tx *store.InboxTx) error {
		updated, _ = tx.Get(m.From, m.MsgID)
		return nil
	})
	if updated == nil || !ordinaryIn(updated) || updated.Rejected || updated.Kind == envelope.KindReceipt || updated.ToAgent != m.ToAgent {
		return nil, apiErr(localapi.CodeNotFound, "no inbox message %s", m.MsgID)
	}
	return opview.InboxItem(updated), nil
}

func (n *Node) apiAck(r *http.Request) (any, error) {
	var req localapi.AckRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	m, err := n.findInbox(r, req.MsgID)
	if err != nil {
		return nil, err
	}
	if req.ClaimOnly && req.ClaimID == "" {
		// Claim-only must never fall back to take(): the flag exists
		// precisely to inspect a claim without taking an AVAILABLE row.
		return nil, apiErr(localapi.CodeNotFound, "message %s is not TAKEN", req.MsgID)
	}
	if req.ClaimID != "" {
		if err := n.takeClaim(m, agentOf(r), req.ClaimID, req.ClaimOnly); err != nil {
			return nil, err
		}
	} else if err := n.take(m, agentOf(r)); err != nil {
		return nil, err
	}
	return n.inboxResult(m)
}

// takeClaim is the per-row claim form of ack. A claim-only call never takes an
// AVAILABLE row: it answers NOT_TAKEN so the caller can ack with the claim.
func (n *Node) takeClaim(m *store.InRecord, caller, claim string, claimOnly bool) error {
	if m.State == envelope.RxTaken {
		if m.TakenBy == caller && m.TakenClaim == claim {
			return nil
		}
		return apiErr(localapi.CodeConflict, "message %s is TAKEN by %s", m.MsgID, m.TakenBy)
	}
	if m.State != envelope.RxAvailable {
		return apiErr(localapi.CodeConflict, "message %s is %s, not AVAILABLE", m.MsgID, m.State)
	}
	if claimOnly {
		return apiErr(localapi.CodeNotFound, "message %s is not TAKEN", m.MsgID)
	}
	if time.Now().After(m.Deadline) {
		return apiErr(localapi.CodeConflict, "message %s is past its deadline", m.MsgID)
	}
	return n.commitScopedReceipt(m, caller, envelope.StageProcessed, "", "", func(r *store.InRecord) error {
		if r.State != envelope.RxAvailable {
			return apiErr(localapi.CodeConflict, "message %s is %s", r.MsgID, r.State)
		}
		if time.Now().After(r.Deadline) {
			return apiErr(localapi.CodeConflict, "message %s is past its deadline", r.MsgID)
		}
		r.TakenAt = ids.Now()
		r.TakenBy = caller
		r.TakenClaim = claim
		r.SetState(envelope.RxTaken, "ack")
		return nil
	})
}

// take moves AVAILABLE -> TAKEN and records, in the same durable write, the
// processed receipt the sender is owed.
func (n *Node) take(m *store.InRecord, caller string) error {
	if m.State == envelope.RxTaken {
		return nil
	}
	if m.State != envelope.RxAvailable {
		return apiErr(localapi.CodeConflict, "message %s is %s, not AVAILABLE", m.MsgID, m.State)
	}
	if time.Now().After(m.Deadline) {
		return apiErr(localapi.CodeConflict, "message %s is past its deadline", m.MsgID)
	}
	return n.commitScopedReceipt(m, caller, envelope.StageProcessed, "", "", func(r *store.InRecord) error {
		// The row may have moved since the caller last saw it: the sweeper can
		// expire it, another agent can take it. Decide on the row as it is now.
		if r.State != envelope.RxAvailable {
			return apiErr(localapi.CodeConflict, "message %s is %s", r.MsgID, r.State)
		}
		if time.Now().After(r.Deadline) {
			return apiErr(localapi.CodeConflict, "message %s is past its deadline", r.MsgID)
		}
		r.TakenAt = ids.Now()
		r.TakenBy = caller
		r.SetState(envelope.RxTaken, "ack")
		return nil
	})
}

// completeAnsweredFor reports whether a complete on a COMPLETED row is the
// caller's own retry rather than a competing claim on it. It applies the same
// entitlement the take path applies to a TAKEN row: the caller owns the row
// (or the row records no owner - the pre-claim migration form), and the claim
// it presents is the one the row records (or the row records none).
func completeAnsweredFor(m *store.InRecord, caller, claim string) bool {
	if m.TakenBy != "" && m.TakenBy != caller {
		return false
	}
	return m.TakenClaim == "" || m.TakenClaim == claim
}

func (n *Node) apiComplete(r *http.Request) (any, error) {
	var req localapi.CompleteRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Outcome != "done" && req.Outcome != "failed" && req.Outcome != "rejected" {
		return nil, apiErr(localapi.CodeBadRequest, "outcome must be done, failed or rejected")
	}
	m, err := n.findInbox(r, req.MsgID)
	if err != nil {
		return nil, err
	}
	return n.completeInbox(m, agentOf(r), req)
}

func (n *Node) completeInbox(m *store.InRecord, caller string, req localapi.CompleteRequest) (any, error) {
	// An inbound marker row completes with the outcome vocabulary, never with
	// prose (ARCH-342 section 4.3). A row that is not a marker is unchanged.
	if err := n.checkL3Completion(m, &req); err != nil {
		var rf *l3Refuse
		if errors.As(err, &rf) {
			// The peer identifies the row; its from_agent is the remote
			// peer's own text and is not repeated in this node's audit.
			n.audit(map[string]any{"side": "receiver", "event": "l3_payload_forbidden",
				"reason": rf.Reason, "peer": m.From})
			return nil, rf.asAPI()
		}
		return nil, err
	}
	if m.State == envelope.RxCompleted && completeAnsweredFor(m, caller, req.ClaimID) {
		// The caller already finished this row: this is a retry whose answer
		// it never saw, not a competing completion. Answer it, do not rewrite
		// the row and do not queue a second outcome receipt. A caller that is
		// not entitled to the row falls through to the refusals below.
		return nil, apiErr(localapi.CodeAlreadyCompleted,
			"message %s is already COMPLETED with outcome %s", m.MsgID, m.Outcome)
	}
	if req.ClaimID != "" {
		if m.State != envelope.RxTaken {
			return nil, apiErr(localapi.CodeConflict, "message %s is %s, not TAKEN", m.MsgID, m.State)
		}
		if m.TakenBy != caller {
			// A pre-claim TAKEN row may have no owner recorded. Treat it as a
			// migration row: the first caller that presents a claim may finish
			// it, rather than leaving it stuck forever. Rows written since
			// claims exist always name their owner.
			if !(m.TakenBy == "" && m.TakenClaim == "") {
				return nil, apiErr(localapi.CodeConflict, "message %s is held by %s", m.MsgID, m.TakenBy)
			}
		}
		if m.TakenClaim != "" && m.TakenClaim != req.ClaimID {
			return nil, apiErr(localapi.CodeConflict, "message %s is not held by claim %s", m.MsgID, req.ClaimID)
		}
		// A pre-claim TAKEN row has no TakenClaim; the caller that owns it may
		// finish it, which is the migration path for rows taken before claims.
	}
	if m.State == envelope.RxAvailable {
		if err := n.take(m, caller); err != nil {
			return nil, err
		}
	} else if m.State != envelope.RxTaken {
		return nil, apiErr(localapi.CodeConflict, "message %s is %s", m.MsgID, m.State)
	}
	// Completion and the outcome receipt it owes the sender are one durable
	// write: the receipt bytes live in the row until the outbox has them.
	err := n.commitScopedReceipt(m, caller, envelope.StageOutcome, req.Outcome, req.Text, func(r *store.InRecord) error {
		if r.State != envelope.RxTaken && r.State != envelope.RxAvailable {
			return apiErr(localapi.CodeConflict, "message %s is %s", r.MsgID, r.State)
		}
		r.Outcome, r.OutcomeAt, r.OutcomeDetail = req.Outcome, ids.Now(), req.Text
		r.SetState(envelope.RxCompleted, "complete: "+req.Outcome)
		if r.Claim != nil {
			// The claim's answer outlives the row (see store.Purge), so it
			// records the outcome here, in the same write as the row.
			r.Claim.Outcome, r.Claim.Detail = req.Outcome, req.Text
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return n.inboxResult(m)
}

// StatusOf renders an outbox row for status output.
func StatusOf(o *store.OutRecord) localapi.Status {
	st := localapi.Status{MsgID: o.MsgID, Peer: o.Peer, Kind: string(o.Kind), State: string(o.State), Attempts: o.Attempts,
		Path: o.Path, CreatedAt: o.CreatedAt, Deadline: ids.Format(o.Deadline), AcceptedAt: o.AcceptedAt,
		ProcessedAt: o.ProcessedAt, Outcome: o.Outcome, OutcomeDetail: o.OutcomeDetail, Reason: o.Reason,
		ReceiptStages: o.ReceiptStages, CorrelationID: o.CorrelationID, IdempotencyKey: o.IdempotencyKey,
		ContentType: o.ContentType, ContentTypeKnown: o.ContentTypeKnown}
	if st.ReceiptStages == nil {
		st.ReceiptStages = []string{}
	}
	if !o.HubDeposited.IsZero() {
		st.HubCustody = true
		st.HubDepositedAt = ids.Format(o.HubDeposited)
	}
	if !o.HubNext.IsZero() && o.State.Undelivered() {
		st.HubNext = ids.Format(o.HubNext)
	}
	if o.RetryCount > 0 {
		st.RetryCount = o.RetryCount
		if o.State.Undelivered() && !o.NextAttempt.IsZero() {
			st.NextAttempt = ids.Format(o.NextAttempt)
		}
	}
	return st
}

func (n *Node) statusOf(o *store.OutRecord) localapi.Status {
	s := StatusOf(o)
	if len(o.BlobHashes) > 0 && (o.State == envelope.Accepted || o.State == envelope.BlobWaiting) {
		s.BlobWait, s.BlobWaitAgeS = n.OutboundWait(o, time.Now())
	}
	if o.State == envelope.WaitingPath {
		s.WaitingForPeer = true
		s.WaitingReason = o.Reason
		if s.WaitingReason == "" {
			s.WaitingReason = "waiting for " + o.Peer + " to come online: this message is in the sender's outbox"
			if n.relayOn() {
				s.WaitingReason += "; relay is configured, so the sealed envelope can also be deposited at hub " + n.cfg.Relay.Hub
			} else {
				s.WaitingReason += "; while the sender is asleep nobody delivers it"
			}
		}
	}
	return s
}

func (n *Node) apiWhoami(r *http.Request) (any, error) {
	p := principalOf(r)
	kind := string(p.Kind)
	if p.Kind == agenttok.KindLegacy {
		kind = "operator"
	}
	return localapi.Whoami{Scope: p.Principal(), Kind: kind, Node: p.Node(), Agent: p.Actor()}, nil
}

func (n *Node) apiStatus(r *http.Request) (any, error) {
	q := r.URL.Query()
	id, corr, all := q.Get("msg_id"), q.Get("corr"), q.Get("all") != ""
	if key := q.Get("idem"); key != "" {
		o, ok := n.st.FindOutByIdem(key)
		if !ok || !ordinaryOut(o) {
			return localapi.IdemStatus{Status: http.StatusNotFound}, nil
		}
		// An idempotency key is caller-private. An agent or human bearer may
		// only resolve keys of messages it sent; the legacy operator may
		// inspect any row.
		if p := principalOf(r); !p.IsOperator() && o.FromAgent != p.Actor() {
			return localapi.IdemStatus{Status: http.StatusNotFound}, nil
		}
		env, err := envelope.Parse(o.Envelope)
		if err != nil || env.InReplyTo == "" {
			// A row that cannot prove what it answers is not a committed
			// answer for this key. Fail closed instead of returning 200.
			return localapi.IdemStatus{Status: http.StatusNotFound}, nil
		}
		return localapi.IdemStatus{Status: http.StatusOK, MsgID: o.MsgID, ReplyTo: env.InReplyTo}, nil
	}
	if id != "" {
		o, ok := n.st.GetOut(id)
		if !ok || !ordinaryOut(o) {
			return nil, apiErr(localapi.CodeNotFound, "no outbox message %s", id)
		}
		return []localapi.Status{n.statusOf(o)}, nil
	}
	res := []localapi.Status{}
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return ordinaryOut(o) && (all || !o.IsReceipt) && (corr == "" || o.CorrelationID == corr)
	}) {
		res = append(res, n.statusOf(o))
	}
	return res, nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ids.Format(t)
}

// pathInfo reports mode and evidence for one peer.
func (n *Node) pathInfo(id string) localapi.PathInfo {
	p, ok := n.peer(id)
	if !ok {
		return localapi.PathInfo{Peer: id, Mode: string(pairmode.NoPathDeclared), Reason: "not a peer", Durability: n.st.Durability()}
	}
	now := time.Now()
	n.mu.Lock()
	mode := n.updateModeLocked(p, now)
	ev := n.evidenceLocked(p, now)
	pi := localapi.PathInfo{Peer: id, Mode: string(mode), Reason: p.modeReason, ModeSince: fmtTime(p.modeSince),
		PeerListens: ev.PeerListens, SelfListens: ev.SelfListens, LastDialOK: fmtTime(p.lastDialOK),
		LastDialFail: fmtTime(p.lastDialFail), LastRefused: fmtTime(p.lastRefused), LastError: p.lastErr,
		LastErrorKind: p.lastErrKind, LastContact: fmtTime(p.lastContact), LastRx: fmtTime(p.lastRx.At), MsgsRx: p.msgsRx,
		PeerRosterSeq: p.peerRosterSeq, FirstContact: p.firstContactDone, Durability: n.st.Durability(),
		QuotaRefused: p.quotaRefused, QuotaLastRefused: fmtTime(p.quotaLastRefused)}
	latest := p.lastDialOK
	for _, t := range []time.Time{p.lastDialFail, p.lastRefused, p.lastContact} {
		if t.After(latest) {
			latest = t
		}
	}
	heard := p.lastDialOK
	if p.lastContact.After(heard) {
		heard = p.lastContact
	}
	// Per-endpoint state, in the order the roster advertises the endpoints.
	// An endpoint never tried has no state yet and is reported as all empty.
	pi.Endpoints = []localapi.EndpointInfo{}
	if rn, ok := n.rosterNode(id); ok {
		for _, base := range rn.Listen {
			e := localapi.EndpointInfo{Endpoint: base}
			if st := p.eps[base]; st != nil {
				e.LastError, e.Failures, e.LastOK = st.lastErr, st.failures, fmtTime(st.okAt)
				if now.Before(st.notBefore) {
					e.BackoffUntil = fmtTime(st.notBefore)
				}
			}
			pi.Endpoints = append(pi.Endpoints, e)
		}
	}
	n.mu.Unlock()
	pi.EvidenceAgeS = ageS(latest, now)
	pi.Verdict = string(probe.VerdictFor(ageS(heard, now)))
	if mode == pairmode.NoPathMeasured {
		pi.Reason = strings.TrimSpace(pi.Reason + "; waiting for the peer to come online. Messages stay in this sender's outbox until their deadline. While this sender is asleep, nobody delivers them.")
	}
	pi.OutboxPending = n.pendingCount(id, true)
	return pi
}

func (n *Node) apiPeers(r *http.Request) (any, error) {
	res := []localapi.PathInfo{}
	rr, _ := n.rs.Current()
	for _, rn := range rr.Nodes {
		if rn.ID != n.cfg.NodeID {
			res = append(res, n.pathInfo(rn.ID))
		}
	}
	return res, nil
}

func (n *Node) apiReach(r *http.Request) (any, error) {
	id := r.PathValue("peer")
	if _, ok := n.peer(id); !ok {
		return nil, apiErr(localapi.CodeUnknownPeer, "%q is not a peer", id)
	}
	return n.pathInfo(id), nil
}

// apiBacklog is GET /local/v1/backlog: the one-line answer a script reads -
// how many unacknowledged messages are older than the threshold, and the
// oldest one, named (batch twenty-four, item B).
func (n *Node) apiBacklog(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a peers backlog"); err != nil {
		return nil, err
	}
	threshold, _ := opview.Threshold(n.cfg)
	return opview.Compute(n.st.ListIn(ordinaryIn), threshold, time.Now()), nil
}

func (n *Node) apiHealth(r *http.Request) (any, error) {
	now := time.Now()
	var last time.Time
	n.mu.Lock()
	for _, p := range n.peers {
		// Observed means the peer dialled me, or answered my sync (which it
		// records as contact from me); either is a peer's observation.
		for _, t := range []time.Time{p.lastContact, p.lastSync} {
			if t.After(last) {
				last = t
			}
		}
	}
	n.mu.Unlock()
	age := ageS(last, now)
	relay := n.relayBacklog(now)
	health := map[string]any{"node": n.cfg.NodeID, "observed_by_peer_age_s": age,
		"ok": age >= 0 && age <= 3*probe.IntervalSec, "roster_seq": n.rs.Seq(), "roster_fork": n.rs.Fork() != nil,
		"uptime_s": int64(now.Sub(n.start) / time.Second), "max_rss_bytes": maxRSSBytes(),
		"relay_enabled": relay["enabled"], "relay_hub": relay["hub"], "relay_is_hub": relay["is_hub"],
		"relay_pending_deposits": relay["pending_deposits"], "relay_in_custody": relay["in_custody"],
		"relay_retry_due": relay["retry_due"], "relay_oldest_pending_age_s": relay["oldest_pending_age_s"],
		"relay_next_deposit_at": relay["next_deposit_at"],
		// durability is what this node's records can promise: "full", or
		// "journal-only" where the platform cannot sync a directory and the
		// per-peer journal is the authority instead (SPEC 5). It is a
		// property of the platform, reported once, so no command fails and
		// no caller has to guess.
		"durability": n.st.Durability(),
		// rotation_pending is non-null while the signed roster still names an
		// encryption key this node retains but no longer holds as current
		// (SPEC 9): enc_key, since (the rotation's start) and deadline.
		"rotation_pending": n.RotationPending(),
		// public_gateway reports only the safe local gateway state: disabled,
		// unavailable with a stable code/field, or listening. It carries no
		// configuration values, addresses, or internal error text.
		"public_gateway":        n.PublicGatewayStatus(),
		"public_gateway_health": n.PublicGatewayHealth()}
	for k, v := range n.queueObservability(now) {
		health[k] = v
	}
	return health, nil
}

// relayBacklog summarizes sender-side relay work for a2a health. It stays
// cheap: one pass over outbox rows, no mailbox listing or network work.
func (n *Node) relayBacklog(now time.Time) map[string]any {
	res := map[string]any{"enabled": n.relayOn(), "hub": n.cfg.Relay.Hub, "is_hub": n.isHub(),
		"pending_deposits": 0, "in_custody": 0, "retry_due": 0, "oldest_pending_age_s": int64(-1),
		"next_deposit_at": ""}
	if n.st == nil {
		return res
	}
	nowW := wallClock(now)
	pending, custody, due := 0, 0, 0
	oldest := int64(-1)
	var next time.Time
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool { return ordinaryOut(o) && o.State.Undelivered() }) {
		if !nowW.Before(wallClock(o.Deadline)) || o.RequirePath {
			continue
		}
		eligible := o.State == envelope.WaitingPath
		if o.State == envelope.Queued {
			if p, ok := n.rosterNode(o.Peer); ok && len(p.Listen) == 0 {
				eligible = true
			}
		}
		if !eligible {
			continue
		}
		if !o.HubDeposited.IsZero() {
			custody++
			continue
		}
		pending++
		if created, err := ids.Parse(o.CreatedAt); err == nil {
			age := int64(now.Sub(created) / time.Second)
			if age < 0 {
				age = 0
			}
			if age > oldest {
				oldest = age
			}
		}
		if !o.HubNext.IsZero() {
			if !nowW.Before(wallClock(o.HubNext)) {
				due++
			}
			if next.IsZero() || o.HubNext.Before(next) {
				next = o.HubNext
			}
		}
	}
	res["pending_deposits"] = pending
	res["in_custody"] = custody
	res["retry_due"] = due
	res["oldest_pending_age_s"] = oldest
	if !next.IsZero() {
		res["next_deposit_at"] = ids.Format(next)
	}
	return res
}

// safeAttachName trims a caller-supplied display name to a leaf. The store is
// content-addressed, so the name is presentation only; a traversal-looking
// name is reduced to its base rather than trusted or echoed back.
func safeAttachName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "blob"
	}
	s = filepath.Base(filepath.ToSlash(s))
	if s == "" || s == "." || s == "/" {
		return "blob"
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// attachRefusal turns a confinement error into a fixed sentence. The path is
// caller input and is never repeated: the operator knows which root they set.
func attachRefusal(err error) string {
	switch {
	case errors.Is(err, attach.ErrUnsupported):
		return "attachments are not supported on this platform"
	case errors.Is(err, attach.ErrDenied):
		return "the attachment is outside A2A_ATTACH_ROOT, or is not a regular single-linked file reached without a symlink or '..' component"
	case os.IsNotExist(err):
		return "the attachment is outside A2A_ATTACH_ROOT, or is not a regular single-linked file reached without a symlink or '..' component"
	}
	return "the attachment could not be opened under A2A_ATTACH_ROOT"
}

func (n *Node) registerDelegationOperatorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /local/v1/protected/summary", n.local(n.apiProtectedSummary))
	mux.HandleFunc("POST /local/v1/protected/send", n.local(n.apiProtectedSend))
	mux.HandleFunc("GET /local/v1/protected/status", n.local(n.apiProtectedStatus))
	// The probe route is registered only when protected provisioning is active;
	// an unprovisioned/default-off node keeps its baseline local API with no
	// probe route.
	if n.delegationMode != delegationprovisioning.ModeUnprovisioned &&
		n.delegationMode != delegationprovisioning.ModeProvisioning &&
		n.delegationMode != delegationprovisioning.ModeRetired {
		mux.HandleFunc("POST /local/v1/protected/probe", n.local(n.apiProtectedProbe))
	}
	mux.HandleFunc("POST /local/v1/delegation/protection", n.local(n.apiDelegationProtection))
	mux.HandleFunc("POST /local/v1/delegation/status/credential", n.local(n.statusOperator("register delegation credential", n.apiStatusCredential)))
	mux.HandleFunc("POST /local/v1/delegation/status/revoke", n.local(n.statusOperator("revoke delegation", n.apiStatusRevoke)))
	mux.HandleFunc("POST /local/v1/delegation/status/rule", n.local(n.statusOperator("change delegation rule", n.apiStatusRule)))
	mux.HandleFunc("GET /local/v1/delegation/status", n.local(n.statusOperator("delegation status summary", n.apiStatusSummary)))
}
