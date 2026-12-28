package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/probe"
	"github.com/mmini-bot/a2a/internal/roster"
)

func (n *Node) peerMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sync", n.admit(n.handleSync))
	mux.HandleFunc("POST /v1/probe", n.admit(n.handleProbe))
	mux.HandleFunc("POST "+capabilityPath, n.admit(n.handleDelegationCapabilities))
	mux.HandleFunc("POST "+delegationStatusPath, n.admit(n.handleDelegationStatus))
	mux.HandleFunc("POST "+delegationIssueChallengePath, n.admit(n.handleDelegationIssueChallenge))
	mux.HandleFunc("POST "+delegationIssuePath, n.admit(n.handleDelegationIssue))
	mux.HandleFunc("POST "+delegationSnapshotPath, n.admit(n.handleDelegationSnapshot))
	mux.HandleFunc("POST "+delegationAdmissionPath, n.admit(n.handleDelegationAdmission))
	mux.HandleFunc("GET /v1/roster/{seq}", n.admit(n.handleRoster))
	mux.HandleFunc("POST /v1/blob/session", n.admit(n.handleBlobSession))
	mux.HandleFunc("GET /v1/blob/{hash}", n.admitWith(n.handleBlobGet, admitOpts{selector: blobGetSelector}))
	mux.HandleFunc("POST /v1/blob/push", n.admit(n.handleBlobPush))
	// A blob PUT streams its body: the handler reads it, so the body is not
	// read here and the signed body hash is the hash of no body.
	mux.HandleFunc("PUT /v1/blob/{hash}", n.admitWith(n.handleBlobPut, admitOpts{streamBody: true, selector: blobPutSelector}))
	// Hub routes exist only on the node configured as the hub. Relay defaults
	// off, and a node that is not the hub does not serve them.
	if n.isHub() {
		mux.HandleFunc("POST /v1/hub/deposit", n.admit(n.handleHubDeposit))
		mux.HandleFunc("POST /v1/hub/fetch", n.admit(n.handleHubFetch))
		mux.HandleFunc("POST /v1/hub/ack", n.admit(n.handleHubAck))
	}
	return mux
}

// bindListener binds the peer listener and builds its server without serving.
// The daemon start binds it before anything is published; startListener is the
// bind-and-serve shape the wire tests use.
func (n *Node) bindListener() (net.Listener, *http.Server, error) {
	srv := &http.Server{
		Handler:           n.peerMux(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{n.keys.TLS}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       exchange.SessionTimeout,
		WriteTimeout:      exchange.SessionTimeout,
		IdleTimeout:       exchange.IdleConnTimeout,
		// HTTP/1.1 only: one request per connection lifetime is easy to bound.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	ln, err := net.Listen("tcp", n.cfg.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("peer listener: %w", err)
	}
	return ln, srv, nil
}

// serveListener serves TLS on a bound peer listener.
func (n *Node) serveListener(ln net.Listener, srv *http.Server) {
	go func() {
		if err := srv.ServeTLS(&trackedListener{Listener: ln, t: n.conns}, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			n.fatal <- fmt.Errorf("peer listener: %w", err)
		}
	}()
}

// startListener binds and serves the peer listener.
func (n *Node) startListener() (*http.Server, error) {
	ln, srv, err := n.bindListener()
	if err != nil {
		return nil, err
	}
	n.serveListener(ln, srv)
	return srv, nil
}

// authedHandler is a peer request handler. It only runs for a request whose
// sender has been authenticated, whose budget allowed it, and for which an
// inbound processing slot is held.
type authedHandler func(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields)

// admitOpts says how a route's request has to be read before it can be
// authenticated.
type admitOpts struct {
	// streamBody: the handler reads r.Body itself, as a stream (the blob PUT
	// path). The body is not read here, and the signed body hash is the hash of
	// no body, which is what the sender signs for such a request.
	streamBody bool
	// selector rebuilds the signed selector string from the request as
	// received (see auth.Selector). Nil means the request carries none.
	selector func(*http.Request) string
}

// admit registers a peer handler whose request carries no signed selector.
func (n *Node) admit(h authedHandler) http.HandlerFunc { return n.admitWith(h, admitOpts{}) }

// admitWith serves one peer request. The order is the point (SPEC 3, review
// finding 6):
//
//  1. read the body, within the size bound;
//  2. authenticate the sender - signature, target, body hash, nonce;
//  3. spend one token of that sender's per-sender budget;
//  4. only then reserve one of the 8 inbound sessions and run the handler.
//
// A slot is processing capacity, and a connection that has not proved who it
// is may not hold any of it: an unauthenticated connection can make us read a
// bounded body and nothing more. The budget is checked before the slot for the
// same reason - a refusal costs no capacity, and nothing is queued for a
// sender over its budget.
func (n *Node) admitWith(h authedHandler, o admitOpts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		if !o.streamBody {
			var err error
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, exchange.MaxBodyBytes))
			if err != nil {
				http.Error(w, "body: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		sel := ""
		if o.selector != nil {
			sel = o.selector(r)
		}
		f, err := n.verifier.VerifyRequestSelector(r.Header.Get(auth.HeaderName), r.Method, r.URL.Path, sel, body, n.keyLookup)
		if err != nil {
			n.log.Warn("unauthenticated peer request", "path", r.URL.Path, "remote", r.RemoteAddr, "err", err.Error())
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		peerID := f.Node
		n.touchContact(peerID)
		if !n.withinBudget(w, peerID, r.URL.Path) {
			return
		}
		select {
		case n.inSem <- struct{}{}:
			defer func() { <-n.inSem }()
			// A panic in a handler must not tear down the exchange without a
			// word. The one panic that is deliberate, http.ErrAbortHandler (the
			// drop-response test fault), passes through. Anything else is
			// logged at error level and answered with a clean 500. Panics tied
			// to one envelope are already turned into a rejection of that
			// envelope inside acceptInbound; this is the net under the rest.
			defer func() {
				if rec := recover(); rec != nil {
					if rec == http.ErrAbortHandler {
						panic(rec)
					}
					n.log.Error("panic in a peer request handler", "path", r.URL.Path, "remote", r.RemoteAddr,
						"panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
					http.Error(w, "internal error", http.StatusInternalServerError)
				}
			}()
			h(w, r, peerID, body, f)
		default:
			w.Header().Set("Retry-After", strconv.Itoa(exchange.RetryAfter()))
			n.log.Warn("peer busy: every inbound session is in use", "peer", peerID, "path", r.URL.Path)
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	}
}

// Reason codes a sender can act on. They are carried in A2A-Reason as well as
// in the body, so a sender that only looks at headers still gets the reason.
const (
	reasonHeader = "A2A-Reason"
	// ReasonSenderQuota: this sender is over its per-sender budget. The
	// request was not processed and is not queued - slow down. It is never
	// the answer to a broken peer, so a sender can tell the two apart.
	ReasonSenderQuota = "SENDER_QUOTA"
)

// withinBudget spends one token of peerID's per-sender budget. Over budget it
// answers 429 with ReasonSenderQuota and a Retry-After, and returns false: the
// refusal is immediate and nothing is buffered for the sender.
func (n *Node) withinBudget(w http.ResponseWriter, peerID, path string) bool {
	ok, wait := n.limiter().Allow(peerID)
	if ok {
		return true
	}
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(reasonHeader, ReasonSenderQuota)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":          ReasonSenderQuota,
		"retry_after_s": secs,
		"message":       "per-sender request budget exhausted; this request was not processed and not queued",
	})
	n.noteQuotaRefusal(peerID, path)
	return false
}

// QuotaRefusalAuditInterval is the shortest interval between two audit lines
// for one sender's quota refusals. Every refusal is in the daemon log, which
// rotates with the rest of the log; the audit trail, which is what an auditor
// reads, carries at most one line per sender per this interval, saying how many
// were refused since the previous line. An attacker who can make us write a
// durable audit line per request can fill the disk; a counter cannot (SPEC 3).
const QuotaRefusalAuditInterval = time.Minute

// noteQuotaRefusal counts one refused request against its sender and, at most
// once per interval, makes that count durable in the audit trail and writes one
// log line. The count itself is reported in `a2a peers`, so "is someone
// hammering us" is answered without a line per refused request. There is no
// per-refusal audit event: an attacker who can make us write one would fill the
// disk.
func (n *Node) noteQuotaRefusal(peerID, path string) {
	now := time.Now()
	n.mu.Lock()
	p, known := n.peers[peerID]
	if !known {
		// A refusal is only ever reached after the sender authenticated, so
		// this is a node built without peers (tests); nothing to report.
		n.mu.Unlock()
		return
	}
	p.quotaRefused++
	p.quotaSinceAudit++
	p.quotaLastRefused = now
	emit := p.quotaAuditAt.IsZero() || now.Sub(p.quotaAuditAt) >= QuotaRefusalAuditInterval
	var line map[string]any
	var since, total int64
	var elapsed int64
	if emit {
		if !p.quotaAuditAt.IsZero() {
			elapsed = int64(now.Sub(p.quotaAuditAt) / time.Second)
		}
		since, total = p.quotaSinceAudit, p.quotaRefused
		line = map[string]any{
			"side": "receiver", "event": "quota_refused", "peer": peerID,
			"refused_since_last": since, "refused_total": total,
			"interval_s": elapsed, "path": path,
		}
		p.quotaAuditAt = now
		p.quotaSinceAudit = 0
	}
	n.mu.Unlock()
	if line != nil {
		// Written outside the lock: it is a durable append, and holding the
		// node's mutex across a disk sync would stall every other handler.
		n.audit(line)
		n.log.Warn("per-sender budget refusals", "peer", peerID, "refused_since_last", since,
			"refused_total", total, "interval_s", elapsed, "path", path)
	}
}

// audit writes one audit line. A line that cannot be made durable is logged:
// the event it describes did happen, and losing its record must not be silent.
func (n *Node) audit(ev map[string]any) {
	if err := n.st.Audit(ev); err != nil {
		n.log.Warn("audit line not made durable", "event", fmt.Sprint(ev["event"]), "err", err.Error())
	}
}

func (n *Node) writeSigned(w http.ResponseWriter, r *http.Request, peerID, reqNonce string, v any) {
	n.writeSignedStatus(w, r, peerID, reqNonce, http.StatusOK, v)
}

func (n *Node) writeSignedStatus(w http.ResponseWriter, r *http.Request, peerID, reqNonce string, status int, v any) {
	var body []byte
	if raw, ok := v.([]byte); ok {
		body = raw
	} else {
		var err error
		if body, err = json.Marshal(v); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set(auth.HeaderName, auth.SignResponse(n.keys, r.Method, r.URL.Path, body, peerID, reqNonce))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

func (n *Node) handleProbe(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	var req probe.Request
	_ = json.Unmarshal(body, &req)
	now := time.Now()
	resp := probe.Response{Node: n.cfg.NodeID, Incarnation: n.incarnation, Version: n.version, Now: ids.Format(now),
		UptimeS: int64(now.Sub(n.start) / time.Second), RosterSeq: n.rs.Seq(), RosterFork: n.rs.Fork() != nil,
		OutboxDepth: map[string]int{}, SeenBy: map[string]string{}}
	n.mu.Lock()
	for id, p := range n.peers {
		if !p.lastContact.IsZero() {
			resp.SeenBy[id] = ids.Format(p.lastContact)
		}
	}
	n.mu.Unlock()
	for id := range resp.SeenBy {
		resp.OutboxDepth[id] = n.pendingCount(id, true)
	}
	n.writeSigned(w, r, peerID, f.Nonce, resp)
	n.maybeFetchRoster(peerID, req.RosterSeq)
}

func (n *Node) handleRoster(w http.ResponseWriter, r *http.Request, peerID string, _ []byte, f *auth.Fields) {
	var raw []byte
	if s := r.PathValue("seq"); s == "current" {
		_, raw = n.rs.Current()
	} else if seq, err := strconv.ParseUint(s, 10, 64); err == nil {
		raw, _ = n.rs.Get(seq)
	}
	if raw == nil {
		http.Error(w, "no such roster version", http.StatusNotFound)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

// quotaRefusal is the peer's answer that this sender is over one of its
// per-sender budgets: the request was not processed and is not queued. It is
// never a fault of the path, so it is not recorded against an endpoint; the
// caller backs off for the window it was given, which is how a sender tells
// "slow down" from "broken".
type quotaRefusal struct {
	peer   string
	reason string
	after  time.Duration
}

func (e *quotaRefusal) Error() string {
	return fmt.Sprintf("peer %s refused the request over its per-sender budget (%s); retry after %s",
		e.peer, e.reason, e.after)
}

// busyError carries a 503 Retry-After floor.
type busyError struct{ after time.Duration }

func (e *busyError) Error() string { return fmt.Sprintf("peer busy, retry after %s", e.after) }

// httpClient returns the pinned client for p, rebuilt if the roster pin changed.
func (n *Node) httpClient(p *peer, pin string) *http.Client {
	n.mu.Lock()
	defer n.mu.Unlock()
	if p.client != nil && p.pin == pin {
		return p.client
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           n.conns.dialer(&net.Dialer{Timeout: 5 * time.Second}),
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: exchange.SessionTimeout,
		IdleConnTimeout:       exchange.IdleConnTimeout,
		MaxIdleConnsPerHost:   1,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// No CA: the roster pins the listener's SPKI (SPEC 1).
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || identity.SPKIHash(cs.PeerCertificates[0]) != pin {
					return errors.New("TLS SPKI does not match roster pin")
				}
				return nil
			},
		},
	}
	if p.client != nil {
		p.client.CloseIdleConnections()
	}
	// Redirects are never followed. A peer endpoint answers for itself: a
	// redirect would replay the signed request, body included, at an address
	// the roster never named, and a redirect to http:// would also skip the
	// TLS pin above. The redirect answer itself is returned and refused in
	// callEndpoint (and as a plain non-success status by the blob paths).
	p.client, p.pin = &http.Client{Transport: tr, Timeout: exchange.SessionTimeout, CheckRedirect: noRedirect}, pin
	return p.client
}

// noRedirect stops net/http from following a redirect and hands back the
// redirect response instead.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// endpointAllowed applies the roster's endpoint rule (https origin, host, no
// credentials) at dial time. A roster installed now cannot hold a bad address,
// but one accepted before the rule existed may; it is never dialled.
func endpointAllowed(base string) error {
	if err := roster.ValidateEndpoint(base); err != nil {
		return fmt.Errorf("endpoint refused by policy: %w", err)
	}
	return nil
}

// call performs one authenticated peer request, counting against the
// 4-session outbound limit. It tries the peer's advertised endpoints one by
// one, skipping any that is backing off (endpoints.go).
func (n *Node) call(ctx context.Context, p *peer, method, path string, body []byte) ([]byte, error) {
	return n.callWithHeaders(ctx, p, method, path, body, nil)
}

func (n *Node) callWithHeaders(ctx context.Context, p *peer, method, path string, body []byte, extra map[string]string) ([]byte, error) {
	return n.callWithBody(ctx, p, method, path, func() []byte { return body }, extra)
}

// Build the body after acquiring a session and again on endpoint failover.
// A protected offer may cease to be eligible while the request waits.
func (n *Node) callWithBody(ctx context.Context, p *peer, method, path string, body func() []byte, extra map[string]string) ([]byte, error) {
	rn, ok := n.rosterNode(p.id)
	if !ok || len(rn.Listen) == 0 {
		return nil, &notSentError{errors.New("peer has no listen address")}
	}
	select {
	case n.outSem <- struct{}{}:
		defer func() { <-n.outSem }()
	case <-ctx.Done():
		return nil, &notSentError{ctx.Err()}
	}
	c := n.httpClient(p, rn.TLSSPKI)
	kind, began := exchangeKind(method, path), time.Now()
	rb, err := n.callOnce(ctx, c, rn.Listen, p, method, path, body, extra)
	var backedOff *backedOffError
	switch {
	case errors.As(err, &backedOff):
		// Nothing was sent, so this is neither a failure nor a success.
	case err != nil:
		n.exchangeFailed(p.id, kind, began, err)
	default:
		n.exchangeOK(p.id, kind)
	}
	return rb, err
}

// deniedError marks an authenticated HTTP request that the peer refused for
// authorization/trust reasons (401/403 or an unverifiable response signature).
// Repeating the same request with the same roster cannot make it succeed.
type deniedError struct {
	peer   string
	method string
	path   string
	status int
	reason string
}

func (e *deniedError) Error() string {
	if e.status != 0 {
		msg := fmt.Sprintf("%s %s: HTTP %d: %s", e.method, e.path, e.status, e.reason)
		return strings.TrimSpace(msg)
	}
	return fmt.Sprintf("%s %s: response authentication failed: %s", e.method, e.path, e.reason)
}

// signedRefusalError is a 403 whose A2A-Auth response signature verified. It
// is an authenticated application refusal, not a trust failure: the issuance
// transport parses its delegation.error body for sender classification.
type signedRefusalError struct {
	peer   string
	method string
	path   string
	status int
	body   []byte
}

func (e *signedRefusalError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("%s %s: HTTP %d: %s", e.method, e.path, e.status, string(e.body)))
}

// callOnce makes one pass over the peer's endpoints that are not backing off.
// Each outcome is recorded against its own endpoint: a transport failure as
// "cannot reach", an HTTP answer that is not a verified 200 as "reached but
// the service said no". The first endpoint that answers properly ends the
// pass. If every endpoint is backing off it sends nothing and says so.
func (n *Node) callOnce(ctx context.Context, c *http.Client, listen []string, p *peer, method, path string, body func() []byte, extra map[string]string) ([]byte, error) {
	try, earliest := n.endpointsToTry(p, listen, time.Now())
	if len(try) == 0 {
		return nil, &backedOffError{until: earliest}
	}
	var unreachable, refusal error
	var denial *deniedError
	var preDispatch error
	var dispatched bool
	for _, base := range try {
		rb, refused, floor, err := n.callEndpoint(ctx, c, base, p, method, path, body(), extra)
		if err == nil {
			n.endpointOK(p, base)
			return rb, nil
		}
		var signedRefusal *signedRefusalError
		isSignedRefusal := errors.As(err, &signedRefusal)
		// An authenticated delegation refusal is a definitive answer for an
		// issuance request: even when cancellation races the response, it
		// must not be masked by an earlier transport failure.
		if isSignedRefusal && (path == delegationIssueChallengePath || path == delegationIssuePath) {
			return nil, &serviceError{err: signedRefusal}
		}
		var notSent *notSentError
		isPreDispatch := errors.As(err, &notSent)
		if ctx.Err() != nil {
			// The caller gave up. Prefer an earlier outcome that may have
			// dispatched over a later endpoint that failed before dispatch,
			// so a pre-dispatch marker never hides a possible send.
			if isPreDispatch && !dispatched && denial == nil && refusal == nil && unreachable == nil {
				return nil, err
			}
			if denial != nil {
				return nil, denial
			}
			if refusal != nil {
				return nil, &serviceError{err: refusal}
			}
			if unreachable != nil {
				return nil, unreachable
			}
			return nil, err
		}
		var qr *quotaRefusal
		if errors.As(err, &qr) {
			// Slowness, not failure: nothing is recorded against this endpoint,
			// and the caller waits out the window the peer asked for.
			return nil, err
		}
		// Refusing an optional capability route says nothing about sync.
		// An authenticated application refusal (verified 403) is terminal and
		// says the endpoint is healthy: do not back it off.
		if !isSignedRefusal && (path != capabilityPath || !refused) {
			n.endpointFailed(p, base, err, refused, path == "/v1/probe", floor)
		}
		if isPreDispatch {
			// This endpoint was never dialled. Remember it only while no
			// earlier endpoint may have sent the request.
			preDispatch = err
			continue
		}
		dispatched = true
		if errors.As(err, &denial) {
			denial = err.(*deniedError)
			refusal = err
		} else if refused {
			refusal = err
		} else {
			unreachable = err
		}
	}
	if denial != nil {
		return nil, denial
	}
	if refusal != nil {
		return nil, &serviceError{err: refusal}
	}
	if unreachable != nil {
		return nil, unreachable
	}
	return nil, preDispatch
}

// callEndpoint sends the request to one endpoint. refused is true when the
// endpoint answered over HTTP but the answer was not a verified 200; floor is
// the Retry-After the endpoint asked for.
func (n *Node) callEndpoint(ctx context.Context, c *http.Client, base string, p *peer, method, path string, body []byte, extra map[string]string) (rb []byte, refused bool, floor time.Duration, err error) {
	if err := endpointAllowed(base); err != nil {
		return nil, false, 0, &notSentError{err}
	}
	u, err := url.Parse(strings.TrimRight(base, "/") + path)
	if err != nil {
		return nil, false, 0, &notSentError{err}
	}
	hdr, nonce := auth.SignRequest(n.keys, method, path, body, p.id)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, 0, &notSentError{err}
	}
	req.Header.Set(auth.HeaderName, hdr)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, false, 0, err
	}
	rb, err = io.ReadAll(io.LimitReader(resp.Body, exchange.MaxBodyBytes))
	resp.Body.Close()
	if err != nil {
		return nil, false, 0, err
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		s, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		floor = time.Duration(s) * time.Second
		return nil, true, floor, &busyError{after: floor}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		// The peer is well and is asking for less traffic: one of its
		// per-sender budgets is spent. It carries a reason code so this is
		// never confused with a broken peer.
		s, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		window := time.Duration(s) * time.Second
		reason := resp.Header.Get(reasonHeader)
		if reason == "" {
			reason = ReasonSenderQuota
		}
		return nil, true, window, &quotaRefusal{peer: p.id, reason: reason, after: window}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// The host answered, so this is "reached but refused", not a network
		// failure; it is a policy violation by the endpoint.
		return nil, true, 0, fmt.Errorf("%s %s: redirect refused: the endpoint answered HTTP %d with Location %q; "+
			"redirects are never followed (policy)", method, path, resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if resp.StatusCode == http.StatusForbidden {
			// Verify a 403 response signature before deciding whether it is a
			// trust denial or an authenticated delegation refusal.
			if verr := auth.VerifyResponse(resp.Header.Get(auth.HeaderName), method, path, rb, n.cfg.NodeID, p.id, nonce, n.keyLookup); verr == nil {
				return nil, true, 0, &signedRefusalError{peer: p.id, method: method, path: path, status: resp.StatusCode, body: bytes.Clone(rb)}
			}
		}
		return nil, true, 0, &deniedError{peer: p.id, method: method, path: path, status: resp.StatusCode,
			reason: strings.TrimSpace(string(rb))}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, true, 0, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	if err := auth.VerifyResponse(resp.Header.Get(auth.HeaderName), method, path, rb, n.cfg.NodeID, p.id, nonce, n.keyLookup); err != nil {
		return nil, true, 0, &deniedError{peer: p.id, method: method, path: path, reason: err.Error()}
	}
	return rb, false, 0, nil
}

// probeOnce probes p. The per-endpoint evidence is recorded by callOnce; this
// adds only what is known after the whole probe: a good probe resets the
// peer's sync backoff and wakes its sync loop, so pending work resumes as soon
// as any endpoint answers.
func (n *Node) probeOnce(ctx context.Context, p *peer) {
	body, _ := json.Marshal(probe.Request{From: n.cfg.NodeID, RosterSeq: n.rs.Seq()})
	rb, err := n.call(ctx, p, http.MethodPost, "/v1/probe", body)
	if err != nil {
		var backedOff *backedOffError
		switch {
		case ctx.Err() != nil:
		case errors.As(err, &backedOff):
			n.log.Debug("probe skipped: every endpoint is backing off", "peer", p.id, "until", backedOff.until.Format(time.RFC3339))
		default:
			n.log.Info("probe failed", "peer", p.id, "kind", errorKind(err), "err", err.Error())
			var denied *deniedError
			if errors.As(err, &denied) {
				n.mu.Lock()
				p.denied, p.deniedSeq, p.deniedReason = true, n.rs.Seq(), err.Error()
				n.mu.Unlock()
			}
			// A refusal means the peer answered: the network works. Only a
			// dial that never got an answer counts against the first-round
			// diagnosis.
			n.firstProbeResult(p.id, errorKind(err) == kindRefused)
		}
		return
	}
	var resp probe.Response
	if json.Unmarshal(rb, &resp) != nil || resp.Node != p.id {
		n.dialRefused(p, errors.New("bad probe response"))
		return
	}
	n.dialOK(p)
	n.firstProbeResult(p.id, true)
	n.mu.Lock()
	p.peerRosterSeq = resp.RosterSeq
	p.failures, p.notBefore = 0, time.Time{}
	p.denied, p.deniedReason = false, ""
	n.mu.Unlock()
	n.wakePeer(p.id)
	if resp.RosterFork {
		n.log.Warn("peer reports ROSTER_FORK", "peer", p.id)
	}
	n.maybeFetchRoster(p.id, resp.RosterSeq)
}

// maybeFetchRoster pulls a newer roster (and any missing chain) from a peer
// that has shown a higher seq. Carriage, not authority: Install verifies.
func (n *Node) maybeFetchRoster(peerID string, seq uint64) {
	if seq <= n.rs.Seq() {
		return
	}
	p, ok := n.peer(peerID)
	if !ok {
		return
	}
	if rn, ok := n.rosterNode(peerID); !ok || len(rn.Listen) == 0 {
		return // a peer without a listener carries rosters via sync only (not in slice 1)
	}
	go func() {
		fetch := func(s uint64) ([]byte, error) {
			return n.call(n.ctx, p, http.MethodGet, fmt.Sprintf("/v1/roster/%d", s), nil)
		}
		raw, err := fetch(seq)
		if err != nil {
			n.log.Warn("roster fetch failed", "peer", peerID, "seq", seq, "err", err.Error())
			return
		}
		n.installRoster(raw, fetch, "peer "+peerID)
	}()
}

// RefusedAsQuota reports the quota reason when err is a peer's per-sender
// budget refusal, and "" otherwise. It exists so a caller (and a test) can ask
// the question without knowing the error type.
func RefusedAsQuota(err error) string {
	var qr *quotaRefusal
	if errors.As(err, &qr) {
		if qr.reason == "" {
			return ReasonSenderQuota
		}
		return qr.reason
	}
	return ""
}
