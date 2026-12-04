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
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"a2a/internal/auth"
	"a2a/internal/exchange"
	"a2a/internal/identity"
	"a2a/internal/ids"
	"a2a/internal/probe"
	"a2a/internal/roster"
)

// startListener serves /v1/sync, /v1/probe and /v1/roster over TLS with the
// node's self-signed certificate (pinned by SPKI in the roster).
func (n *Node) startListener() (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sync", n.admit(n.handleSync))
	mux.HandleFunc("POST /v1/probe", n.admit(n.handleProbe))
	mux.HandleFunc("GET /v1/roster/{seq}", n.admit(n.handleRoster))
	mux.HandleFunc("POST /v1/blob/session", n.admit(n.handleBlobSession))
	mux.HandleFunc("GET /v1/blob/{hash}", n.admit(n.handleBlobGet))
	mux.HandleFunc("POST /v1/blob/push", n.admit(n.handleBlobPush))
	mux.HandleFunc("PUT /v1/blob/{hash}", n.admit(n.handleBlobPut))
	srv := &http.Server{
		Handler:           mux,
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
		return nil, fmt.Errorf("peer listener: %w", err)
	}
	go func() {
		if err := srv.ServeTLS(&trackedListener{Listener: ln, t: n.conns}, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			n.fatal <- fmt.Errorf("peer listener: %w", err)
		}
	}()
	return srv, nil
}

// admit enforces the 8-session listener limit (SPEC 3).
func (n *Node) admit(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			h(w, r)
		default:
			w.Header().Set("Retry-After", strconv.Itoa(exchange.RetryAfter()))
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	}
}

// readAuthed reads and authenticates a peer request.
func (n *Node) readAuthed(w http.ResponseWriter, r *http.Request) (string, []byte, *auth.Fields, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, exchange.MaxBodyBytes))
	if err != nil {
		http.Error(w, "body: "+err.Error(), http.StatusBadRequest)
		return "", nil, nil, false
	}
	f, err := n.verifier.VerifyRequest(r.Header.Get(auth.HeaderName), r.Method, r.URL.Path, body, n.keyLookup)
	if err != nil {
		n.log.Warn("unauthenticated peer request", "path", r.URL.Path, "remote", r.RemoteAddr, "err", err.Error())
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return "", nil, nil, false
	}
	n.touchContact(f.Node)
	return f.Node, body, f, true
}

func (n *Node) writeSigned(w http.ResponseWriter, r *http.Request, peerID, reqNonce string, v any) {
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
	w.Write(body)
}

func (n *Node) handleProbe(w http.ResponseWriter, r *http.Request) {
	peerID, body, f, ok := n.readAuthed(w, r)
	if !ok {
		return
	}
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

func (n *Node) handleRoster(w http.ResponseWriter, r *http.Request) {
	peerID, _, f, ok := n.readAuthed(w, r)
	if !ok {
		return
	}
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
	rb, err := n.callOnce(ctx, c, rn.Listen, p, method, path, body)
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

// callOnce makes one pass over the peer's endpoints that are not backing off.
// Each outcome is recorded against its own endpoint: a transport failure as
// "cannot reach", an HTTP answer that is not a verified 200 as "reached but
// the service said no". The first endpoint that answers properly ends the
// pass. If every endpoint is backing off it sends nothing and says so.
func (n *Node) callOnce(ctx context.Context, c *http.Client, listen []string, p *peer, method, path string, body []byte) ([]byte, error) {
	try, earliest := n.endpointsToTry(p, listen, time.Now())
	if len(try) == 0 {
		return nil, &backedOffError{until: earliest}
	}
	var unreachable, refusal error
	for _, base := range try {
		rb, refused, floor, err := n.callEndpoint(ctx, c, base, p, method, path, body)
		if err == nil {
			n.endpointOK(p, base)
			return rb, nil
		}
		if ctx.Err() != nil {
			return nil, err // the caller gave up; that says nothing about the endpoint
		}
		n.endpointFailed(p, base, err, refused, path == "/v1/probe", floor)
		if refused {
			refusal = err
		} else {
			unreachable = err
		}
	}
	if refusal != nil {
		return nil, &serviceError{err: refusal}
	}
	return nil, unreachable
}

// callEndpoint sends the request to one endpoint. refused is true when the
// endpoint answered over HTTP but the answer was not a verified 200; floor is
// the Retry-After the endpoint asked for.
func (n *Node) callEndpoint(ctx context.Context, c *http.Client, base string, p *peer, method, path string, body []byte) (rb []byte, refused bool, floor time.Duration, err error) {
	if err := endpointAllowed(base); err != nil {
		return nil, false, 0, err
	}
	u, err := url.Parse(strings.TrimRight(base, "/") + path)
	if err != nil {
		return nil, false, 0, err
	}
	hdr, nonce := auth.SignRequest(n.keys, method, path, body, p.id)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, false, 0, err
	}
	req.Header.Set(auth.HeaderName, hdr)
	req.Header.Set("Content-Type", "application/json")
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
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// The host answered, so this is "reached but refused", not a network
		// failure; it is a policy violation by the endpoint.
		return nil, true, 0, fmt.Errorf("%s %s: redirect refused: the endpoint answered HTTP %d with Location %q; "+
			"redirects are never followed (policy)", method, path, resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, true, 0, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	if err := auth.VerifyResponse(resp.Header.Get(auth.HeaderName), method, path, rb, n.cfg.NodeID, p.id, nonce, n.keyLookup); err != nil {
		return nil, true, 0, err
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
		}
		return
	}
	var resp probe.Response
	if json.Unmarshal(rb, &resp) != nil || resp.Node != p.id {
		n.dialRefused(p, errors.New("bad probe response"))
		return
	}
	n.dialOK(p)
	n.mu.Lock()
	p.peerRosterSeq = resp.RosterSeq
	p.failures, p.notBefore = 0, time.Time{}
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
