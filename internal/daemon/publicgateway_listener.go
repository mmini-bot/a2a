package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/roster"
)

// publicGatewayRuntime owns every resource of one enabled public gateway:
// its listener/server, registry reload loop, replay store, durable audit
// stream, admission state, and observability counters. All fields are created
// only after configuration validation succeeds.
type publicGatewayRuntime struct {
	cfg            config.PublicGatewayConfig
	configRevision uint64
	now            func() time.Time

	audit        *publicgateway.AuditStream
	auth         *publicgateway.Authenticator
	admission    *publicgateway.AdmissionController
	processor    *publicgateway.Processor
	metrics      *publicgateway.Metrics
	serverTLS    *publicgateway.ServerTLS
	srv          *http.Server
	cancel       context.CancelFunc
	registryDone chan struct{}
	serveDone    chan struct{}
	stopDone     chan struct{}
	stopOnce     sync.Once
	failed       atomic.Bool
}

// daemonGatewayRoster adapts the accepted roster store to the narrow read-only
// view the public gateway authorization and identity layers use.
type daemonGatewayRoster struct{ n *Node }

func (v daemonGatewayRoster) current() *roster.Roster {
	if v.n == nil || v.n.rs == nil {
		return nil
	}
	r, _ := v.n.rs.Current()
	return r
}

func (v daemonGatewayRoster) LocalNodeID() string {
	if v.n == nil || v.n.cfg == nil {
		return ""
	}
	return v.n.cfg.NodeID
}

func (v daemonGatewayRoster) HasNode(node string) bool {
	r := v.current()
	if r == nil {
		return false
	}
	_, ok := r.Lookup(node)
	return ok
}

func (v daemonGatewayRoster) HasAgent(node, agent string) bool {
	r := v.current()
	if r == nil {
		return false
	}
	rn, ok := r.Lookup(node)
	return ok && rn.HasAgent(agent)
}

func (v daemonGatewayRoster) AgentKey(node, agent string) (string, bool) {
	r := v.current()
	if r == nil {
		return "", false
	}
	rn, ok := r.Lookup(node)
	if !ok {
		return "", false
	}
	return rn.AgentKey(agent)
}

// gatewayLimitedListener enforces the configured connection cap at accept
// time. An over-cap connection is closed immediately rather than queued.
type gatewayLimitedListener struct {
	net.Listener
	limiter *publicgateway.ConnectionLimiter
}

func (l *gatewayLimitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		lease, ok := l.limiter.TryAcquire()
		if !ok {
			_ = c.Close()
			continue
		}
		return &gatewayLimitedConn{Conn: c, lease: lease}, nil
	}
}

type gatewayLimitedConn struct {
	net.Conn
	lease *publicgateway.ConnectionLease
	once  sync.Once
}

func (c *gatewayLimitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.lease != nil {
			c.lease.Release()
		}
	})
	return err
}

// publicGatewayHandler is the only HTTP surface of the public gateway. It has
// no route table shared with the local API and serves only the contract
// routes: POST /rpc, OPTIONS /rpc, and the optional Agent Card.
type publicGatewayHandler struct {
	cfg            config.PublicGatewayConfig
	configRevision uint64
	limits         config.PublicGatewayLimitsConfig
	now            func() time.Time
	log            *slog.Logger

	contract      *publicgateway.RequestContract
	transport     *publicgateway.TransportPolicy
	authenticator *publicgateway.Authenticator
	processor     *publicgateway.Processor
	admission     *publicgateway.AdmissionController
	responses     *publicgateway.ResponseWriter
	audit         *publicgateway.AuditStream
	metrics       *publicgateway.Metrics
}

func (n *Node) evaluatePublicGateway() PublicGatewayStatus {
	cfg := n.cfg.PublicGateway
	if !cfg.Enabled {
		// An absent or disabled block does nothing at all: no listener, no
		// background loop, no card, no gateway audit noise. If a live runtime
		// somehow exists from an earlier evaluation, stop it cleanly.
		n.stopPublicGatewayIfRunning(5 * time.Second)
		status := PublicGatewayStatus{State: "disabled"}
		n.setPublicGatewayStatus(status)
		return status
	}
	err := publicgateway.Validate(&cfg, publicgateway.Deps{
		DataDir: n.dataDir,
		Now:     time.Now(),
		RosterAgent: func(agent string) bool {
			if n.rs == nil {
				return false
			}
			rn, ok := n.rosterNode(n.cfg.NodeID)
			return ok && rn != nil && rn.HasAgent(agent)
		},
	})
	if err != nil {
		n.stopPublicGatewayIfRunning(5 * time.Second)
		field, code := "", "configuration_invalid"
		fields := make([]string, 0, 4)
		var verr *publicgateway.ValidationError
		if errors.As(err, &verr) && len(verr.Problems) > 0 {
			field = verr.Problems[0].Field
			code = verr.Problems[0].Code
			for i, p := range verr.Problems {
				if i == 8 {
					break
				}
				if p.Field != "" {
					fields = append(fields, p.Field)
				}
			}
		}
		status := PublicGatewayStatus{State: "unavailable", Field: field, Code: code, Reason: "configuration refused"}
		n.setPublicGatewayStatus(status)
		if n.log != nil {
			n.log.Error("public A2A gateway configuration refused; gateway disabled",
				"event", "gateway_config_refused",
				"field", field, "code", code, "problems", len(fields), "fields", strings.Join(fields, ","))
		}
		ev := map[string]any{
			"side": "gateway", "event": "gateway_config_refused",
			"state": status.State, "reason": code,
		}
		if field != "" {
			ev["field"] = field
		}
		n.auditPublicGateway(ev)
		return status
	}
	return n.startPublicGateway(cfg)
}

func (n *Node) startPublicGateway(cfg config.PublicGatewayConfig) PublicGatewayStatus {
	// A repeated evaluation never leaves an earlier runtime bound.
	n.stopPublicGatewayIfRunning(5 * time.Second)
	now := time.Now
	metrics := publicgateway.NewMetrics()
	rt := &publicGatewayRuntime{
		cfg:            cfg,
		configRevision: publicgateway.ConfigRevision(cfg),
		now:            now,
		metrics:        metrics,
		stopDone:       make(chan struct{}),
	}
	started := false
	defer func() {
		if !started {
			rt.closeResources()
		}
	}()

	fail := func(field, code string, listenerFailed bool) PublicGatewayStatus {
		status := PublicGatewayStatus{State: "unavailable", Field: field, Code: code, Reason: "gateway unavailable"}
		n.setPublicGatewayStatus(status)
		if n.log != nil {
			n.log.Warn("public A2A gateway unavailable", "event", "gateway_unavailable",
				"field", field, "code", code)
		}
		ev := map[string]any{
			"side": "gateway", "event": "gateway_unavailable",
			"state": status.State, "reason": code, "gateway_id": cfg.GatewayID,
		}
		if field != "" {
			ev["field"] = field
		}
		n.auditPublicGateway(ev)
		if listenerFailed {
			rt.emitAdminSafe(publicgateway.AuditEvent{
				Event: publicgateway.AuditEventListenerFailed, State: "unavailable",
				ErrorCode: code, Reason: code,
			})
		}
		rt.emitAdminSafe(publicgateway.AuditEvent{
			Event: publicgateway.AuditEventGatewayUnavailable, State: "unavailable",
			Field: field, ErrorCode: code, Reason: code,
		})
		return status
	}

	audit, err := publicgateway.NewAuditStream(n.dataDir, cfg, now)
	if err != nil {
		return fail("audit.event_stream", "audit_unavailable", false)
	}
	rt.audit = audit
	audit.SetMetrics(metrics)

	rv := daemonGatewayRoster{n: n}
	identity, err := publicgateway.LoadGatewayIdentity(n.dataDir, n.cfg.NodeID, cfg.GatewayAgent, rv)
	if err != nil {
		return fail("gateway_agent", "gateway_agent_identity_unavailable", false)
	}

	transport, err := publicgateway.NewTransportPolicy(cfg)
	if err != nil {
		field, code := publicGatewayValidationFailure(err, "transport")
		return fail(field, code, false)
	}
	contract, err := publicgateway.NewRequestContract(cfg)
	if err != nil {
		return fail("", "http_contract_unavailable", false)
	}

	auth, err := publicgateway.NewAuthenticator(n.dataDir, cfg, now)
	if err != nil {
		field, code := publicGatewayAuthFailure(err)
		return fail(field, code, false)
	}
	rt.auth = auth
	auth.SetAuditHook(audit)
	auth.SetMetrics(metrics)

	authorizer, err := publicgateway.NewAuthorizer(cfg, auth.Registry, rv, now)
	if err != nil {
		return fail("gateway_agent", "authorizer_unavailable", false)
	}

	if cfg.TLS.Mode == "gateway" {
		serverTLS, err := publicgateway.NewServerTLS(n.dataDir, cfg, now)
		if err != nil {
			field, code := publicGatewayValidationFailure(err, "tls.mode")
			if code == "transport" {
				field, code = "tls.cert_file", "tls_unavailable"
			}
			return fail(field, code, false)
		}
		rt.serverTLS = serverTLS
	}

	queue := n.ensureOutboxQueue()
	if queue == nil {
		return fail("limits.gateway_queue_share_percent", "queue_admission_unavailable", false)
	}
	capability, err := publicgateway.NewSubmissionCapabilityWithQueue(
		cfg, identity, rv, auth.Registry, n.GatewaySubmissionSink(), queue, now)
	if err != nil {
		return fail("gateway_agent", "submission_unavailable", false)
	}

	admission, err := publicgateway.NewAdmissionControllerWithOptions(cfg, publicgateway.AdmissionOptions{
		Metrics: metrics, Audit: audit, Now: now,
	})
	if err != nil {
		field, code := publicGatewayValidationFailure(err, "limits")
		return fail(field, code, false)
	}
	rt.admission = admission

	processor, err := publicgateway.NewProcessorWithOptions(cfg, authorizer, capability, audit, publicgateway.ProcessorOptions{
		Metrics: metrics, Admission: admission, Now: now, ConfigRevision: rt.configRevision,
	})
	if err != nil {
		return fail("", "processor_unavailable", false)
	}
	rt.processor = processor

	responses, err := publicgateway.NewResponseWriter(cfg, audit)
	if err != nil {
		return fail("", "response_writer_unavailable", false)
	}
	handler := &publicGatewayHandler{
		cfg: cfg, configRevision: rt.configRevision, limits: publicgateway.EffectiveLimits(cfg),
		now: now, log: n.log, contract: contract, transport: transport,
		authenticator: auth, processor: processor, admission: admission,
		responses: responses, audit: audit, metrics: metrics,
	}

	timeouts := publicgateway.EffectiveTimeouts(cfg)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: timeouts.ReadHeaderTimeout,
		ReadTimeout:       timeouts.ReadBodyTimeout,
		WriteTimeout:      timeouts.WriteTimeout,
		IdleTimeout:       timeouts.IdleTimeout,
		MaxHeaderBytes:    timeouts.MaxHeaderBytes,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	rt.srv = srv

	rawLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail("listen", "bind_failed", true)
	}
	limited := &gatewayLimitedListener{Listener: rawLn, limiter: admission.Connections()}

	var serveListener net.Listener = limited
	if cfg.TLS.Mode == "gateway" {
		tlsCfg := rt.serverTLS.Config()
		tlsCfg.NextProtos = []string{"http/1.1"}
		serveListener = tls.NewListener(limited, tlsCfg)
	}

	parentCtx := context.Background()
	if n.ctx != nil {
		parentCtx = n.ctx
	}
	loopCtx, loopCancel := context.WithCancel(parentCtx)
	rt.cancel = loopCancel
	rt.registryDone = make(chan struct{})
	go func() {
		defer close(rt.registryDone)
		rt.runRegistryLoop(loopCtx, n, auth, metrics)
	}()

	if err := rt.emitAdmin(publicgateway.AuditEvent{Event: publicgateway.AuditEventGatewayEnabled, State: "listening"}); err != nil {
		_ = rawLn.Close()
		loopCancel()
		return fail("audit.event_stream", "audit_unavailable", false)
	}
	if err := rt.emitAdmin(publicgateway.AuditEvent{Event: publicgateway.AuditEventListenerStarted, State: "listening"}); err != nil {
		_ = rawLn.Close()
		loopCancel()
		return fail("audit.event_stream", "audit_unavailable", false)
	}

	rt.serveDone = make(chan struct{})
	n.pubGwMu.Lock()
	n.pubGwRT = rt
	n.pubGwMu.Unlock()
	status := PublicGatewayStatus{State: "listening"}
	n.setPublicGatewayStatus(status)

	go func() {
		err := srv.Serve(serveListener)
		close(rt.serveDone)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			n.publicGatewayServeFailed(rt)
		}
	}()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		select {
		case <-parentCtx.Done():
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rt.stop(n, ctx)
		case <-rt.stopDone:
		}
	}()

	started = true
	if n.log != nil {
		n.log.Info("public A2A gateway listening", "event", "gateway_listener_started", "state", "listening")
	}
	return status
}

func publicGatewayValidationFailure(err error, fallbackField string) (string, string) {
	var verr *publicgateway.ValidationError
	if errors.As(err, &verr) && len(verr.Problems) > 0 {
		return verr.Problems[0].Field, verr.Problems[0].Code
	}
	return fallbackField, "configuration_invalid"
}

func publicGatewayAuthFailure(err error) (string, string) {
	var verr *publicgateway.ValidationError
	if errors.As(err, &verr) && len(verr.Problems) > 0 {
		return verr.Problems[0].Field, verr.Problems[0].Code
	}
	if errors.Is(err, publicgateway.ErrReplayUnavailable) {
		return "auth.replay_store_dir", "replay_unavailable"
	}
	if errors.Is(err, publicgateway.ErrRegistryUnavailable) {
		return "auth.caller_registry_file", "registry_unavailable"
	}
	return "auth.caller_registry_file", "auth_unavailable"
}

func (rt *publicGatewayRuntime) runRegistryLoop(ctx context.Context, n *Node, auth *publicgateway.Authenticator, metrics *publicgateway.Metrics) {
	interval := time.Duration(rt.cfg.Revocation.ReloadIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = time.Duration(publicgateway.DefaultRevocationReloadSeconds) * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastRevision, _ := auth.Registry.Revision()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := auth.Registry.Reload()
			if err != nil {
				metrics.IncRegistryFailure()
				if !failed {
					failed = true
					rt.emitAdminSafe(publicgateway.AuditEvent{
						Event: publicgateway.AuditEventRegistryReloadFailed, State: "unavailable",
						Field: "auth.caller_registry_file", ErrorCode: "registry_unavailable",
						Reason: "registry_unavailable",
					})
					// A stale or unreadable registry fails closed for
					// authentication; report it in the safe local status until
					// a later reload restores a live snapshot.
					if n != nil {
						n.setPublicGatewayStatus(PublicGatewayStatus{
							State: "unavailable", Field: "auth.caller_registry_file",
							Code: "registry_unavailable", Reason: "gateway unavailable",
						})
					}
				}
				continue
			}
			revision, ok := auth.Registry.Revision()
			wasFailed := failed
			if ok && (wasFailed || revision != lastRevision) {
				failed = false
				lastRevision = revision
				event := publicgateway.AuditEvent{
					Event: publicgateway.AuditEventRegistryReloaded, State: "listening",
					RegistryRevision: revision,
				}
				rt.emitAdminSafe(event)
				if wasFailed && n != nil {
					n.setPublicGatewayStatus(PublicGatewayStatus{State: "listening"})
				}
			}
		}
	}
}

func (rt *publicGatewayRuntime) emitAdmin(event publicgateway.AuditEvent) error {
	if rt == nil || rt.audit == nil {
		return nil
	}
	if event.GatewayID == "" {
		event.GatewayID = rt.cfg.GatewayID
	}
	if event.ConfigRevision == 0 {
		event.ConfigRevision = rt.configRevision
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return rt.audit.EmitAdministrative(ctx, event)
}

func (rt *publicGatewayRuntime) emitAdminSafe(event publicgateway.AuditEvent) {
	if err := rt.emitAdmin(event); err != nil && rt.audit != nil {
		// Administrative event failure is reported through the parent's node
		// logging when available; no internal error text enters status.
	}
}

func (rt *publicGatewayRuntime) closeResources() {
	if rt == nil {
		return
	}
	if rt.cancel != nil {
		rt.cancel()
	}
	if rt.registryDone != nil {
		select {
		case <-rt.registryDone:
		case <-time.After(time.Second):
		}
	}
	if rt.auth != nil {
		_ = rt.auth.Close()
	}
	if rt.admission != nil {
		rt.admission.Close()
	}
	if rt.audit != nil {
		_ = rt.audit.Close()
	}
}

func (rt *publicGatewayRuntime) stop(n *Node, ctx context.Context) {
	if rt == nil {
		return
	}
	rt.stopOnce.Do(func() {
		defer close(rt.stopDone)
		if ctx == nil {
			ctx = context.Background()
		}
		if rt.srv != nil {
			if err := rt.srv.Shutdown(ctx); err != nil {
				_ = rt.srv.Close()
			}
		}
		if rt.serveDone != nil {
			select {
			case <-rt.serveDone:
			case <-time.After(time.Second):
			}
		}
		if rt.cancel != nil {
			rt.cancel()
		}
		if rt.registryDone != nil {
			select {
			case <-rt.registryDone:
			case <-time.After(time.Second):
			}
		}
		if rt.auth != nil {
			fctx, fcancel := context.WithTimeout(context.Background(), time.Second)
			_ = rt.auth.FlushAudit(fctx)
			fcancel()
		}
		if !rt.failed.Load() {
			rt.emitAdminSafe(publicgateway.AuditEvent{
				Event: publicgateway.AuditEventListenerStopped, State: "disabled",
			})
			rt.emitAdminSafe(publicgateway.AuditEvent{
				Event: publicgateway.AuditEventGatewayDisabled, State: "disabled",
			})
		}
		if rt.auth != nil {
			_ = rt.auth.Close()
		}
		if rt.admission != nil {
			rt.admission.Close()
		}
		if rt.audit != nil {
			_ = rt.audit.Close()
		}
		if n != nil {
			n.pubGwMu.Lock()
			if n.pubGwRT == rt {
				n.pubGwRT = nil
			}
			n.pubGwMu.Unlock()
			if !rt.failed.Load() {
				n.setPublicGatewayStatus(PublicGatewayStatus{State: "disabled"})
			}
		}
	})
}

// PublicGatewayHealth returns the bounded local health report for the public
// gateway. It carries only safe states, stable codes, counters, admission and
// queue gauges, and audit status; it never exposes configuration values,
// listener addresses, or internal error text.
func (n *Node) PublicGatewayHealth() publicgateway.HealthReport {
	if n == nil {
		return publicgateway.DisabledHealth()
	}
	n.pubGwMu.Lock()
	rt := n.pubGwRT
	status := n.pubGwStatus
	n.pubGwMu.Unlock()
	if rt != nil && rt.processor != nil {
		rep := rt.processor.Health()
		if status.State != "listening" {
			rep.Enabled = true
			rep.Available = false
			rep.State = publicgateway.HealthEnabledUnavailable
			rep.Reason = status.Code
		}
		return rep
	}
	if n.cfg == nil || !n.cfg.PublicGateway.Enabled {
		return publicgateway.DisabledHealth()
	}
	available := status.State == "listening"
	reason := status.Code
	return publicgateway.BuildHealth(true, available, reason, nil, nil, nil)
}

func (n *Node) stopPublicGateway(ctx context.Context) {
	n.pubGwMu.Lock()
	rt := n.pubGwRT
	n.pubGwMu.Unlock()
	if rt == nil {
		return
	}
	rt.stop(n, ctx)
}

func (n *Node) stopPublicGatewayWithTimeout(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	n.stopPublicGateway(ctx)
}

func (n *Node) stopPublicGatewayIfRunning(timeout time.Duration) {
	n.pubGwMu.Lock()
	running := n.pubGwRT != nil
	n.pubGwMu.Unlock()
	if !running {
		return
	}
	n.stopPublicGatewayWithTimeout(timeout)
}

func (n *Node) publicGatewayServeFailed(rt *publicGatewayRuntime) {
	if rt == nil || !rt.failed.CompareAndSwap(false, true) {
		return
	}
	status := PublicGatewayStatus{State: "unavailable", Code: "listener_failed", Reason: "listener failed"}
	n.setPublicGatewayStatus(status)
	if n.log != nil {
		n.log.Warn("public A2A gateway listener failed", "event", "gateway_listener_failed", "reason", "listener_failed")
	}
	n.auditPublicGateway(map[string]any{
		"side": "gateway", "event": "gateway_unavailable",
		"state": status.State, "reason": status.Code, "gateway_id": rt.cfg.GatewayID,
	})
	rt.emitAdminSafe(publicgateway.AuditEvent{
		Event: publicgateway.AuditEventListenerFailed, State: "unavailable",
		ErrorCode: "listener_failed", Reason: "listener_failed",
	})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.stop(n, ctx)
	}()
}

func (h *publicGatewayHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if w == nil || r == nil {
		return
	}
	ctx := r.Context()
	if timeout := publicgateway.EffectiveTimeouts(h.cfg).HandlerTimeout; timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
		r = r.WithContext(ctx)
	}
	defer h.recoverPanic(w, r)

	source, trusted, terr := h.transport.CheckRequest(r)
	if terr != nil {
		h.rejectPreAuth(w, r, source, trusted, publicgateway.APIErrorFrom(terr))
		return
	}
	route, apiErr := h.contract.Check(r)
	if apiErr != nil {
		h.rejectPreAuth(w, r, source, trusted, apiErr)
		return
	}
	switch route {
	case publicgateway.RouteRPC:
		auth, err := h.authenticator.AuthenticateWithAdmission(r, h.admission)
		if err != nil {
			h.responses.WriteError(ctx, w, nil, publicgateway.APIErrorFrom(err))
			return
		}
		h.processor.Handle(ctx, w, auth)
	case publicgateway.RoutePreflight:
		if apiErr := h.admission.AdmitUnauthenticatedAddr(source); apiErr != nil {
			h.rejectWithRoute(w, r, source, trusted, publicgateway.GatewayRPCPath, apiErr)
			return
		}
		h.writePreflight(w, r, source, trusted)
	case publicgateway.RouteAgentCard:
		if apiErr := h.admission.AdmitUnauthenticatedAddr(source); apiErr != nil {
			h.rejectWithRoute(w, r, source, trusted, publicgateway.GatewayCardPath, apiErr)
			return
		}
		h.writeCard(w, r, source, trusted)
	default:
		h.rejectPreAuth(w, r, source, trusted, &publicgateway.APIError{
			Code: publicgateway.ErrorCodeNotFound, Reason: "not_found",
		})
	}
}

func (h *publicGatewayHandler) recoverPanic(w http.ResponseWriter, r *http.Request) {
	rec := recover()
	if rec == nil {
		return
	}
	if rec == http.ErrAbortHandler {
		panic(rec)
	}
	if h.log != nil {
		h.log.Error("panic in a public gateway request handler", "event", "gateway_request_panic")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = h.responses.WriteError(ctx, w, nil, &publicgateway.APIError{
		Code: publicgateway.ErrorCodeUnavailable, Reason: "internal",
	})
	h.emitErrorDecision(ctx, r, netip.Addr{}, false, publicGatewayAuditRoute(r), publicgateway.APIErrorFrom(&publicgateway.APIError{
		Code: publicgateway.ErrorCodeUnavailable, Reason: "internal",
	}))
}

func (h *publicGatewayHandler) rejectPreAuth(w http.ResponseWriter, r *http.Request, source netip.Addr, trusted bool, apiErr *publicgateway.APIError) {
	h.rejectWithRoute(w, r, source, trusted, publicGatewayAuditRoute(r), apiErr)
}

func publicGatewayAuditRoute(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	switch r.URL.Path {
	case publicgateway.GatewayRPCPath, publicgateway.GatewayCardPath:
		return r.URL.Path
	}
	return ""
}

// emitErrorDecision records one terminal rejection event with the stable API
// error category and allowlisted reason code.
func (h *publicGatewayHandler) emitErrorDecision(ctx context.Context, r *http.Request, source netip.Addr, trusted bool, route string, apiErr *publicgateway.APIError) {
	decision := publicGatewayDecisionForCode(apiErr.Code)
	ev := publicgateway.AuditEvent{
		Side: "gateway", Event: publicgateway.AuditEventRequestDecision,
		GatewayID: h.cfg.GatewayID, GatewayRequestID: "gw-" + ids.Random(16),
		Decision: decision, Outcome: "refused", HTTPStatus: apiErr.Status,
		ErrorCode: apiErr.Code, Reason: apiErr.Reason, ConfigRevision: h.configRevision,
		TrustedProxy: trusted,
	}
	if source.IsValid() {
		ev.SourceAddress = source.String()
	}
	if r != nil {
		ev.Method = r.Method
		if route != "" {
			ev.Route = route
			if route == publicgateway.GatewayRPCPath {
				ev.Operation = publicgateway.GatewayOperationSend
			}
		}
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	if err := publicgateway.EmitAuditSafely(actx, h.audit, ev); err != nil && h.metrics != nil {
		h.metrics.IncAuditFailure()
	}
}

func (h *publicGatewayHandler) rejectWithRoute(w http.ResponseWriter, r *http.Request, source netip.Addr, trusted bool, route string, apiErr *publicgateway.APIError) {
	apiErr = publicgateway.APIErrorFrom(apiErr)
	if apiErr == nil {
		apiErr = &publicgateway.APIError{Code: publicgateway.ErrorCodeUnavailable, Reason: "internal"}
	}
	h.emitErrorDecision(r.Context(), r, source, trusted, route, apiErr)
	h.responses.WriteError(r.Context(), w, nil, apiErr)
}

func publicGatewayDecisionForCode(code string) string {
	switch code {
	case publicgateway.ErrorCodeUnauthorized, publicgateway.ErrorCodeForbidden, publicgateway.ErrorCodeConflict:
		return publicgateway.AuditDecisionDenied
	case publicgateway.ErrorCodeInvalidRequest, publicgateway.ErrorCodeNotFound,
		publicgateway.ErrorCodeMethodNotAllowed, publicgateway.ErrorCodePayloadTooLarge,
		publicgateway.ErrorCodeResponseTooLarge:
		return publicgateway.AuditDecisionRejected
	case publicgateway.ErrorCodeRateLimited:
		return publicgateway.AuditDecisionRateLimited
	default:
		return publicgateway.AuditDecisionUnavailable
	}
}

func (h *publicGatewayHandler) writePreflight(w http.ResponseWriter, r *http.Request, source netip.Addr, trusted bool) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers",
		"Content-Type, Accept, "+publicgateway.HeaderKey+", "+publicgateway.HeaderTimestamp+", "+publicgateway.HeaderNonce+", "+publicgateway.HeaderSignature)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNoContent)
	h.emitAccepted(r.Context(), r, source, trusted, publicgateway.GatewayRPCPath, http.StatusNoContent)
}

func (h *publicGatewayHandler) emitAccepted(ctx context.Context, r *http.Request, source netip.Addr, trusted bool, route string, status int) {
	ev := publicgateway.AuditEvent{
		Side: "gateway", Event: publicgateway.AuditEventRequestDecision,
		GatewayID: h.cfg.GatewayID, GatewayRequestID: "gw-" + ids.Random(16),
		Decision: publicgateway.AuditDecisionAccepted, Outcome: "accepted",
		HTTPStatus: status, ConfigRevision: h.configRevision, TrustedProxy: trusted,
	}
	if source.IsValid() {
		ev.SourceAddress = source.String()
	}
	if r != nil {
		ev.Method = r.Method
		if route != "" {
			ev.Route = route
		}
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	if err := publicgateway.EmitAuditSafely(actx, h.audit, ev); err != nil && h.metrics != nil {
		h.metrics.IncAuditFailure()
	}
}

func (h *publicGatewayHandler) writeCard(w http.ResponseWriter, r *http.Request, source netip.Addr, trusted bool) {
	card := struct {
		ProtocolVersion string              `json:"protocolVersion"`
		Name            string              `json:"name"`
		URL             string              `json:"url"`
		Capabilities    map[string]bool     `json:"capabilities"`
		DefaultInput    []string            `json:"defaultInputModes"`
		DefaultOutput   []string            `json:"defaultOutputModes"`
		Skills          []map[string]string `json:"skills"`
	}{
		ProtocolVersion: "1.0",
		Name:            h.cfg.Card.Name,
		URL:             h.cfg.AdvertiseURL,
		Capabilities: map[string]bool{
			"streaming": false, "pushNotifications": false, "stateTransitionHistory": false,
		},
		DefaultInput:  []string{"text/plain"},
		DefaultOutput: []string{"text/plain"},
		Skills: []map[string]string{{
			"id": "message/send", "name": "message/send",
		}},
	}
	body, err := json.Marshal(card)
	if err != nil || len(body) > h.limits.MaxResponseBytes {
		apiErr := &publicgateway.APIError{Code: publicgateway.ErrorCodeResponseTooLarge, Reason: "response_too_large"}
		h.emitErrorDecision(r.Context(), r, source, trusted, publicgateway.GatewayCardPath, publicgateway.APIErrorFrom(apiErr))
		h.responses.WriteError(r.Context(), w, nil, apiErr)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	h.emitAccepted(r.Context(), r, source, trusted, publicgateway.GatewayCardPath, http.StatusOK)
}
