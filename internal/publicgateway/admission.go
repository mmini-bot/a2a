package publicgateway

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

const maxRateKeys = 4096

// ConnectionLease is one admitted gateway connection. Closing it releases the
// slot and is idempotent.
type ConnectionLease struct {
	limiter  *ConnectionLimiter
	released atomic.Bool
}

// Release frees the connection slot.
func (l *ConnectionLease) Release() {
	if l == nil || l.limiter == nil {
		return
	}
	if l.released.Swap(true) {
		return
	}
	l.limiter.release()
}

// ConnectionLimiter enforces the bounded gateway connection cap. It never
// waits: over-cap connections are refused immediately so the accept loop can
// close them without growing a backlog.
type ConnectionLimiter struct {
	mu      sync.Mutex
	max     int
	active  int
	metrics *Metrics
}

// NewConnectionLimiter creates a connection limiter with a positive bounded
// capacity. Values above the fixed hard maximum are refused.
func NewConnectionLimiter(max int) (*ConnectionLimiter, error) {
	if max <= 0 || max > MaxConnections {
		return nil, errors.New("public gateway connection limit is invalid")
	}
	return &ConnectionLimiter{max: max}, nil
}

// SetMetrics attaches shared rejection counters.
func (c *ConnectionLimiter) SetMetrics(m *Metrics) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.metrics = m
	c.mu.Unlock()
}

// TryAcquire reserves one connection slot or reports refusal promptly.
func (c *ConnectionLimiter) TryAcquire() (*ConnectionLease, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active >= c.max {
		if c.metrics != nil {
			c.metrics.IncConnectionRejection()
		}
		return nil, false
	}
	c.active++
	return &ConnectionLease{limiter: c}, true
}

// Acquire is an alias for TryAcquire; there is no unbounded waiting mode.
func (c *ConnectionLimiter) Acquire() (*ConnectionLease, bool) {
	return c.TryAcquire()
}

func (c *ConnectionLimiter) release() {
	c.mu.Lock()
	if c.active > 0 {
		c.active--
	}
	c.mu.Unlock()
}

// Active returns the current admitted connection count.
func (c *ConnectionLimiter) Active() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

// Capacity returns the configured connection cap.
func (c *ConnectionLimiter) Capacity() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.max
}

type rateBucket struct {
	tokens float64
	last   time.Time
	rate   float64
	burst  float64
}

// AdmissionStats is a bounded snapshot of live admission gauges.
type AdmissionStats struct {
	InflightGlobal       int            `json:"inflight_global"`
	InflightGlobalMax    int            `json:"inflight_global_max"`
	InflightByCaller     map[string]int `json:"inflight_by_caller"`
	PendingByCaller      map[string]int `json:"pending_by_caller"`
	MaxPendingPerCaller  int            `json:"max_pending_per_caller"`
	MaxInflightPerCaller int            `json:"max_inflight_per_caller"`
	ConnectionsActive    int            `json:"connections_active"`
	ConnectionsMax       int            `json:"connections_max"`
	Overloaded           bool           `json:"overloaded"`
	OverloadReason       string         `json:"overload_reason,omitempty"`
}

// AdmissionLease is one authenticated request's admission reservation. It
// holds a global and per-caller in-flight slot, a rate token and a pending
// quota reservation. Release is idempotent and safe under concurrent callers.
type AdmissionLease struct {
	controller  *AdmissionController
	principal   string
	token       string
	maxPending  int
	mu          sync.Mutex
	released    bool
	committed   bool
	pendingHeld bool
}

// Token returns the pending reservation token.
func (l *AdmissionLease) Token() string {
	if l == nil {
		return ""
	}
	return l.token
}

// PendingReservation returns a release handle for the pending-quota
// reservation held by this lease. The handle remains valid after the lease's
// in-flight slot is released, so a native outbox terminal hook can release the
// pending quota when the accepted row reaches a terminal state.
func (l *AdmissionLease) PendingReservation() *PendingReservation {
	if l == nil || l.controller == nil || l.token == "" {
		return nil
	}
	return &PendingReservation{lease: l}
}

// PendingReservation identifies one pending-quota reservation associated with
// an accepted native outbox row. Release is idempotent.
type PendingReservation struct {
	lease *AdmissionLease
}

// Token returns the pending reservation token.
func (r *PendingReservation) Token() string {
	if r == nil || r.lease == nil {
		return ""
	}
	return r.lease.Token()
}

// EnsureCharged reserves the pending quota slot if it is not already held.
// It reports false when the caller's pending quota is exhausted or the
// controller is closed. Native submission calls it immediately before
// creating a new row so an idempotent classification that raced with a
// removal still charges pending quota before the row exists.
func (r *PendingReservation) EnsureCharged() bool {
	if r == nil || r.lease == nil {
		return true
	}
	return r.lease.ChargePending() == nil
}

// Release frees the pending quota reservation whether or not the lease has
// already released its in-flight slot. It is idempotent.
func (r *PendingReservation) Release() bool {
	if r == nil || r.lease == nil {
		return false
	}
	return r.lease.ReleasePending()
}

// ChargePending atomically reserves the pending quota slot for this lease if
// it was not reserved at admission time. It returns the same sanitized
// pending-quota error AcquireContext uses when the budget is full.
func (l *AdmissionLease) ChargePending() *APIError {
	if l == nil || l.controller == nil {
		return errUnavailable("internal")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return errUnavailable("request_cancelled")
	}
	if l.pendingHeld {
		return nil
	}
	if l.committed {
		return errUnavailable("internal")
	}
	if apiErr := l.controller.chargePending(l.principal, l.token, l.maxPending); apiErr != nil {
		return apiErr
	}
	l.pendingHeld = true
	return nil
}

// Commit marks the pending reservation as belonging to an accepted native
// queue row. Release then keeps the pending count until ReleasePending (or
// ReleasePendingReservation) is called when the row reaches a terminal state.
func (l *AdmissionLease) Commit() string {
	if l == nil || l.controller == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.committed || !l.pendingHeld {
		return ""
	}
	l.committed = true
	return l.token
}

// Release frees the in-flight slot and, unless the pending reservation was
// committed, the pending quota slot. It is idempotent.
func (l *AdmissionLease) Release() {
	if l == nil || l.controller == nil {
		return
	}
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return
	}
	l.released = true
	committed := l.committed
	l.mu.Unlock()
	l.controller.releaseLease(l.principal, l.token, committed)
}

// ReleasePending frees the pending quota reservation whether or not Release
// has already run. It is idempotent and does not alter the in-flight slot.
func (l *AdmissionLease) ReleasePending() bool {
	if l == nil || l.controller == nil {
		return false
	}
	// An uncommitted Release already removed the pending token; releasing it
	// again is an idempotent no-op. A committed Release leaves the pending
	// reservation in place, and this call frees it when the native row ends.
	return l.controller.ReleasePending(l.token)
}

type pendingEntry struct {
	principal string
}

// AdmissionController enforces the layered per-source, per-caller and global
// gateway budgets before submission. All operations are non-blocking: a
// request that cannot be admitted is rejected immediately, never queued.
type AdmissionController struct {
	cfg    config.PublicGatewayConfig
	limits config.PublicGatewayLimitsConfig
	now    func() time.Time

	mu              sync.Mutex
	inflightGlobal  int
	inflightCallers map[string]int
	pendingCallers  map[string]int
	pendingTokens   map[string]pendingEntry
	pendingTotal    int
	callerBuckets   map[string]*rateBucket
	sourceBuckets   map[string]*rateBucket
	connections     *ConnectionLimiter
	metrics         *Metrics
	audit           AuditHook
	overloaded      bool
	overloadReason  string
	configRevision  uint64
	closed          bool
}

// AdmissionOptions supplies optional shared observability to a controller.
type AdmissionOptions struct {
	Metrics *Metrics
	Audit   AuditHook
	Now     func() time.Time
}

// NewAdmissionController creates the admission controller for an enabled,
// validated gateway configuration. A disabled or malformed configuration is
// refused and creates no state.
func NewAdmissionController(cfg config.PublicGatewayConfig, now func() time.Time) (*AdmissionController, error) {
	return NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Now: now})
}

// NewAdmissionControllerWithOptions is NewAdmissionController with shared
// metrics, audit hook and clock injection.
func NewAdmissionControllerWithOptions(cfg config.PublicGatewayConfig, opts AdmissionOptions) (*AdmissionController, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) {
		return nil, errors.New("public gateway admission configuration is invalid")
	}
	limits := effectiveLimits(cfg.Limits)
	conns, err := NewConnectionLimiter(limits.MaxConnections)
	if err != nil {
		return nil, err
	}
	if opts.Metrics != nil {
		conns.SetMetrics(opts.Metrics)
	}
	return &AdmissionController{
		cfg:             cfg,
		limits:          limits,
		now:             clockOrDefault(opts.Now),
		inflightCallers: map[string]int{},
		pendingCallers:  map[string]int{},
		pendingTokens:   map[string]pendingEntry{},
		callerBuckets:   map[string]*rateBucket{},
		sourceBuckets:   map[string]*rateBucket{},
		connections:     conns,
		metrics:         opts.Metrics,
		audit:           opts.Audit,
		configRevision:  ConfigRevision(cfg),
	}, nil
}

// SetObservability attaches or replaces shared metrics and the administrative
// audit hook used for overload transition events.
func (a *AdmissionController) SetObservability(metrics *Metrics, audit AuditHook) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.metrics = metrics
	a.audit = audit
	if a.connections != nil {
		a.connections.SetMetrics(metrics)
	}
	a.mu.Unlock()
}

// Limits returns the effective bounded limits in force.
func (a *AdmissionController) Limits() config.PublicGatewayLimitsConfig {
	if a == nil {
		return config.PublicGatewayLimitsConfig{}
	}
	return a.limits
}

// Connections returns the connection limiter for the final listener accept
// path to use without opening any listener here.
func (a *AdmissionController) Connections() *ConnectionLimiter {
	if a == nil {
		return nil
	}
	return a.connections
}

// AcquireConnection reserves one bounded connection slot.
func (a *AdmissionController) AcquireConnection() (*ConnectionLease, bool) {
	if a == nil {
		return nil, false
	}
	return a.connections.TryAcquire()
}

func normalizeSource(source string) (string, bool) {
	if source == "" || len(source) > 64 {
		return "", false
	}
	if ip, err := netip.ParseAddr(source); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), true
	}
	return "", false
}

// CheckUnauthenticated applies the per-source pre-authentication rate and
// burst budget. It returns a coarse rate-limited error without a Retry-After
// hint so unauthenticated scanning does not learn policy details.
func (a *AdmissionController) CheckUnauthenticated(source string) *APIError {
	if a == nil {
		return errUnavailable("internal")
	}
	key, ok := normalizeSource(source)
	if !ok {
		return errForbidden("invalid_source")
	}
	rate := a.limits.RateUnauthenticatedPerSourcePerMin
	burst := a.limits.BurstUnauthenticatedPerSource
	if rate <= 0 || burst <= 0 {
		return errUnavailable("limits_invalid")
	}
	now := a.now()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return errUnavailable("gateway_closed")
	}
	allowed, _, reason := allowBucketLocked(a.sourceBuckets, key, rate, burst, now)
	if !allowed {
		metrics := a.metrics
		a.mu.Unlock()
		if metrics != nil {
			metrics.IncRateLimitRejection()
			metrics.ObserveRejection(reason)
		}
		return errRateLimited(reason, 0)
	}
	a.mu.Unlock()
	return nil
}

// AdmitUnauthenticated is an alias for CheckUnauthenticated.
func (a *AdmissionController) AdmitUnauthenticated(source string) *APIError {
	return a.CheckUnauthenticated(source)
}

// AdmitUnauthenticatedAddr accepts a resolved source address directly.
func (a *AdmissionController) AdmitUnauthenticatedAddr(source netip.Addr) *APIError {
	if !source.IsValid() {
		return errForbidden("invalid_source")
	}
	return a.CheckUnauthenticated(source.Unmap().String())
}

// Acquire reserves the per-caller rate token, per-caller and global in-flight
// slots and a pending quota slot. It never waits: exhaustion returns a
// sanitized rate-limited error with a bounded Retry-After.
func (a *AdmissionController) Acquire(caller Caller) (*AdmissionLease, *APIError) {
	return a.AcquireContext(context.Background(), caller)
}

// AcquireContext is Acquire with a cancellation check before and after the
// atomic reservation; a cancelled context releases any reservation it made.
func (a *AdmissionController) AcquireContext(ctx context.Context, caller Caller) (*AdmissionLease, *APIError) {
	return a.acquireContext(ctx, caller, true)
}

// AcquireContextDeferredPending reserves the per-caller rate token and the
// per-caller and global in-flight slots without charging pending quota. The
// processor uses it to classify an idempotent retry before charging pending
// quota: an existing row reuse or conflict must not be rejected because the
// caller's pending budget is saturated by already accepted rows. A caller that
// actually creates a new row charges pending quota with ChargePending.
func (a *AdmissionController) AcquireContextDeferredPending(ctx context.Context, caller Caller) (*AdmissionLease, *APIError) {
	return a.acquireContext(ctx, caller, false)
}

func (a *AdmissionController) acquireContext(ctx context.Context, caller Caller, reservePending bool) (*AdmissionLease, *APIError) {
	if a == nil {
		return nil, errUnavailable("internal")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, errUnavailable("request_cancelled")
	}
	if !validCallerPrincipal(caller.Principal) || !validGatewayID(caller.KeyID) {
		return nil, errUnauthorized("caller_inactive")
	}
	if !caller.Limits.valid(a.limits) {
		return nil, errUnavailable("caller_limits_invalid")
	}
	maxInflight := caller.Limits.MaxInflight
	if maxInflight > a.limits.MaxInflightPerCaller {
		maxInflight = a.limits.MaxInflightPerCaller
	}
	maxPending := caller.Limits.MaxPending
	if maxPending > a.limits.MaxPendingPerCaller {
		maxPending = a.limits.MaxPendingPerCaller
	}
	rate := caller.Limits.RatePerMinute
	if rate > a.limits.RatePerCallerPerMinute {
		rate = a.limits.RatePerCallerPerMinute
	}
	burst := caller.Limits.Burst
	if burst > a.limits.BurstPerCaller {
		burst = a.limits.BurstPerCaller
	}
	if maxInflight <= 0 || maxPending <= 0 || rate <= 0 || burst <= 0 {
		return nil, errUnavailable("limits_invalid")
	}
	now := a.now()
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, errUnavailable("gateway_closed")
	}
	var apiErr *APIError
	var metrics *Metrics
	transitioned, active, reason := false, false, ""
	switch {
	case a.inflightGlobal >= a.limits.MaxInflightGlobal:
		apiErr = errRateLimited("gateway_inflight_exhausted", 1)
		metrics = a.metrics
		if metrics != nil {
			metrics.IncInflightRejection()
		}
		transitioned, active, reason = a.setOverloadLocked(true, "inflight_exhausted")
	case a.inflightCallers[caller.Principal] >= maxInflight:
		apiErr = errRateLimited("caller_inflight_exhausted", 1)
		metrics = a.metrics
		if metrics != nil {
			metrics.IncInflightRejection()
		}
	case reservePending && (a.pendingCallers[caller.Principal] >= maxPending || a.pendingTotal >= maxRateKeys*maxPending):
		apiErr = errRateLimited("pending_quota_exceeded", 1)
		metrics = a.metrics
		if metrics != nil {
			metrics.IncPendingRejection()
		}
	default:
		var retry int
		var why string
		allowed := false
		allowed, retry, why = allowBucketLocked(a.callerBuckets, caller.Principal, rate, burst, now)
		if !allowed {
			apiErr = errRateLimited(why, retry)
			metrics = a.metrics
			if metrics != nil {
				metrics.IncRateLimitRejection()
			}
		}
	}
	if apiErr != nil {
		hook := a.audit
		a.mu.Unlock()
		if transitioned {
			a.emitOverload(hook, metrics, active, reason)
		}
		return nil, apiErr
	}
	token := "p-" + ids.Random(16)
	for {
		if _, exists := a.pendingTokens[token]; !exists {
			break
		}
		token = "p-" + ids.Random(16)
	}
	a.inflightGlobal++
	a.inflightCallers[caller.Principal]++
	if reservePending {
		a.pendingCallers[caller.Principal]++
		a.pendingTotal++
		a.pendingTokens[token] = pendingEntry{principal: caller.Principal}
	}
	hook := a.audit
	metrics = a.metrics
	transitioned, active, reason = a.reconsiderOverloadLocked()
	a.mu.Unlock()
	if transitioned {
		a.emitOverload(hook, metrics, active, reason)
	}
	lease := &AdmissionLease{
		controller: a, principal: caller.Principal, token: token,
		maxPending: maxPending, pendingHeld: reservePending,
	}
	if ctx.Err() != nil {
		lease.Release()
		return nil, errUnavailable("request_cancelled")
	}
	return lease, nil
}

func (a *AdmissionController) chargePending(principal, token string, maxPending int) *APIError {
	if maxPending <= 0 {
		return errUnavailable("limits_invalid")
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return errUnavailable("gateway_closed")
	}
	if _, exists := a.pendingTokens[token]; exists {
		a.mu.Unlock()
		return nil
	}
	if a.pendingCallers[principal] >= maxPending || a.pendingTotal >= maxRateKeys*maxPending {
		metrics := a.metrics
		if metrics != nil {
			metrics.IncPendingRejection()
		}
		a.mu.Unlock()
		return errRateLimited("pending_quota_exceeded", 1)
	}
	a.pendingCallers[principal]++
	a.pendingTotal++
	a.pendingTokens[token] = pendingEntry{principal: principal}
	a.mu.Unlock()
	return nil
}

// Admit is an alias for Acquire.
func (a *AdmissionController) Admit(caller Caller) (*AdmissionLease, *APIError) {
	return a.Acquire(caller)
}

func (a *AdmissionController) releaseLease(principal, token string, committed bool) {
	hook, metrics, transitioned, active, reason := a.releaseLocked(principal, token, !committed)
	if transitioned {
		a.emitOverload(hook, metrics, active, reason)
	}
}

func (a *AdmissionController) releaseLocked(principal, token string, releasePending bool) (hook AuditHook, metrics *Metrics, transitioned, active bool, reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inflightGlobal > 0 {
		a.inflightGlobal--
	}
	if n := a.inflightCallers[principal]; n <= 1 {
		delete(a.inflightCallers, principal)
	} else {
		a.inflightCallers[principal] = n - 1
	}
	if releasePending {
		if entry, ok := a.pendingTokens[token]; ok {
			delete(a.pendingTokens, token)
			if a.pendingTotal > 0 {
				a.pendingTotal--
			}
			if n := a.pendingCallers[entry.principal]; n <= 1 {
				delete(a.pendingCallers, entry.principal)
			} else {
				a.pendingCallers[entry.principal] = n - 1
			}
		}
	}
	transitioned, active, reason = a.reconsiderOverloadLocked()
	return a.audit, a.metrics, transitioned, active, reason
}

// ReleasePending releases a committed pending quota reservation by token. It
// reports whether the token was still held.
func (a *AdmissionController) ReleasePending(token string) bool {
	if a == nil || token == "" {
		return false
	}
	a.mu.Lock()
	entry, ok := a.pendingTokens[token]
	if !ok {
		a.mu.Unlock()
		return false
	}
	delete(a.pendingTokens, token)
	if a.pendingTotal > 0 {
		a.pendingTotal--
	}
	if n := a.pendingCallers[entry.principal]; n <= 1 {
		delete(a.pendingCallers, entry.principal)
	} else {
		a.pendingCallers[entry.principal] = n - 1
	}
	a.mu.Unlock()
	return true
}

func (a *AdmissionController) setOverloadLocked(active bool, reason string) (transitioned, state bool, why string) {
	if active == a.overloaded {
		if active && validAuditCode(reason) {
			a.overloadReason = reason
		}
		return false, a.overloaded, a.overloadReason
	}
	a.overloaded = active
	if active {
		a.overloadReason = reason
		if a.metrics != nil {
			a.metrics.recordOverload("admission", true, reason)
		}
	} else {
		a.overloadReason = ""
		if a.metrics != nil {
			a.metrics.recordOverload("admission", false, "")
		}
	}
	return true, a.overloaded, a.overloadReason
}

func (a *AdmissionController) reconsiderOverloadLocked() (transitioned, active bool, reason string) {
	if a.overloaded && a.overloadReason == "inflight_exhausted" && a.inflightGlobal < a.limits.MaxInflightGlobal {
		return a.setOverloadLocked(false, "")
	}
	return false, a.overloaded, a.overloadReason
}

func (a *AdmissionController) emitOverload(hook AuditHook, metrics *Metrics, active bool, reason string) {
	if hook == nil {
		return
	}
	event := AuditEvent{Side: "gateway", Event: AuditEventOverloadDeactivated, Decision: AuditDecisionSuccess,
		GatewayID: a.cfg.GatewayID, ConfigRevision: a.configRevision, EventTime: timestampNow(a.now())}
	if active {
		event.Event = AuditEventOverloadActivated
		event.Decision = AuditDecisionRateLimited
		event.Reason = reason
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	defer cancel()
	_ = emitAuditBounded(ctx, hook, metrics, event)
}

// Close stops new admissions and releases pending token references while
// keeping accounting readable. In-flight leases remain safe to Release.
func (a *AdmissionController) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
}

// InflightGlobal returns the current global in-flight count.
func (a *AdmissionController) InflightGlobal() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inflightGlobal
}

// InflightFor returns one caller's current in-flight count.
func (a *AdmissionController) InflightFor(principal string) int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inflightCallers[principal]
}

// PendingFor returns one caller's accepted-but-not-terminal pending count.
func (a *AdmissionController) PendingFor(principal string) int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pendingCallers[principal]
}

// Overloaded reports whether the global in-flight budget is exhausted.
func (a *AdmissionController) Overloaded() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.overloaded
}

// Stats returns a bounded copy of live admission gauges.
func (a *AdmissionController) Stats() AdmissionStats {
	if a == nil {
		return AdmissionStats{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st := AdmissionStats{
		InflightGlobal:       a.inflightGlobal,
		InflightGlobalMax:    a.limits.MaxInflightGlobal,
		InflightByCaller:     make(map[string]int, len(a.inflightCallers)),
		PendingByCaller:      make(map[string]int, len(a.pendingCallers)),
		MaxPendingPerCaller:  a.limits.MaxPendingPerCaller,
		MaxInflightPerCaller: a.limits.MaxInflightPerCaller,
		Overloaded:           a.overloaded,
		OverloadReason:       a.overloadReason,
	}
	for k, v := range a.inflightCallers {
		st.InflightByCaller[k] = v
	}
	for k, v := range a.pendingCallers {
		st.PendingByCaller[k] = v
	}
	if a.connections != nil {
		st.ConnectionsActive = a.connections.Active()
		st.ConnectionsMax = a.connections.Capacity()
	}
	return st
}

// allowBucketLocked implements a bounded token bucket in requests per minute
// with a burst ceiling. The caller holds the controller lock. The clock is
// read by the caller before taking the lock so one request uses one instant.
func allowBucketLocked(buckets map[string]*rateBucket, key string, ratePerMinute, burst int, now time.Time) (allowed bool, retryAfter int, reason string) {
	if now.IsZero() || ratePerMinute <= 0 || burst <= 0 {
		return false, 1, "limiter_unavailable"
	}
	ratePerSecond := float64(ratePerMinute) / 60.0
	burstF := float64(burst)
	b := buckets[key]
	if b == nil {
		if len(buckets) >= maxRateKeys {
			pruneFullBucketsLocked(buckets, now)
			if len(buckets) >= maxRateKeys {
				// Bounded fail-closed: do not grow without limit or evict a
				// live bucket to make room for a new key.
				return false, 1, "limiter_capacity_exhausted"
			}
		}
		b = &rateBucket{tokens: burstF, last: now}
		buckets[key] = b
	}
	b.rate, b.burst = ratePerSecond, burstF
	if now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * ratePerSecond
		b.last = now
	} else if now.Before(b.last) {
		// Clock rollback never refills tokens.
	} else {
		b.last = now
	}
	if b.tokens > burstF {
		b.tokens = burstF
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0, ""
	}
	wait := (1 - b.tokens) / ratePerSecond
	if wait < 0 {
		wait = 0
	}
	retry := int(math.Ceil(wait))
	if retry < 1 {
		retry = 1
	}
	if retry > 3600 {
		retry = 3600
	}
	return false, retry, "rate_limit_exceeded"
}

func pruneFullBucketsLocked(buckets map[string]*rateBucket, now time.Time) {
	for key, b := range buckets {
		elapsed := now.Sub(b.last)
		if elapsed < 0 || b.burst <= 0 || b.rate <= 0 {
			continue
		}
		// A bucket idle for long enough to refill completely is
		// indistinguishable from a fresh one and safe to forget. A partial
		// bucket is retained; if the table stays full, new keys fail closed.
		if b.tokens+elapsed.Seconds()*b.rate >= b.burst {
			delete(buckets, key)
		}
	}
}
