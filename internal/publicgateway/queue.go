package publicgateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
)

// MaxQueueCapacity bounds a caller-supplied queue capacity so a wiring mistake
// cannot create an unbounded reservation table.
const MaxQueueCapacity = 1 << 20

// QueueAdmission reserves native queue capacity for the gateway class while
// keeping capacity available for direct/local sends. The gateway may occupy at
// most floor(total * share_percent / 100) slots; direct sends can use the whole
// queue but can never be blocked by gateway occupancy beyond that share. The
// reservation itself is created before the side-effecting sink call and is
// released when the native row reaches a terminal state.
type QueueAdmission struct {
	mu             sync.Mutex
	total          int
	sharePercent   int
	gatewayCap     int
	gatewayUsed    int
	directUsed     int
	reservations   map[string]*QueueReservation
	metrics        *Metrics
	audit          AuditHook
	overloaded     bool
	overloadReason string
	gatewayID      string
	configRevision uint64
	now            func() time.Time
}

// QueueStats is a bounded snapshot of the queue reservation state.
type QueueStats struct {
	Total          int    `json:"total"`
	SharePercent   int    `json:"share_percent"`
	GatewayCap     int    `json:"gateway_cap"`
	GatewayUsed    int    `json:"gateway_used"`
	DirectUsed     int    `json:"direct_used"`
	Available      int    `json:"available"`
	Overloaded     bool   `json:"overloaded"`
	OverloadReason string `json:"overload_reason,omitempty"`
}

// QueueReservation is one held queue slot. Release is idempotent.
type QueueReservation struct {
	queue   *QueueAdmission
	token   string
	gateway bool
}

// Token returns the opaque reservation identifier used by ReleaseToken.
func (r *QueueReservation) Token() string {
	if r == nil {
		return ""
	}
	return r.token
}

// Release returns the reserved slot to the queue. It is safe to call twice or
// on a nil reservation.
func (r *QueueReservation) Release() {
	if r == nil || r.queue == nil {
		return
	}
	r.queue.release(r.token)
}

// NewQueueAdmission creates a bounded queue admission controller for total
// slots and a gateway share percentage within the fixed hard maximum.
func NewQueueAdmission(total, sharePercent int) (*QueueAdmission, error) {
	if total <= 0 || total > MaxQueueCapacity || sharePercent <= 0 || sharePercent > MaxQueueSharePercent {
		return nil, errors.New("public gateway queue admission configuration is invalid")
	}
	capSlots := total * sharePercent / 100
	return &QueueAdmission{
		total:        total,
		sharePercent: sharePercent,
		gatewayCap:   capSlots,
		reservations: map[string]*QueueReservation{},
		now:          time.Now,
	}, nil
}

// NewQueueAdmissionForConfig builds queue admission from an enabled gateway
// configuration and an explicit total native queue capacity.
func NewQueueAdmissionForConfig(cfg config.PublicGatewayConfig, total int) (*QueueAdmission, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) {
		return nil, errors.New("public gateway queue admission configuration is invalid")
	}
	limits := effectiveLimits(cfg.Limits)
	q, err := NewQueueAdmission(total, limits.GatewayQueueSharePercent)
	if err != nil {
		return nil, err
	}
	q.bindConfig(cfg)
	return q, nil
}

func (q *QueueAdmission) bindConfig(cfg config.PublicGatewayConfig) {
	if q == nil || cfg.ParseError() != nil || !cfg.Enabled || !validGatewayID(cfg.GatewayID) {
		return
	}
	q.mu.Lock()
	q.gatewayID = cfg.GatewayID
	q.configRevision = ConfigRevision(cfg)
	q.mu.Unlock()
}

// SetObservability attaches shared metrics and an optional audit hook for
// overload transition events. It is safe to call before serving requests.
func (q *QueueAdmission) SetObservability(metrics *Metrics, audit AuditHook, now func() time.Time) {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.metrics = metrics
	q.audit = audit
	if now != nil {
		q.now = now
	}
	q.mu.Unlock()
}

// Capacity returns the gateway share and total capacity.
func (q *QueueAdmission) Capacity() (total, gatewayCap int) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.total, q.gatewayCap
}

// ReserveGateway reserves one slot inside the gateway share. It never waits:
// when the share or the whole queue is full the caller must reject promptly.
func (q *QueueAdmission) ReserveGateway() (*QueueReservation, bool) {
	r, ok, transitioned, active, reason := q.reserve(true)
	if transitioned {
		q.emitOverload(active, reason)
	}
	return r, ok
}

// ReserveDirect reserves one slot for a direct/local send. Gateway occupancy
// can never reduce this reservation below total - gatewayCap.
func (q *QueueAdmission) ReserveDirect() (*QueueReservation, bool) {
	r, ok, _, _, _ := q.reserve(false)
	return r, ok
}

func (q *QueueAdmission) reserve(gateway bool) (res *QueueReservation, ok, transitioned, active bool, reason string) {
	if q == nil {
		return nil, false, false, false, ""
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	used := q.gatewayUsed + q.directUsed
	allowed := used < q.total
	if gateway {
		allowed = allowed && q.gatewayUsed < q.gatewayCap
	}
	if !allowed {
		if gateway {
			if q.metrics != nil {
				q.metrics.IncQueueRejection()
			}
			transitioned, active, reason = q.setOverloadLocked(true, "queue_full")
		}
		return nil, false, transitioned, active, reason
	}
	if gateway {
		q.gatewayUsed++
	} else {
		q.directUsed++
	}
	var token string
	for {
		token = "q-" + ids.Random(12)
		if _, exists := q.reservations[token]; !exists {
			break
		}
	}
	res = &QueueReservation{queue: q, token: token, gateway: gateway}
	q.reservations[token] = res
	if gateway {
		transitioned, active, reason = q.reconsiderOverloadLocked()
	}
	return res, true, transitioned, active, reason
}

// ReleaseToken releases a reservation by its opaque token. It reports whether
// the token was held by this queue.
func (q *QueueAdmission) ReleaseToken(token string) bool {
	if q == nil || token == "" {
		return false
	}
	return q.release(token)
}

func (q *QueueAdmission) release(token string) bool {
	q.mu.Lock()
	res, ok := q.reservations[token]
	if !ok {
		q.mu.Unlock()
		return false
	}
	delete(q.reservations, token)
	// Identify the class from occupancy before/after: reservations created by
	// ReserveDirect always leave gatewayUsed untouched, so store the kind on
	// the reservation through a tiny side map keyed by token is avoided by
	// tagging at creation. Here the class is recovered from the reservation.
	if res.gateway {
		if q.gatewayUsed > 0 {
			q.gatewayUsed--
		}
	} else if q.directUsed > 0 {
		q.directUsed--
	}
	transitioned, active, reason := q.reconsiderOverloadLocked()
	q.mu.Unlock()
	if transitioned {
		q.emitOverload(active, reason)
	}
	return true
}

func (q *QueueAdmission) setOverloadLocked(active bool, reason string) (transitioned, state bool, why string) {
	if active == q.overloaded {
		if active && validAuditCode(reason) {
			q.overloadReason = reason
		}
		return false, q.overloaded, q.overloadReason
	}
	q.overloaded = active
	if active {
		q.overloadReason = reason
		if q.metrics != nil {
			q.metrics.recordOverload("queue", true, reason)
		}
	} else {
		q.overloadReason = ""
		if q.metrics != nil {
			q.metrics.recordOverload("queue", false, "")
		}
	}
	return true, q.overloaded, q.overloadReason
}

func (q *QueueAdmission) reconsiderOverloadLocked() (transitioned, active bool, reason string) {
	if q.gatewayUsed < q.gatewayCap && q.gatewayUsed+q.directUsed < q.total {
		return q.setOverloadLocked(false, "")
	}
	return false, q.overloaded, q.overloadReason
}

func (q *QueueAdmission) emitOverload(active bool, reason string) {
	q.mu.Lock()
	hook, metrics, now, gatewayID, configRevision := q.audit, q.metrics, q.now, q.gatewayID, q.configRevision
	q.mu.Unlock()
	if hook == nil {
		return
	}
	event := AuditEvent{Side: "gateway", Event: AuditEventOverloadDeactivated, Decision: AuditDecisionSuccess,
		GatewayID: gatewayID, ConfigRevision: configRevision}
	if active {
		event.Event = AuditEventOverloadActivated
		event.Decision = AuditDecisionRateLimited
		event.Reason = reason
	}
	if now != nil {
		event.EventTime = timestampNow(now())
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	defer cancel()
	_ = emitAuditBounded(ctx, hook, metrics, event)
}

// Stats returns a bounded snapshot of the queue reservation state.
func (q *QueueAdmission) Stats() QueueStats {
	if q == nil {
		return QueueStats{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	free := q.total - q.gatewayUsed - q.directUsed
	if free < 0 {
		free = 0
	}
	return QueueStats{
		Total: q.total, SharePercent: q.sharePercent, GatewayCap: q.gatewayCap,
		GatewayUsed: q.gatewayUsed, DirectUsed: q.directUsed, Available: free,
		Overloaded: q.overloaded, OverloadReason: q.overloadReason,
	}
}

// Overloaded reports whether the gateway queue share is currently exhausted.
func (q *QueueAdmission) Overloaded() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.overloaded
}

// Active reports the total reserved slots and gateway reserved slots.
func (q *QueueAdmission) Active() (gateway, direct int) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.gatewayUsed, q.directUsed
}

// EmitAuditSafely stamps the event time and id when missing and emits it
// through hook. A nil hook reports an error, never a silent success.
func EmitAuditSafely(ctx context.Context, hook AuditHook, event AuditEvent) error {
	if hook == nil {
		return ErrAuditUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	event = SanitizeAuditEvent(event)
	if event.Event == "" {
		return errors.New("gateway audit event is not in the closed schema")
	}
	if event.EventTime == "" {
		event.EventTime = timestampNow(time.Now())
	}
	if event.EventID == "" {
		event.EventID = ids.UUIDv7()
	}
	return hook.Emit(ctx, event)
}

func timestampNow(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format(timestampLayout)
}
