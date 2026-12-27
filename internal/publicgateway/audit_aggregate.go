package publicgateway

import (
	"context"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
)

const (
	// auditAdminTimeout bounds any administrative or overload audit emit so a
	// stalled audit lock or disk cannot block admission or queue transitions.
	auditAdminTimeout = 250 * time.Millisecond

	maxAuditAggregateKeys     = 64
	maxAuditFlushBatch        = 16
	minAuditFlushInterval     = 50 * time.Millisecond
	auditAggregateOverflowKey = "\x00overflow"
	maxAuditAggregateCount    = uint64(1)<<53 - 1
)

type auditAggregate struct {
	key       string
	template  AuditEvent
	count     uint64
	firstTime string
	lastTime  string
}

// auditAggregator collapses rejected and rate-limited authentication events
// into bounded per-source/global buckets. It never blocks the request path on
// audit I/O: a background worker flushes at a bounded rate, and explicit
// Flush/Close calls drain pending aggregates. Acceptance decisions are emitted
// directly by the processor and never pass through this aggregator.
type auditAggregator struct {
	mu        sync.Mutex
	flushMu   sync.Mutex
	entries   map[string]*auditAggregate
	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	running   bool
	closed    bool
	hook      func() AuditHook
	metrics   func() *Metrics
	now       func() time.Time
	lastFlush time.Time
}

func newAuditAggregator(now func() time.Time, hook func() AuditHook, metrics func() *Metrics) *auditAggregator {
	return &auditAggregator{
		entries: map[string]*auditAggregate{},
		wake:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		hook:    hook,
		metrics: metrics,
		now:     clockOrDefault(now),
	}
}

func auditAggregateKeyFor(event AuditEvent) string {
	parts := []string{
		event.SourceAddress, event.Decision, event.ErrorCode, event.Reason,
		event.Method, event.Route, event.Operation,
	}
	key := ""
	for _, p := range parts {
		key += p + "\x00"
	}
	return key
}

func (a *auditAggregator) Record(event AuditEvent) {
	if a == nil {
		return
	}
	event = SanitizeAuditEvent(event)
	if event.Event == "" {
		return
	}
	if event.EventTime == "" {
		event.EventTime = timestampNow(a.now())
	}
	key := auditAggregateKeyFor(event)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	if a.entries == nil {
		a.entries = map[string]*auditAggregate{}
	}
	rec, ok := a.entries[key]
	if !ok && key != auditAggregateOverflowKey && len(a.entries) >= maxAuditAggregateKeys-1 {
		key = auditAggregateOverflowKey
		rec, ok = a.entries[key]
	}
	if !ok {
		rec = &auditAggregate{key: key, template: event, firstTime: event.EventTime, lastTime: event.EventTime}
		a.entries[key] = rec
	}
	if rec.template.EventID == "" {
		rec.template.EventID = event.EventID
	}
	if rec.template.GatewayRequestID == "" {
		rec.template.GatewayRequestID = event.GatewayRequestID
	}
	if rec.count == 0 {
		rec.template = event
	}
	if rec.count < maxAuditAggregateCount {
		rec.count++
	}
	if event.EventTime != "" {
		rec.lastTime = event.EventTime
	}
	if rec.firstTime == "" {
		rec.firstTime = event.EventTime
	}
	if !a.running {
		a.running = true
		go a.loop()
	}
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *auditAggregator) loop() {
	defer close(a.done)
	for {
		select {
		case <-a.stop:
			return
		case <-a.wake:
		}
		for {
			a.mu.Lock()
			closed := a.closed
			pending := len(a.entries) > 0
			last := a.lastFlush
			a.mu.Unlock()
			if closed {
				return
			}
			if !pending {
				break
			}
			if !last.IsZero() {
				wait := minAuditFlushInterval - time.Since(last)
				if wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-a.stop:
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}
			a.flushMu.Lock()
			batch := a.takeBatch()
			if len(batch) == 0 {
				a.flushMu.Unlock()
				break
			}
			a.flushBatch(batch, auditAdminTimeout)
			a.mu.Lock()
			a.lastFlush = time.Now()
			a.mu.Unlock()
			a.flushMu.Unlock()
		}
	}
}

func emitAuditBounded(ctx context.Context, hook AuditHook, metrics *Metrics, event AuditEvent) error {
	if hook == nil {
		return ErrAuditUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan error, 1)
	go func() {
		done <- EmitAuditSafely(ctx, hook, event)
	}()
	select {
	case err := <-done:
		if err != nil && metrics != nil {
			metrics.IncAuditFailure()
		}
		return err
	case <-ctx.Done():
		if metrics != nil {
			metrics.IncAuditFailure()
		}
		return ErrAuditUnavailable
	}
}

func (a *auditAggregator) takeBatch() []*auditAggregate {
	a.mu.Lock()
	defer a.mu.Unlock()
	batch := make([]*auditAggregate, 0, maxAuditFlushBatch)
	for key, rec := range a.entries {
		delete(a.entries, key)
		batch = append(batch, rec)
		if len(batch) >= maxAuditFlushBatch {
			break
		}
	}
	return batch
}

func (a *auditAggregator) requeue(rec *auditAggregate) {
	if rec == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	key := rec.key
	if _, ok := a.entries[key]; !ok && key != auditAggregateOverflowKey && len(a.entries) >= maxAuditAggregateKeys-1 {
		key = auditAggregateOverflowKey
	}
	if existing, ok := a.entries[key]; ok {
		if existing.count < maxAuditAggregateCount-rec.count {
			existing.count += rec.count
		} else {
			existing.count = maxAuditAggregateCount
		}
		if rec.firstTime != "" && (existing.firstTime == "" || rec.firstTime < existing.firstTime) {
			existing.firstTime = rec.firstTime
		}
		if rec.lastTime > existing.lastTime {
			existing.lastTime = rec.lastTime
		}
		return
	}
	copied := *rec
	copied.key = key
	a.entries[key] = &copied
}

func (a *auditAggregator) flushBatch(batch []*auditAggregate, timeout time.Duration) error {
	if len(batch) == 0 {
		return nil
	}
	hook := a.hook()
	metrics := a.metrics()
	if hook == nil {
		return ErrAuditUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var firstErr error
	for i, rec := range batch {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ErrAuditUnavailable
			}
			for _, rest := range batch[i:] {
				a.requeue(rest)
			}
			break
		}
		event := SanitizeAuditEvent(rec.template)
		event.EventTime = rec.lastTime
		event.FirstEventTime = rec.firstTime
		event.LastEventTime = rec.lastTime
		event.Count = rec.count
		event.Sequence, event.PrevDigest, event.Integrity = 0, "", ""
		if rec.count > 1 || event.EventID == "" {
			event.EventID = ids.UUIDv7()
		}
		if event.EventTime == "" {
			event.EventTime = rec.lastTime
		}
		if err := emitAuditBounded(ctx, hook, metrics, event); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			a.requeue(rec)
		}
	}
	return firstErr
}

func lockMutexContext(mu *sync.Mutex, ctx context.Context) bool {
	if mu == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	if mu.TryLock() {
		if ctx.Err() != nil {
			mu.Unlock()
			return false
		}
		return true
	}
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			if mu.TryLock() {
				if ctx.Err() != nil {
					mu.Unlock()
					return false
				}
				return true
			}
			timer.Reset(time.Millisecond)
		}
	}
}

func lockRWMutexContext(mu *sync.RWMutex, ctx context.Context) bool {
	if mu == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	if mu.TryLock() {
		if ctx.Err() != nil {
			mu.Unlock()
			return false
		}
		return true
	}
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			if mu.TryLock() {
				if ctx.Err() != nil {
					mu.Unlock()
					return false
				}
				return true
			}
			timer.Reset(time.Millisecond)
		}
	}
}

// Flush drains current pending aggregates using ctx. It is used by lifecycle
// close and deterministic local tests; request paths never call it.
func (a *auditAggregator) Flush(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !lockMutexContext(&a.flushMu, ctx) {
		return ErrAuditUnavailable
	}
	defer a.flushMu.Unlock()
	var firstErr error
	for {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ErrAuditUnavailable
			}
			return firstErr
		}
		a.mu.Lock()
		pending := len(a.entries)
		a.mu.Unlock()
		if pending == 0 {
			return firstErr
		}
		batch := a.takeBatch()
		if len(batch) == 0 {
			return firstErr
		}
		timeout := auditAdminTimeout
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining < timeout {
				timeout = remaining
			}
		}
		if timeout <= 0 {
			return ErrAuditUnavailable
		}
		hook := a.hook()
		metrics := a.metrics()
		if hook == nil {
			if firstErr == nil {
				firstErr = ErrAuditUnavailable
			}
			for _, rec := range batch {
				a.requeue(rec)
			}
			return firstErr
		}
		flushCtx, cancel := context.WithTimeout(ctx, timeout)
		for i, rec := range batch {
			if flushCtx.Err() != nil {
				if firstErr == nil {
					firstErr = ErrAuditUnavailable
				}
				for _, rest := range batch[i:] {
					a.requeue(rest)
				}
				break
			}
			event := SanitizeAuditEvent(rec.template)
			event.EventTime = rec.lastTime
			event.FirstEventTime = rec.firstTime
			event.LastEventTime = rec.lastTime
			event.Count = rec.count
			event.Sequence, event.PrevDigest, event.Integrity = 0, "", ""
			if rec.count > 1 || event.EventID == "" {
				event.EventID = ids.UUIDv7()
			}
			if err := emitAuditBounded(flushCtx, hook, metrics, event); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				a.requeue(rec)
			}
		}
		cancel()
		if firstErr != nil {
			// Avoid spinning on a repeatedly failing hook during an explicit
			// flush.
			return firstErr
		}
	}
}

// Close stops the background worker after draining pending aggregates under a
// bounded context.
func (a *auditAggregator) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	running := a.running
	a.mu.Unlock()
	if running {
		close(a.stop)
		timer := time.NewTimer(auditAdminTimeout)
		select {
		case <-a.done:
		case <-timer.C:
		}
		timer.Stop()
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	_ = a.Flush(ctx)
	cancel()
}
