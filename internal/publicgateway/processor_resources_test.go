package publicgateway

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

type blockingSink struct {
	mu      sync.Mutex
	calls   []Submission
	entered chan struct{}
	release chan struct{}
	result  SubmissionResult
	err     error
}

func (s *blockingSink) Submit(ctx context.Context, sub Submission) (SubmissionResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, sub)
	s.mu.Unlock()
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return SubmissionResult{}, ctx.Err()
		}
	}
	return s.result, s.err
}

func (s *blockingSink) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *blockingSink) PreflightSubmission(_ context.Context, _ Submission) (SubmissionDisposition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.result.effectiveDisposition()
	if !ok {
		return SubmissionDispositionCreated, nil
	}
	return d, nil
}

func newResourceProcessor(t *testing.T, cfgMut func(*config.PublicGatewayConfig), docMut func(*RegistryFile, map[string]ed25519.PrivateKey), sink SubmissionSink, audit AuditHook, queue *QueueAdmission) (*authzFixture, *SubmissionCapability, *Processor, *Metrics) {
	t.Helper()
	f := newAuthzFixtureCustom(t, cfgMut, docMut)
	f.now = f.now.Truncate(time.Millisecond)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	if queue == nil {
		queue, err = NewQueueAdmission(256, effectiveLimits(f.cfg.Limits).GatewayQueueSharePercent)
		if err != nil {
			t.Fatal(err)
		}
	}
	cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if audit == nil {
		audit = &recordingAudit{}
	}
	metrics := NewMetrics()
	proc, err := NewProcessorWithOptions(f.cfg, f.auth, cap, audit, ProcessorOptions{
		Metrics: metrics,
		Now:     func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return f, cap, proc, metrics
}

func handleResourceRequest(t *testing.T, f *authzFixture, proc *Processor, keyID string, id any, peer string) (*httptest.ResponseRecorder, ProcessResult) {
	t.Helper()
	body := makeSendJSON(t, id, peer, "hello", "", "", "")
	auth := &AuthenticatedRequest{Caller: callerFor(keyID), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body)}
	rec := httptest.NewRecorder()
	result := proc.Handle(context.Background(), rec, auth)
	return rec, result
}

func eventNamed(events []AuditEvent, name string) (AuditEvent, bool) {
	for _, ev := range events {
		if ev.Event == name {
			return ev, true
		}
	}
	return AuditEvent{}, false
}

func TestProcessorRateLimitPrometheusAndRetryAfter(t *testing.T) {
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	docMut := func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
		doc.Callers[0].Limits = callerLimits(1, 1, 1, 2)
	}
	f, cap, proc, metrics := newResourceProcessor(t, nil, docMut, sink, nil, nil)
	rec, first := handleResourceRequest(t, f, proc, "k1", "req-1", "peer-a/worker")
	if !first.Success || rec.Code != 200 || first.PendingReservationID == "" || first.QueueReservationID == "" {
		t.Fatalf("first request = %+v status=%d", first, rec.Code)
	}
	if !proc.ReleasePendingReservation(first.PendingReservationID) || !proc.ReleaseQueueReservation(first.QueueReservationID) {
		t.Fatal("reservation release failed")
	}
	rec, second := handleResourceRequest(t, f, proc, "k1", "req-2", "peer-a/worker")
	if second.Success || second.Status != http.StatusTooManyRequests || second.ErrorCode != ErrorCodeRateLimited ||
		second.Reason != "rate_limit_exceeded" || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("second request = %+v status=%d retry=%q", second, rec.Code, rec.Header().Get("Retry-After"))
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink calls = %d, want 1", len(sink.calls))
	}
	snap := metrics.Snapshot()
	if snap.Decisions[AuditDecisionAuthorized] != 1 || snap.Decisions[AuditDecisionAccepted] != 1 ||
		snap.Decisions[AuditDecisionRateLimited] != 1 || snap.RateLimitRejections != 1 ||
		snap.RejectionReasons["rate_limit_exceeded"] != 1 {
		t.Fatalf("metrics after rate limit = %+v", snap)
	}
	audit := proc.audit.(*recordingAudit).snapshot()
	ev, ok := eventNamed(audit, AuditEventRequestDecision)
	if !ok || ev.Decision != AuditDecisionRateLimited || ev.ErrorCode != ErrorCodeRateLimited || ev.Reason != "rate_limit_exceeded" || ev.HTTPStatus != 429 {
		t.Fatalf("rate limit audit = %+v events=%+v", ev, audit)
	}
	if proc.Admission().InflightGlobal() != 0 || proc.Admission().PendingFor("gateway-caller:c1") != 0 {
		t.Fatalf("rate limit leaked reservations: %+v", proc.Admission().Stats())
	}
	// Controlled clock refill at 1/minute permits the next request.
	f.now = f.now.Add(time.Minute)
	if err := f.reg.Reload(); err != nil {
		t.Fatalf("registry reload after clock advance: %v", err)
	}
	rec, third := handleResourceRequest(t, f, proc, "k1", "req-3", "peer-a/worker")
	if !third.Success || rec.Code != 200 || len(sink.calls) != 2 {
		t.Fatalf("third request after refill = %+v status=%d calls=%d", third, rec.Code, len(sink.calls))
	}
	proc.ReleasePendingReservation(third.PendingReservationID)
	proc.ReleaseQueueReservation(third.QueueReservationID)
	_ = cap
	health := proc.Health()
	if health.State != HealthEnabledHealthy || health.Overloaded || health.Metrics.Decisions[AuditDecisionAccepted] != 2 {
		t.Fatalf("health = %+v", health)
	}
}

func TestProcessorPendingQuotaRejectAndRelease(t *testing.T) {
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	docMut := func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
		doc.Callers[0].Limits = callerLimits(10, 10, 1, 1)
	}
	f, _, proc, metrics := newResourceProcessor(t, nil, docMut, sink, nil, nil)
	_, first := handleResourceRequest(t, f, proc, "k1", "req-1", "peer-a/worker")
	if !first.Success {
		t.Fatalf("first request = %+v", first)
	}
	defer proc.ReleaseQueueReservation(first.QueueReservationID)
	if proc.Admission().PendingFor("gateway-caller:c1") != 1 {
		t.Fatalf("pending after accepted row = %d", proc.Admission().PendingFor("gateway-caller:c1"))
	}
	rec, second := handleResourceRequest(t, f, proc, "k1", "req-2", "peer-a/worker")
	if second.Success || second.Status != http.StatusTooManyRequests || second.ErrorCode != ErrorCodeRateLimited ||
		second.Reason != "pending_quota_exceeded" || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("second request = %+v status=%d", second, rec.Code)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink calls = %d", len(sink.calls))
	}
	if snap := metrics.Snapshot(); snap.PendingRejections != 1 || snap.RejectionReasons["pending_quota_exceeded"] != 1 {
		t.Fatalf("pending metrics = %+v", snap)
	}
	audit := proc.audit.(*recordingAudit).snapshot()
	if ev, ok := eventNamed(audit, AuditEventRequestDecision); !ok || ev.Reason != "pending_quota_exceeded" ||
		ev.Decision != AuditDecisionRateLimited {
		t.Fatalf("pending audit = %+v", audit)
	}
	if !proc.ReleasePendingReservation(first.PendingReservationID) {
		t.Fatal("pending release failed")
	}
	_, third := handleResourceRequest(t, f, proc, "k1", "req-3", "peer-a/worker")
	if !third.Success {
		t.Fatalf("third request after pending release = %+v", third)
	}
	proc.ReleasePendingReservation(third.PendingReservationID)
	proc.ReleaseQueueReservation(third.QueueReservationID)
}

func TestProcessorPerCallerConcurrencyBlocksSecondRequest(t *testing.T) {
	blocking := &blockingSink{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		result:  SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"},
	}
	f, _, proc, metrics := newResourceProcessor(t, nil, nil, blocking, nil, nil)
	done := make(chan ProcessResult, 1)
	rec1 := httptest.NewRecorder()
	body1 := makeSendJSON(t, "req-blocking", "peer-a/worker", "hello", "", "", "")
	go func() {
		done <- proc.Handle(context.Background(), rec1, &AuthenticatedRequest{
			Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body1),
		})
	}()
	select {
	case <-blocking.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("blocking sink was not reached")
	}
	if proc.Admission().InflightGlobal() != 1 || proc.Admission().InflightFor("gateway-caller:c1") != 1 {
		t.Fatalf("in-flight during handler = %+v", proc.Admission().Stats())
	}
	rec2, second := handleResourceRequest(t, f, proc, "k1", "req-second", "peer-a/worker")
	if second.Success || second.Status != http.StatusTooManyRequests || second.ErrorCode != ErrorCodeRateLimited ||
		second.Reason != "caller_inflight_exhausted" || rec2.Header().Get("Retry-After") != "1" {
		t.Fatalf("second request = %+v status=%d", second, rec2.Code)
	}
	if blocking.callCount() != 1 {
		t.Fatalf("sink called %d times while first blocked", blocking.callCount())
	}
	if snap := metrics.Snapshot(); snap.InflightRejections != 1 || snap.RejectionReasons["caller_inflight_exhausted"] != 1 {
		t.Fatalf("inflight metrics = %+v", snap)
	}
	close(blocking.release)
	var first ProcessResult
	select {
	case first = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("first handler did not finish")
	}
	if !first.Success || rec1.Code != 200 {
		t.Fatalf("first result = %+v status=%d", first, rec1.Code)
	}
	proc.ReleasePendingReservation(first.PendingReservationID)
	proc.ReleaseQueueReservation(first.QueueReservationID)
	if proc.Admission().InflightGlobal() != 0 || proc.Admission().PendingFor("gateway-caller:c1") != 0 {
		t.Fatalf("gauges after drain = %+v", proc.Admission().Stats())
	}
}

func TestProcessorQueueShareRejectionAndOverloadAudit(t *testing.T) {
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	docMut := func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
		doc.Callers[0].Limits = callerLimits(10, 10, 2, 2)
	}
	queue, err := NewQueueAdmission(2, 50) // gateway share = 1
	if err != nil {
		t.Fatal(err)
	}
	f, _, proc, metrics := newResourceProcessor(t, nil, docMut, sink, nil, queue)
	_, first := handleResourceRequest(t, f, proc, "k1", "req-1", "peer-a/worker")
	if !first.Success || first.QueueReservationID == "" {
		t.Fatalf("first = %+v", first)
	}
	// While the gateway share is full, direct capacity remains available.
	direct, ok := queue.ReserveDirect()
	if !ok {
		t.Fatal("direct capacity was lost while gateway share was saturated")
	}
	direct.Release()
	rec, second := handleResourceRequest(t, f, proc, "k1", "req-2", "peer-a/worker")
	if second.Success || second.Status != http.StatusTooManyRequests || second.ErrorCode != ErrorCodeRateLimited ||
		second.Reason != "gateway_queue_full" || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("second request = %+v status=%d", second, rec.Code)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink calls = %d", len(sink.calls))
	}
	snap := metrics.Snapshot()
	if snap.QueueRejections != 1 || snap.OverloadActivations != 1 || !snap.Overloaded || snap.OverloadReason != "queue_full" {
		t.Fatalf("queue metrics = %+v", snap)
	}
	audit := proc.audit.(*recordingAudit).snapshot()
	if ev, ok := eventNamed(audit, AuditEventOverloadActivated); !ok || ev.Reason != "queue_full" ||
		ev.Decision != AuditDecisionRateLimited || ev.GatewayID != "gateway-a" || ev.ConfigRevision == 0 {
		t.Fatalf("missing overload activation audit: %+v", audit)
	}
	var outcome AuditEvent
	found := false
	for _, ev := range audit {
		if ev.Event == AuditEventSubmissionOutcome && ev.Decision == AuditDecisionRateLimited {
			outcome, found = ev, true
		}
	}
	if !found || outcome.Decision != AuditDecisionRateLimited || outcome.Reason != "gateway_queue_full" {
		t.Fatalf("queue rejection outcome audit = %+v events=%+v", outcome, audit)
	}
	health := proc.Health()
	if !health.Overloaded || health.Reason != "queue_full" || health.Queue.GatewayUsed != 1 || health.Queue.GatewayCap != 1 {
		t.Fatalf("health while queue full = %+v", health)
	}
	if !proc.ReleaseQueueReservation(first.QueueReservationID) || !proc.ReleasePendingReservation(first.PendingReservationID) {
		t.Fatal("reservation release failed")
	}
	if proc.Health().Overloaded {
		t.Fatal("queue overload did not clear after release")
	}
	if ev, ok := eventNamed(proc.audit.(*recordingAudit).snapshot(), AuditEventOverloadDeactivated); !ok || ev.Decision != AuditDecisionSuccess {
		t.Fatalf("missing overload deactivation audit: %+v", proc.audit.(*recordingAudit).snapshot())
	}
	// Pending and rate budget now allow another accepted send.
	f.now = f.now.Add(6 * time.Second)
	_, third := handleResourceRequest(t, f, proc, "k1", "req-3", "peer-a/worker")
	if !third.Success {
		t.Fatalf("third request after queue release = %+v", third)
	}
	proc.ReleasePendingReservation(third.PendingReservationID)
	proc.ReleaseQueueReservation(third.QueueReservationID)
}

func TestProcessorGlobalConcurrencyOverloadAudit(t *testing.T) {
	blocking := &blockingSink{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		result:  SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"},
	}
	cfgMut := func(cfg *config.PublicGatewayConfig) {
		cfg.Limits.MaxInflightGlobal = 1
		cfg.Limits.MaxInflightPerCaller = 1
	}
	f, _, proc, metrics := newResourceProcessor(t, cfgMut, nil, blocking, nil, nil)
	done := make(chan ProcessResult, 1)
	rec1 := httptest.NewRecorder()
	body1 := makeSendJSON(t, "req-c1", "peer-a/worker", "hello", "", "", "")
	go func() {
		done <- proc.Handle(context.Background(), rec1, &AuthenticatedRequest{
			Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body1),
		})
	}()
	select {
	case <-blocking.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not reach sink")
	}
	// A different caller still hits the global gateway in-flight cap.
	rec2, second := handleResourceRequest(t, f, proc, "k2", "req-c2", "peer-b/worker")
	if second.Success || second.Status != http.StatusTooManyRequests || second.Reason != "gateway_inflight_exhausted" {
		t.Fatalf("second caller request = %+v status=%d", second, rec2.Code)
	}
	if blocking.callCount() != 1 {
		t.Fatalf("sink calls = %d", blocking.callCount())
	}
	snap := metrics.Snapshot()
	if snap.InflightRejections != 1 || snap.OverloadActivations != 1 || !snap.Overloaded || snap.OverloadReason != "inflight_exhausted" {
		t.Fatalf("overload metrics = %+v", snap)
	}
	if ev, ok := eventNamed(proc.audit.(*recordingAudit).snapshot(), AuditEventOverloadActivated); !ok || ev.Reason != "inflight_exhausted" {
		t.Fatalf("missing global overload activation audit: %+v", proc.audit.(*recordingAudit).snapshot())
	}
	close(blocking.release)
	first := <-done
	if !first.Success {
		t.Fatalf("first result = %+v", first)
	}
	proc.ReleasePendingReservation(first.PendingReservationID)
	proc.ReleaseQueueReservation(first.QueueReservationID)
	if snap := metrics.Snapshot(); snap.OverloadDeactivations != 1 || snap.Overloaded {
		t.Fatalf("deactivation metrics = %+v", snap)
	}
	if ev, ok := eventNamed(proc.audit.(*recordingAudit).snapshot(), AuditEventOverloadDeactivated); !ok || ev.Decision != AuditDecisionSuccess {
		t.Fatalf("missing global overload deactivation audit: %+v", proc.audit.(*recordingAudit).snapshot())
	}
	if got := proc.Admission().InflightGlobal(); got != 0 {
		t.Fatalf("in-flight after completion = %d", got)
	}
}

func TestDefaultOffResourceAndAuditBlocksCreateNothing(t *testing.T) {
	f := newFixture(t)
	cfg := f.cfg
	cfg.Enabled = false
	// Partial stale fields on a disabled block are ignored by validation and
	// every resource/audit constructor refuses to create state.
	cfg.GatewayID = ""
	cfg.Limits.MaxInflightGlobal = 0
	if err := Validate(&cfg, f.deps()); err != nil {
		t.Fatalf("disabled stale config rejected: %v", err)
	}
	if adm, err := NewAdmissionController(cfg, func() time.Time { return f.now }); err == nil || adm != nil {
		t.Fatal("disabled config created admission state")
	}
	if stream, err := NewAuditStream(f.dir, cfg, func() time.Time { return f.now }); err == nil || stream != nil {
		t.Fatal("disabled config created audit stream")
	}
	if cap, err := NewSubmissionCapability(cfg, nil, nil, nil, nil, func() time.Time { return f.now }); err == nil || cap != nil {
		t.Fatal("disabled config created submission capability")
	}
	if proc, err := NewProcessor(cfg, nil, nil, nil); err == nil || proc != nil {
		t.Fatal("disabled config created processor")
	}
	if queue, err := NewQueueAdmissionForConfig(cfg, 100); err == nil || queue != nil {
		t.Fatal("disabled config created queue admission")
	}
	entries, err := os.ReadDir(filepath.Join(f.dir, "log"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("disabled config wrote audit files: %v (%v)", entries, err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "log", "gateway.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("disabled config created gateway audit file: %v", err)
	}
	if got := DisabledHealth(); got.State != HealthDisabled || got.Enabled || got.Available {
		t.Fatalf("disabled health = %+v", got)
	}
	// A zero-value config is equally inert.
	var zero config.PublicGatewayConfig
	if err := Validate(&zero, f.deps()); err != nil {
		t.Fatalf("zero config invalid: %v", err)
	}
	if adm, err := NewAdmissionController(zero, nil); err == nil || adm != nil {
		t.Fatal("zero config created admission state")
	}
}

func TestAuditStreamMetricsOnFailure(t *testing.T) {
	f := newFixture(t)
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	metrics := NewMetrics()
	stream.SetMetrics(metrics)
	if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stream.StreamPath(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err == nil {
		t.Fatal("permissive file accepted")
	}
	if snap := metrics.Snapshot(); snap.AuditFailures != 1 {
		t.Fatalf("audit failure metric = %+v", snap)
	}
	if stream.Healthy() {
		t.Fatal("stream still healthy after failure")
	}
}
