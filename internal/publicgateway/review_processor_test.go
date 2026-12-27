package publicgateway

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestProcessorIdempotentRetryReleasesReservations(t *testing.T) {
	const nativeID = "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: nativeID}}
	docMut := func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
		doc.Callers[0].Limits = callerLimits(10, 10, 2, 2)
	}
	queue, err := NewQueueAdmission(2, 50) // gateway share = 1
	if err != nil {
		t.Fatal(err)
	}
	_, _, proc, metrics := newResourceProcessor(t, nil, docMut, sink, nil, queue)
	body := makeSendJSON(t, "req-1", "peer-a/worker", "hello", "", "11111111-1111-4111-8111-111111111111", "")
	auth := func() *AuthenticatedRequest {
		return &AuthenticatedRequest{
			Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
		}
	}
	// Use the exact body with messageId so the gateway derives one stable
	// idempotency key for both calls.
	rec := httptest.NewRecorder()
	first := proc.Handle(context.Background(), rec, auth())
	if !first.Success || first.NativeMessageID != nativeID || first.PendingReservationID == "" || first.QueueReservationID == "" {
		t.Fatalf("first submission = %+v status=%d", first, rec.Code)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 1 {
		t.Fatalf("pending after first = %+v", proc.Admission().Stats())
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("queue after first = %+v", stats)
	}

	sink.result = SubmissionResult{NativeMessageID: nativeID, Disposition: SubmissionDispositionReused}
	rec = httptest.NewRecorder()
	second := proc.Handle(context.Background(), rec, auth())
	if !second.Success || second.NativeMessageID != nativeID || rec.Code != http.StatusOK {
		t.Fatalf("reused submission = %+v status=%d", second, rec.Code)
	}
	if second.PendingReservationID != "" || second.QueueReservationID != "" {
		t.Fatalf("reused retry exposed new reservations: %+v", second)
	}
	if len(sink.calls) != 2 {
		t.Fatalf("sink calls = %d, want 2", len(sink.calls))
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 1 {
		t.Fatalf("reused retry consumed pending quota: %+v", proc.Admission().Stats())
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 {
		t.Fatalf("reused retry leaked queue reservation: %+v", stats)
	}
	if metrics.Snapshot().Decisions[AuditDecisionAccepted] != 2 {
		t.Fatalf("retry decisions = %+v", metrics.Snapshot())
	}
	if !proc.ReleasePendingReservation(first.PendingReservationID) || !proc.ReleaseQueueReservation(first.QueueReservationID) {
		t.Fatal("releasing original reservations failed")
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 0 || queue.Stats().GatewayUsed != 0 {
		t.Fatalf("reservations remained after release: admission=%+v queue=%+v", proc.Admission().Stats(), queue.Stats())
	}
}

func TestProcessorIdempotentRetryAllowedWhenPendingQuotaSaturated(t *testing.T) {
	const nativeID = "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: nativeID}}
	docMut := func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
		doc.Callers[0].Limits = callerLimits(60, 10, 2, 2)
	}
	queue, err := NewQueueAdmission(8, 50)
	if err != nil {
		t.Fatal(err)
	}
	_, _, proc, metrics := newResourceProcessor(t, nil, docMut, sink, nil, queue)
	send := func(body string) ProcessResult {
		t.Helper()
		rec := httptest.NewRecorder()
		return proc.Handle(context.Background(), rec, &AuthenticatedRequest{
			Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
		})
	}
	const (
		msg1 = "11111111-1111-4111-8111-111111111111"
		msg2 = "11111111-1111-4111-8111-222222222222"
		msg3 = "11111111-1111-4111-8111-333333333333"
	)
	body1 := makeSendJSON(t, "req-1", "peer-a/worker", "first", "", msg1, "")
	first := send(body1)
	second := send(makeSendJSON(t, "req-2", "peer-a/worker", "second", "", msg2, ""))
	if !first.Success || !second.Success {
		t.Fatalf("initial accepted sends = %+v / %+v", first, second)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 2 {
		t.Fatalf("pending after saturation = %+v", proc.Admission().Stats())
	}
	if stats := queue.Stats(); stats.GatewayUsed != 2 {
		t.Fatalf("queue after saturation = %+v", stats)
	}
	callsBefore := len(sink.calls)

	// An identical retry with a fresh request id reuses the original row even
	// while pending quota is full.
	sink.result = SubmissionResult{NativeMessageID: nativeID, Disposition: SubmissionDispositionReused}
	retry := send(makeSendJSON(t, "req-retry", "peer-a/worker", "first", "", msg1, ""))
	if !retry.Success || retry.NativeMessageID != nativeID ||
		retry.PendingReservationID != "" || retry.QueueReservationID != "" {
		t.Fatalf("saturated identical retry = %+v", retry)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 2 ||
		queue.Stats().GatewayUsed != 2 {
		t.Fatalf("saturated retry changed reservations: admission=%+v queue=%+v",
			proc.Admission().Stats(), queue.Stats())
	}

	// A different payload for the same message id returns conflict even while
	// pending quota is full.
	sink.result = SubmissionResult{NativeMessageID: nativeID, Disposition: SubmissionDispositionConflict}
	conflict := send(makeSendJSON(t, "req-conflict", "peer-a/worker", "different", "", msg1, ""))
	if conflict.Success || conflict.Status != http.StatusConflict || conflict.ErrorCode != ErrorCodeConflict {
		t.Fatalf("saturated conflict retry = %+v", conflict)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 2 ||
		queue.Stats().GatewayUsed != 2 {
		t.Fatalf("saturated conflict changed reservations: admission=%+v queue=%+v",
			proc.Admission().Stats(), queue.Stats())
	}

	// A genuinely new message is still rejected by the saturated pending quota.
	sink.result = SubmissionResult{NativeMessageID: nativeID}
	refused := send(makeSendJSON(t, "req-new", "peer-a/worker", "third", "", msg3, ""))
	if refused.Success || refused.Status != http.StatusTooManyRequests ||
		refused.ErrorCode != ErrorCodeRateLimited || refused.Reason != "pending_quota_exceeded" {
		t.Fatalf("new message under saturated pending = %+v", refused)
	}
	if len(sink.calls) != callsBefore+1 {
		t.Fatalf("sink calls = %d, want %d (only reused retry reaches sink)", len(sink.calls), callsBefore+1)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 2 ||
		queue.Stats().GatewayUsed != 2 {
		t.Fatalf("refused new message changed reservations: admission=%+v queue=%+v",
			proc.Admission().Stats(), queue.Stats())
	}
	if snap := metrics.Snapshot(); snap.PendingRejections != 1 ||
		snap.RejectionReasons["pending_quota_exceeded"] != 1 {
		t.Fatalf("pending rejection metrics = %+v", snap)
	}
	if !proc.ReleasePendingReservation(first.PendingReservationID) ||
		!proc.ReleasePendingReservation(second.PendingReservationID) ||
		!proc.ReleaseQueueReservation(first.QueueReservationID) ||
		!proc.ReleaseQueueReservation(second.QueueReservationID) {
		t.Fatal("releasing saturated reservations failed")
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 0 || queue.Stats().GatewayUsed != 0 {
		t.Fatalf("reservations after release: admission=%+v queue=%+v", proc.Admission().Stats(), queue.Stats())
	}
}

func TestSubmissionResultConflictDispositionReleasesQueue(t *testing.T) {
	const nativeID = "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: nativeID, Disposition: SubmissionDispositionConflict}}
	queue, err := NewQueueAdmission(2, 50)
	if err != nil {
		t.Fatal(err)
	}
	_, _, proc, _ := newResourceProcessor(t, nil, nil, sink, nil, queue)
	body := makeSendJSON(t, "req-1", "peer-a/worker", "hello", "", "", "")
	rec := httptest.NewRecorder()
	result := proc.Handle(context.Background(), rec, &AuthenticatedRequest{
		Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
	})
	if result.Success || result.Status != http.StatusConflict || result.ErrorCode != ErrorCodeConflict {
		t.Fatalf("conflict result = %+v status=%d", result, rec.Code)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 0 {
		t.Fatalf("conflict leaked queue reservation: %+v", stats)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 0 {
		t.Fatalf("conflict leaked pending quota: %+v", proc.Admission().Stats())
	}
}

func TestProcessorAuthorizationAuditFailureDoesNotCountAuthorized(t *testing.T) {
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	audit := &recordingAudit{fail: func(ev AuditEvent) error {
		if ev.Event == AuditEventAuthorizationDecision {
			return ErrAuditUnavailable
		}
		return nil
	}}
	f, _, proc, metrics := newResourceProcessor(t, nil, nil, sink, audit, nil)
	rec, result := handleResourceRequest(t, f, proc, "k1", "req-1", "peer-a/worker")
	if result.Success || result.Status != http.StatusServiceUnavailable ||
		result.ErrorCode != ErrorCodeUnavailable || result.Reason != "audit_unavailable" {
		t.Fatalf("authorization audit failure result = %+v status=%d", result, rec.Code)
	}
	if len(sink.calls) != 0 {
		t.Fatalf("sink called %d times after authorization audit failure", len(sink.calls))
	}
	snap := metrics.Snapshot()
	if snap.AuditFailures != 1 || snap.Decisions[AuditDecisionAuthorized] != 0 || metrics.DecisionCount(AuditDecisionAuthorized) != 0 {
		t.Fatalf("metrics after failed authorization audit = %+v", snap)
	}
	if proc.Admission().InflightGlobal() != 0 || proc.Admission().PendingFor("gateway-caller:c1") != 0 {
		t.Fatalf("admission leaked after failed authorization audit: %+v", proc.Admission().Stats())
	}
}

func TestProcessorTerminalAuditFailureIsPropagated(t *testing.T) {
	const nativeID = "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: nativeID}}
	audit := &recordingAudit{fail: func(ev AuditEvent) error {
		if ev.Event == AuditEventSubmissionOutcome {
			return ErrAuditUnavailable
		}
		return nil
	}}
	f, _, proc, metrics := newResourceProcessor(t, nil, nil, sink, audit, nil)
	rec, result := handleResourceRequest(t, f, proc, "k1", "req-1", "peer-a/worker")
	if result.Success || result.Status != http.StatusServiceUnavailable ||
		result.ErrorCode != ErrorCodeUnavailable || result.Reason != "audit_unavailable" {
		t.Fatalf("terminal audit failure result = %+v status=%d", result, rec.Code)
	}
	if len(sink.calls) != 1 || result.NativeMessageID != nativeID {
		t.Fatalf("terminal audit failure lost native acceptance: calls=%d result=%+v", len(sink.calls), result)
	}
	snap := metrics.Snapshot()
	if snap.AuditFailures != 1 || snap.Decisions[AuditDecisionAccepted] != 0 || snap.Decisions[AuditDecisionAuthorized] != 1 {
		t.Fatalf("metrics after terminal audit failure = %+v", snap)
	}
	if result.PendingReservationID == "" || result.QueueReservationID == "" {
		t.Fatalf("terminal failure hid reservation tokens: %+v", result)
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 1 {
		t.Fatalf("accepted row lost its pending reservation: %+v", proc.Admission().Stats())
	}
	if !proc.ReleasePendingReservation(result.PendingReservationID) || !proc.ReleaseQueueReservation(result.QueueReservationID) {
		t.Fatal("releasing reservations from failed terminal audit result failed")
	}
	if proc.Admission().PendingFor("gateway-caller:c1") != 0 || proc.submitter.queue.Stats().GatewayUsed != 0 {
		t.Fatalf("terminal failure leaked reservations: admission=%+v queue=%+v", proc.Admission().Stats(), proc.submitter.queue.Stats())
	}
}

type cancelingSink struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	result SubmissionResult
	calls  int
}

func (s *cancelingSink) Submit(ctx context.Context, _ Submission) (SubmissionResult, error) {
	s.mu.Lock()
	s.calls++
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return s.result, nil
}

type detachCheckingAudit struct {
	stream          *AuditStream
	mu              sync.Mutex
	terminalSeen    bool
	terminalClean   bool
	terminalBounded bool
}

func (a *detachCheckingAudit) Emit(ctx context.Context, event AuditEvent) error {
	if ctx == nil {
		return errors.New("nil audit context")
	}
	if event.Event == AuditEventSubmissionOutcome {
		_, hasDeadline := ctx.Deadline()
		a.mu.Lock()
		a.terminalSeen = true
		a.terminalClean = ctx.Err() == nil
		a.terminalBounded = hasDeadline
		a.mu.Unlock()
	}
	return a.stream.Emit(ctx, event)
}

func TestProcessorTerminalAuditSurvivesClientCancellation(t *testing.T) {
	const nativeID = "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	f := newAuthzFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	audit := &detachCheckingAudit{stream: stream}
	ctx, cancel := context.WithCancel(context.Background())
	sink := &cancelingSink{cancel: cancel, result: SubmissionResult{NativeMessageID: nativeID}}
	queue, err := NewQueueAdmission(8, 25)
	if err != nil {
		t.Fatal(err)
	}
	cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	proc, err := NewProcessorWithOptions(f.cfg, f.auth, cap, audit, ProcessorOptions{
		Metrics: metrics, Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	body := makeSendJSON(t, "req-cancel", "peer-a/worker", "hello", "", "", "")
	rec := httptest.NewRecorder()
	result := proc.Handle(ctx, rec, &AuthenticatedRequest{
		Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
	})
	if !result.Success || result.NativeMessageID != nativeID || rec.Code != http.StatusOK {
		t.Fatalf("cancelled-client result = %+v status=%d", result, rec.Code)
	}
	if ctx.Err() == nil {
		t.Fatal("test sink did not cancel the request context")
	}
	audit.mu.Lock()
	seen, clean, bounded := audit.terminalSeen, audit.terminalClean, audit.terminalBounded
	audit.mu.Unlock()
	if !seen || !clean || !bounded {
		t.Fatalf("terminal audit context seen=%v clean=%v bounded=%v", seen, clean, bounded)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 2 {
		t.Fatalf("durable terminal audit lines = %d (%v), want 2", len(lines), err)
	}
	terminal := decodeStoredAuditEvent(t, lines[1])
	if terminal.Event != AuditEventSubmissionOutcome || terminal.Decision != AuditDecisionAccepted ||
		terminal.NativeMessageID != nativeID {
		t.Fatalf("durable terminal event = %+v", terminal)
	}
	if metrics.Snapshot().AuditFailures != 0 {
		t.Fatalf("terminal audit failed despite detached context: %+v", metrics.Snapshot())
	}
}
