package publicgateway

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func auditRotationEvent(i int) AuditEvent {
	return AuditEvent{
		Event: AuditEventRequestDecision, GatewayID: "gateway-a",
		GatewayRequestID: "gw-rotate-" + formatUint(uint64(i)), Decision: AuditDecisionRejected,
		Outcome: "refused", ErrorCode: ErrorCodeForbidden, Reason: "destination_denied",
		CallerAuthenticated: true, CallerPrincipal: "gateway-caller:c1", CallerKeyID: "k1",
		SourceAddress: "127.0.0.1", Method: http.MethodPost, Route: GatewayRPCPath,
		Operation: GatewayOperationSend, DestinationNode: "peer-a", DestinationAgent: "worker",
		Kind: GatewayMessageKind, ContentType: GatewayTextContentType, PayloadBytes: 5,
		RegistryRevision: 1, Rule: "allowlist",
	}
}

func emitRotationEvents(t *testing.T, stream *AuditStream, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := stream.Emit(context.Background(), auditRotationEvent(i)); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
}

func rotatedClosedStream(t *testing.T) (*fixture, []string) {
	t.Helper()
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.ConfigureRetention(512, time.Hour, 3); err != nil {
		t.Fatal(err)
	}
	emitRotationEvents(t, stream, 8)
	archives, err := stream.ArchiveNames()
	if err != nil || len(archives) == 0 {
		t.Fatalf("archives = %v (%v)", archives, err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	return f, archives
}

func archivePathForBase(t *testing.T, f *fixture, base string) string {
	t.Helper()
	for _, ext := range []string{".jsonl.gz", ".jsonl"} {
		p := filepath.Join(f.dir, "log", base+ext)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatalf("archive %s not found", base)
	return ""
}

func TestAuditStreamTamperAndTruncationFailClosed(t *testing.T) {
	reopen := func(f *fixture) (*AuditStream, error) {
		return NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	}
	t.Run("truncated current tail", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		emitRotationEvents(t, stream, 3)
		raw, err := os.ReadFile(stream.StreamPath())
		if err != nil {
			t.Fatal(err)
		}
		parts := bytes.Split(raw, []byte{'\n'})
		if len(parts) < 3 {
			t.Fatalf("short stream %q", raw)
		}
		if err := os.WriteFile(stream.StreamPath(), append(append([]byte(nil), parts[0]...), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened a stream truncated below the anchor head")
		}
	})
	t.Run("truncated to empty", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		emitRotationEvents(t, stream, 2)
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(stream.StreamPath(), 0); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened an empty current file with history")
		}
	})
	t.Run("deleted current file", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		emitRotationEvents(t, stream, 2)
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(stream.StreamPath()); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened a missing current file with history")
		}
	})
	t.Run("deleted anchor", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		emitRotationEvents(t, stream, 2)
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(f.dir, auditAnchorName)); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened with the anchor removed while stream files remain")
		}
	})
	t.Run("tampered anchor", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		emitRotationEvents(t, stream, 2)
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(f.dir, auditAnchorName)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-1] ^= 1
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened with a tampered anchor")
		}
	})
	t.Run("deleted archive", func(t *testing.T) {
		f, archives := rotatedClosedStream(t)
		if err := os.Remove(archivePathForBase(t, f, archives[0])); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened with a retained archive deleted")
		}
	})
	t.Run("tampered archive", func(t *testing.T) {
		f, archives := rotatedClosedStream(t)
		path := archivePathForBase(t, f, archives[0])
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) < 4 {
			t.Fatalf("archive too small: %d", len(raw))
		}
		if err := os.WriteFile(path, raw[:len(raw)/2], 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened with a truncated archive")
		}
	})
	t.Run("permissive archive", func(t *testing.T) {
		f, archives := rotatedClosedStream(t)
		path := archivePathForBase(t, f, archives[0])
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
		if s, err := reopen(f); err == nil || s != nil {
			t.Fatal("reopened with a permissive archive")
		}
	})
}

func TestAuditStreamArchiveTamperBeforeRotationFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.ConfigureRetention(512, time.Hour, 3); err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	stream.SetMetrics(metrics)
	for i := 0; i < 12; i++ {
		if err := stream.Emit(context.Background(), auditRotationEvent(i)); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
		if names, err := stream.ArchiveNames(); err == nil && len(names) > 0 {
			break
		}
	}
	archives, err := stream.ArchiveNames()
	if err != nil || len(archives) == 0 {
		t.Fatalf("archives = %v (%v)", archives, err)
	}
	path := archivePathForBase(t, f, archives[0])
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var emitErr error
	for i := 20; i < 40; i++ {
		if emitErr = stream.Emit(context.Background(), auditRotationEvent(i)); emitErr != nil {
			break
		}
	}
	if !errors.Is(emitErr, ErrAuditUnavailable) {
		t.Fatalf("emit after archive deletion = %v, want audit unavailable on rotation", emitErr)
	}
	if stream.Healthy() {
		t.Fatal("stream still healthy after tampered rotation")
	}
	if !errors.Is(streamArchivesError(stream), ErrAuditUnavailable) {
		t.Fatal("archive diagnostics did not report unavailable")
	}
	if metrics.Snapshot().AuditFailures == 0 {
		t.Fatal("tampered rotation did not increment audit failure metric")
	}
	if st := stream.Status(); st.Healthy || st.Broken != true || st.Reason == "" {
		t.Fatalf("tampered stream status = %+v", st)
	}
}

func streamArchivesError(s *AuditStream) error {
	_, err := s.ArchiveNames()
	return err
}

func TestAuditStreamArchiveNamesDoNotOverwriteAcrossReopen(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	clock := f.now
	open := func() *AuditStream {
		s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return clock })
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if err := s.ConfigureRetention(512, time.Hour, 100); err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := open()
	emitRotationEvents(t, first, 8)
	namesBefore, err := first.ArchiveNames()
	if err != nil || len(namesBefore) == 0 {
		t.Fatalf("first archives = %v (%v)", namesBefore, err)
	}
	for _, base := range namesBefore {
		if _, err := os.Stat(archivePathForBase(t, f, base)); err != nil {
			t.Fatal(err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := open()
	defer second.Close()
	emitRotationEvents(t, second, 8)
	namesAfter, err := second.ArchiveNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(namesAfter) <= len(namesBefore) {
		t.Fatalf("archives did not grow after reopen: before=%v after=%v", namesBefore, namesAfter)
	}
	seen := map[string]bool{}
	for _, base := range namesAfter {
		if seen[base] {
			t.Fatalf("duplicate archive base %q", base)
		}
		seen[base] = true
	}
	for _, base := range namesBefore {
		if !seen[base] {
			t.Fatalf("reopen rotation overwrote or dropped archive %q: %v", base, namesAfter)
		}
	}
}

func TestAuditStreamRotationDoesNotOverwriteExistingArchive(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.ConfigureRetention(512, time.Hour, 5); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := stream.Emit(context.Background(), auditRotationEvent(i)); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
		if names, err := stream.ArchiveNames(); err == nil && len(names) > 0 {
			break
		}
	}
	stream.mu.Lock()
	nextGen := stream.anchor.archiveGeneration + 1
	stream.mu.Unlock()
	stamp := f.now.UTC().Format("20060102T150405.000000000Z")
	base := f.cfg.Audit.EventStream + "-" + stamp + "-" + padArchiveSeq(nextGen)
	collision := filepath.Join(f.dir, "log", base+".jsonl.gz")
	sentinel := []byte("pre-existing archive content must not be overwritten")
	if err := os.WriteFile(collision, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	var emitErr error
	for i := 20; i < 40; i++ {
		if emitErr = stream.Emit(context.Background(), auditRotationEvent(i)); emitErr != nil {
			break
		}
	}
	if !errors.Is(emitErr, ErrAuditUnavailable) {
		t.Fatalf("emit with colliding archive name = %v, want unavailable", emitErr)
	}
	got, err := os.ReadFile(collision)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("rotation overwrote a pre-existing archive: %q", got)
	}
	if stream.Healthy() {
		t.Fatal("stream reported healthy after archive name collision")
	}
}

func TestAuthFailureLogFloodIsAggregatedAndBounded(t *testing.T) {
	f := newAuthFixture(t)
	requireReplay(t)
	base := f.now
	f.now = base
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return base })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	a := f.auth()
	metrics := NewMetrics()
	a.SetMetrics(metrics)
	a.SetAuditHook(stream)
	now := base
	admission, err := NewAdmissionControllerWithOptions(f.cfg, AdmissionOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	const requests = 400
	start := time.Now()
	for i := 0; i < requests; i++ {
		now = base.Add(time.Duration(i) * time.Millisecond)
		f.now = now
		r := f.request("{}")
		if _, err := a.AuthenticateWithAdmission(r, admission); err == nil {
			t.Fatalf("request %d unexpectedly authenticated", i)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("failure flood request path took %s; audit writes were not decoupled", elapsed)
	}
	if err := a.FlushAudit(context.Background()); err != nil {
		t.Fatalf("flush aggregated audit: %v", err)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || len(lines) >= requests/10 {
		t.Fatalf("durable audit lines = %d for %d failures; expected bounded aggregation", len(lines), requests)
	}
	var total uint64
	var minFirst, maxLast time.Time
	for _, line := range lines {
		ev := decodeStoredAuditEvent(t, line)
		if ev.Event != AuditEventRequestDecision {
			t.Fatalf("unexpected aggregated event = %+v", ev)
		}
		if ev.Decision == AuditDecisionAccepted || ev.Decision == AuditDecisionAuthorized {
			t.Fatalf("failure flood emitted acceptance decision = %+v", ev)
		}
		if ev.Count == 0 || ev.FirstEventTime == "" || ev.LastEventTime == "" {
			t.Fatalf("aggregate lost count or first/last times: %+v", ev)
		}
		first, ok := timestamp(ev.FirstEventTime)
		if !ok {
			t.Fatalf("invalid first event time: %+v", ev)
		}
		last, ok := timestamp(ev.LastEventTime)
		if !ok || last.Before(first) {
			t.Fatalf("invalid last event time: %+v", ev)
		}
		total += ev.Count
		if minFirst.IsZero() || first.Before(minFirst) {
			minFirst = first
		}
		if last.After(maxLast) {
			maxLast = last
		}
	}
	if total != requests {
		t.Fatalf("aggregated counts total = %d, want %d", total, requests)
	}
	if !minFirst.Equal(base) || !maxLast.After(minFirst) {
		t.Fatalf("aggregate first/last window = %s..%s, want first %s", minFirst, maxLast, base)
	}
	if metrics.Snapshot().AuditFailures != 0 {
		t.Fatalf("healthy stream reported audit failures: %+v", metrics.Snapshot())
	}
}

type blockingAuditHook struct {
	entered chan struct{}
	release chan struct{}
	ignore  bool
}

func (h *blockingAuditHook) Emit(ctx context.Context, _ AuditEvent) error {
	if h.entered != nil {
		select {
		case h.entered <- struct{}{}:
		default:
		}
	}
	if h.ignore {
		<-h.release
		return nil
	}
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ErrAuditUnavailable
	}
}

func TestAuthFailureRequestPathDoesNotBlockOnAuditHook(t *testing.T) {
	f := newAuthFixture(t)
	requireReplay(t)
	a := f.auth()
	hook := &blockingAuditHook{entered: make(chan struct{}, 1), release: make(chan struct{})}
	a.SetAuditHook(hook)
	start := time.Now()
	for i := 0; i < 50; i++ {
		if _, err := a.Authenticate(f.request("{}")); err == nil {
			t.Fatal("malformed request authenticated")
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("auth failure path blocked on audit hook for %s", elapsed)
	}
	close(hook.release)
}

func TestOverloadAuditDoesNotBlockAdmissionOrQueue(t *testing.T) {
	t.Run("queue", func(t *testing.T) {
		q, err := NewQueueAdmission(2, 50)
		if err != nil {
			t.Fatal(err)
		}
		metrics := NewMetrics()
		hook := &blockingAuditHook{release: make(chan struct{}), ignore: true}
		q.SetObservability(metrics, hook, time.Now)
		first, ok := q.ReserveGateway()
		if !ok {
			t.Fatal("first gateway reservation refused")
		}
		start := time.Now()
		if r, ok := q.ReserveGateway(); ok || r != nil {
			t.Fatal("second gateway reservation succeeded past share")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("queue overload audit blocked for %s", elapsed)
		}
		if metrics.Snapshot().AuditFailures == 0 {
			t.Fatal("timed-out overload audit was not counted")
		}
		close(hook.release)
		first.Release()
	})
	t.Run("admission", func(t *testing.T) {
		f := newFixture(t)
		f.cfg.Limits.MaxInflightGlobal = 1
		f.cfg.Limits.MaxInflightPerCaller = 1
		metrics := NewMetrics()
		hook := &blockingAuditHook{release: make(chan struct{}), ignore: true}
		admission, err := NewAdmissionControllerWithOptions(f.cfg, AdmissionOptions{
			Metrics: metrics, Audit: hook, Now: func() time.Time { return f.now },
		})
		if err != nil {
			t.Fatal(err)
		}
		limits := CallerLimits{RatePerMinute: 60, Burst: 10, MaxInflight: 1, MaxTextBytes: 64, MaxPending: 2, MaxDeadlineSeconds: 60}
		firstCaller := Caller{Principal: "gateway-caller:c1", GatewayAgent: "gateway", KeyID: "k1", Revision: 1, Limits: limits}
		secondCaller := Caller{Principal: "gateway-caller:c2", GatewayAgent: "gateway", KeyID: "k2", Revision: 1, Limits: limits}
		lease, apiErr := admission.Acquire(firstCaller)
		if apiErr != nil || lease == nil {
			t.Fatalf("first acquire = %+v", apiErr)
		}
		start := time.Now()
		if _, apiErr := admission.Acquire(secondCaller); apiErr == nil || apiErr.Code != ErrorCodeRateLimited {
			t.Fatalf("second acquire = %+v", apiErr)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("admission overload audit blocked for %s", elapsed)
		}
		if metrics.Snapshot().AuditFailures == 0 {
			t.Fatal("timed-out admission overload audit was not counted")
		}
		close(hook.release)
		lease.Release()
	})
}

func TestAuditStreamEmitLockRespectsDeadlineAndCancellation(t *testing.T) {
	f := newFixture(t)
	stream := openStreamForTest(t, f)
	emitRotationEvents(t, stream, 1)
	stream.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	start := time.Now()
	err := stream.Emit(ctx, auditRotationEvent(2))
	cancel()
	stream.mu.Unlock()
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("deadline-while-locked emit = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("deadline-while-locked emit blocked for %s", elapsed)
	}
	if !stream.Healthy() {
		t.Fatal("cancelled lock wait marked stream unhealthy")
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 1 {
		t.Fatalf("lines after cancelled lock wait = %d (%v), want 1", len(lines), err)
	}

	stream.mu.Lock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel2()
	}()
	start = time.Now()
	err = stream.Emit(ctx2, auditRotationEvent(3))
	cancel2()
	stream.mu.Unlock()
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("cancelled lock wait emit = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancelled lock wait blocked for %s", elapsed)
	}
	if err := stream.Emit(context.Background(), auditRotationEvent(4)); err != nil {
		t.Fatalf("emit after lock release: %v", err)
	}
	lines, err = readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 2 {
		t.Fatalf("lines after recovery = %d (%v), want 2", len(lines), err)
	}
}

func TestAuditStreamCloseLockWaitBounded(t *testing.T) {
	f := newFixture(t)
	stream := openStreamForTest(t, f)
	emitRotationEvents(t, stream, 1)
	stream.mu.Lock()
	start := time.Now()
	err := stream.Close()
	elapsed := time.Since(start)
	stream.mu.Unlock()
	if !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("close while locked = %v, want audit unavailable", err)
	}
	if elapsed > time.Second {
		t.Fatalf("close while locked blocked for %s", elapsed)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("close after lock release: %v", err)
	}
}

func TestAuthenticatorCloseLockWaitBounded(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	a.life.Lock()
	start := time.Now()
	err := a.Close()
	elapsed := time.Since(start)
	a.life.Unlock()
	if !errors.Is(err, errLifecycleCloseTimeout) {
		t.Fatalf("authenticator close while locked = %v, want timeout", err)
	}
	if elapsed > time.Second {
		t.Fatalf("authenticator close while locked blocked for %s", elapsed)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("authenticator close after lock release: %v", err)
	}
}

func TestProcessorAuditLockWaitHonorsRequestDeadline(t *testing.T) {
	f := newAuthzFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	queue, err := NewQueueAdmission(8, 25)
	if err != nil {
		t.Fatal(err)
	}
	cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	proc, err := NewProcessor(f.cfg, f.auth, cap, stream)
	if err != nil {
		t.Fatal(err)
	}
	stream.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	rec := httptest.NewRecorder()
	body := "{}"
	start := time.Now()
	result := proc.Handle(ctx, rec, &AuthenticatedRequest{
		Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body),
	})
	cancel()
	stream.mu.Unlock()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("processor audit lock wait blocked for %s", elapsed)
	}
	if result.Success || len(sink.calls) != 0 {
		t.Fatalf("invalid request result = %+v calls=%d", result, len(sink.calls))
	}
	if !stream.Healthy() {
		t.Fatal("request deadline marked audit stream unhealthy")
	}
}
