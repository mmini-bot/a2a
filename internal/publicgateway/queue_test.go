package publicgateway

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestQueueAdmissionValidation(t *testing.T) {
	for _, tc := range []struct{ total, share int }{
		{0, 25}, {-1, 25}, {MaxQueueCapacity + 1, 25},
		{100, 0}, {100, -1}, {100, MaxQueueSharePercent + 1},
	} {
		if q, err := NewQueueAdmission(tc.total, tc.share); err == nil || q != nil {
			t.Fatalf("accepted queue admission total=%d share=%d", tc.total, tc.share)
		}
	}
	f := newFixture(t)
	if q, err := NewQueueAdmissionForConfig(f.cfg, 100); err != nil || q == nil {
		t.Fatalf("valid queue admission refused: %v", err)
	}
	var disabled = f.cfg
	disabled.Enabled = false
	if _, err := NewQueueAdmissionForConfig(disabled, 100); err == nil {
		t.Fatal("disabled config built queue admission")
	}
}

func TestQueueShareReservesDirectCapacity(t *testing.T) {
	q, err := NewQueueAdmission(10, 25) // gateway share = floor(10*25/100) = 2
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	hook := &recordingAudit{}
	f := newFixture(t)
	q.SetObservability(metrics, hook, func() time.Time { return f.now })
	total, cap := q.Capacity()
	if total != 10 || cap != 2 {
		t.Fatalf("capacity = %d/%d", total, cap)
	}
	var gateway []*QueueReservation
	for i := 0; i < 2; i++ {
		r, ok := q.ReserveGateway()
		if !ok {
			t.Fatalf("gateway reservation %d refused inside its share", i+1)
		}
		gateway = append(gateway, r)
	}
	if r, ok := q.ReserveGateway(); ok || r != nil {
		t.Fatal("gateway exceeded its queue share")
	}
	stats := q.Stats()
	if stats.GatewayUsed != 2 || stats.GatewayCap != 2 || stats.DirectUsed != 0 || stats.Available != 8 ||
		!stats.Overloaded || stats.OverloadReason != "queue_full" {
		t.Fatalf("stats after gateway saturation = %+v", stats)
	}
	if snap := metrics.Snapshot(); snap.QueueRejections != 1 || snap.OverloadActivations != 1 {
		t.Fatalf("queue metrics = %+v", snap)
	}
	// Direct sends retain the full reserved capacity even with the gateway
	// share saturated, and are never blocked by gateway work.
	var direct []*QueueReservation
	for i := 0; i < 8; i++ {
		r, ok := q.ReserveDirect()
		if !ok {
			t.Fatalf("direct reservation %d was blocked by gateway load", i+1)
		}
		direct = append(direct, r)
	}
	if r, ok := q.ReserveDirect(); ok || r != nil {
		t.Fatal("direct reservations exceeded total capacity")
	}
	if stats := q.Stats(); stats.DirectUsed != 8 || stats.GatewayUsed != 2 || stats.Available != 0 {
		t.Fatalf("stats at total capacity = %+v", stats)
	}
	// Direct traffic itself can fill the whole queue; gateway stays capped.
	for _, r := range gateway {
		r.Release()
		r.Release() // idempotent
	}
	if stats := q.Stats(); stats.GatewayUsed != 0 || stats.DirectUsed != 8 || stats.Overloaded || stats.OverloadReason != "" {
		t.Fatalf("stats after gateway release = %+v", stats)
	}
	if !q.ReleaseToken(direct[0].Token()) || q.ReleaseToken(direct[0].Token()) {
		t.Fatal("token release not exact/idempotent")
	}
	direct = direct[1:]
	// Gateway can use its share again while direct holds its reserve.
	g1, ok := q.ReserveGateway()
	if !ok {
		t.Fatal("gateway share unavailable after release")
	}
	defer g1.Release()
	for _, r := range direct {
		r.Release()
	}
	if stats := q.Stats(); stats.GatewayUsed != 1 || stats.DirectUsed != 0 {
		t.Fatalf("final queue stats = %+v", stats)
	}
	events := hook.snapshot()
	var activated, deactivated int
	for _, ev := range events {
		switch ev.Event {
		case AuditEventOverloadActivated:
			activated++
			if ev.Reason != "queue_full" || ev.Decision != AuditDecisionRateLimited {
				t.Fatalf("queue activation event = %+v", ev)
			}
		case AuditEventOverloadDeactivated:
			deactivated++
		}
	}
	if activated != 1 || deactivated != 1 {
		t.Fatalf("queue overload events = %+v", events)
	}
	if snap := metrics.Snapshot(); snap.OverloadDeactivations != 1 {
		t.Fatalf("deactivation metric = %+v", snap)
	}
}

func TestQueueReservationConcurrentBounds(t *testing.T) {
	q, err := NewQueueAdmission(100, 20)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []*QueueReservation
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var r *QueueReservation
			var ok bool
			if i%3 == 0 {
				r, ok = q.ReserveGateway()
			} else {
				r, ok = q.ReserveDirect()
			}
			if !ok {
				return
			}
			stats := q.Stats()
			if stats.GatewayUsed > stats.GatewayCap || stats.GatewayUsed+stats.DirectUsed > stats.Total {
				t.Errorf("queue bounds exceeded: %+v", stats)
			}
			mu.Lock()
			held = append(held, r)
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	stats := q.Stats()
	if stats.GatewayUsed > stats.GatewayCap || stats.GatewayUsed+stats.DirectUsed > stats.Total {
		t.Fatalf("final concurrent bounds violated: %+v", stats)
	}
	for _, r := range held {
		r.Release()
	}
	if stats := q.Stats(); stats.GatewayUsed != 0 || stats.DirectUsed != 0 || stats.Available != stats.Total {
		t.Fatalf("queue leaked reservations: %+v", stats)
	}
}

func TestSubmissionCapabilityRejectsWhenQueueShareFull(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := NewQueueAdmission(2, 50) // gateway share = 1
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
	cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	cap.SetObservability(metrics, nil, func() time.Time { return f.now })
	decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
		f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	result, apiErr := cap.Submit(context.Background(), decision)
	if apiErr != nil || result.NativeMessageID == "" || result.QueueReservationID == "" {
		t.Fatalf("first submission = %+v, %v", result, apiErr)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 1 || stats.GatewayCap != 1 {
		t.Fatalf("queue stats after submit = %+v", stats)
	}
	if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil ||
		apiErr.Status != 429 || apiErr.Code != ErrorCodeRateLimited || apiErr.Reason != "gateway_queue_full" ||
		apiErr.RetryAfterSeconds != 1 {
		t.Fatalf("second submission past queue share = %+v", apiErr)
	}
	if len(sink.calls) != 1 {
		t.Fatalf("sink called %d times with full queue share", len(sink.calls))
	}
	if snap := metrics.Snapshot(); snap.QueueRejections != 1 {
		t.Fatalf("queue rejection metric = %+v", snap)
	}
	if !cap.ReleaseQueueReservation(result.QueueReservationID) {
		t.Fatal("queue reservation token not released")
	}
	if cap.ReleaseQueueReservation(result.QueueReservationID) {
		t.Fatal("queue reservation released twice")
	}
	third, apiErr := cap.Submit(context.Background(), decision)
	if apiErr != nil || third.NativeMessageID == "" || len(sink.calls) != 2 {
		t.Fatalf("submission after queue release = %+v, %v calls=%d", third, apiErr, len(sink.calls))
	}
	cap.ReleaseQueueReservation(third.QueueReservationID)
}

func TestSubmissionFailureReleasesQueueReservation(t *testing.T) {
	f := newAuthzFixture(t)
	gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := NewQueueAdmission(2, 50)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"},
		err: ErrSubmissionUnavailable}
	cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello",
		f.now.Add(30*time.Second).Format(timestampLayout), "", ""))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	if _, apiErr := cap.Submit(context.Background(), decision); apiErr == nil || apiErr.Status != 503 {
		t.Fatalf("failing sink submission = %+v", apiErr)
	}
	if stats := queue.Stats(); stats.GatewayUsed != 0 {
		t.Fatalf("failed submission leaked queue slot: %+v", stats)
	}
	sink.err = nil
	if result, apiErr := cap.Submit(context.Background(), decision); apiErr != nil || result.QueueReservationID == "" {
		t.Fatalf("submission after failed sink = %+v, %v", result, apiErr)
	}
}
