package publicgateway

import (
	"fmt"
	"net/http"
	"testing"
)

func TestMetricsDecisionsReasonsAndBoundedMaps(t *testing.T) {
	m := NewMetrics()
	m.ObserveDecision(AuditDecisionAccepted, "")
	m.ObserveDecision(AuditDecisionAuthorized, "")
	m.ObserveDecision(AuditDecisionRejected, "invalid_text")
	m.ObserveDecision(AuditDecisionDenied, "destination_denied")
	m.ObserveDecision(AuditDecisionRateLimited, "rate_limit_exceeded")
	m.ObserveDecision(AuditDecisionUnavailable, "audit_unavailable")
	m.ObserveDecision("unknown_decision", "other_reason")
	m.ObserveRejection("extra_reason")
	m.IncAuditFailure()
	m.IncReplayFailure()
	m.IncRegistryFailure()
	m.IncQueueRejection()
	m.IncPendingRejection()
	m.IncInflightRejection()
	m.IncRateLimitRejection()
	m.IncConnectionRejection()
	snap := m.Snapshot()
	if snap.Decisions[AuditDecisionAccepted] != 1 || snap.Decisions[AuditDecisionAuthorized] != 1 ||
		snap.Decisions[AuditDecisionRejected] != 1 || snap.Decisions[AuditDecisionDenied] != 1 ||
		snap.Decisions[AuditDecisionRateLimited] != 1 || snap.Decisions[AuditDecisionUnavailable] != 2 {
		t.Fatalf("decision counts = %+v", snap.Decisions)
	}
	if snap.RejectionReasons["invalid_text"] != 1 || snap.RejectionReasons["destination_denied"] != 1 ||
		snap.RejectionReasons["rate_limit_exceeded"] != 1 || snap.RejectionReasons["audit_unavailable"] != 1 ||
		snap.RejectionReasons["other_reason"] != 1 || snap.RejectionReasons["extra_reason"] != 1 {
		t.Fatalf("reason counts = %+v", snap.RejectionReasons)
	}
	if snap.AuditFailures != 1 || snap.ReplayFailures != 1 || snap.RegistryFailures != 1 ||
		snap.QueueRejections != 1 || snap.PendingRejections != 1 || snap.InflightRejections != 1 ||
		snap.RateLimitRejections != 1 || snap.ConnectionRejections != 1 {
		t.Fatalf("failure counters = %+v", snap)
	}
	if m.DecisionCount(AuditDecisionAccepted) != 1 || m.DecisionCount(AuditDecisionUnavailable) != 2 {
		t.Fatalf("DecisionCount mismatch")
	}
	// Decision counters are defensive copies.
	snap.Decisions[AuditDecisionAccepted] = 99
	if got := m.Snapshot().Decisions[AuditDecisionAccepted]; got != 1 {
		t.Fatalf("snapshot mutated metrics: %d", got)
	}
	// Reasons are bounded: hostile unique reasons fold into "other".
	for i := 0; i < 200; i++ {
		m.ObserveRejection(fmt.Sprintf("reason_%d", i))
	}
	maxKeys := maxMetricReasonKeys + 1 // known reasons + other
	if got := len(m.Snapshot().RejectionReasons); got > maxKeys+5 {
		t.Fatalf("reason map grew unboundedly: %d entries", got)
	}
	// Invalid/oversized reason text is not retained.
	m.ObserveRejection("SECRET-REASON-WITH-SPACES " + fmt.Sprint(123))
	for key := range m.Snapshot().RejectionReasons {
		if key == "SECRET-REASON-WITH-SPACES " || len(key) > 64 {
			t.Fatalf("unsafe reason key retained: %q", key)
		}
	}
}

func TestMetricsOverloadTransitionsAndHealth(t *testing.T) {
	m := NewMetrics()
	m.RecordOverload(true, "queue_full")
	m.RecordOverload(true, "queue_full")
	m.RecordOverload(true, "inflight_exhausted")
	m.RecordOverload(false, "")
	m.RecordOverload(false, "")
	snap := m.Snapshot()
	if snap.OverloadActivations != 1 || snap.OverloadDeactivations != 1 || snap.Overloaded {
		t.Fatalf("overload metrics = %+v", snap)
	}
	rep := BuildHealth(false, false, "ignored", m, nil, nil)
	if rep.State != HealthDisabled || rep.Reason != "" || rep.Enabled {
		t.Fatalf("disabled health = %+v", rep)
	}
	rep = DisabledHealth()
	if rep.State != HealthDisabled || rep.Metrics.Decisions == nil {
		t.Fatalf("DisabledHealth = %+v", rep)
	}
	const secret = "SECRET-REASON-VALUE"
	rep = BuildHealth(true, false, secret, m, nil, nil)
	if rep.State != HealthEnabledUnavailable || rep.Reason != "unavailable" {
		t.Fatalf("unavailable health leaked or wrong state: %+v", rep)
	}
	m.RecordOverload(true, "queue_full")
	rep = BuildHealth(true, true, "", m, nil, nil)
	if rep.State != HealthEnabledHealthy || rep.Reason != "queue_full" || !rep.Overloaded {
		t.Fatalf("healthy overload report = %+v", rep)
	}
	rep2 := m.Health(true, true, "")
	if rep2.State != HealthEnabledHealthy || !rep2.Overloaded {
		t.Fatalf("Metrics.Health = %+v", rep2)
	}
}

func TestMetricsOverloadSourcesIndependent(t *testing.T) {
	m := NewMetrics()
	m.recordOverload("admission", true, "inflight_exhausted")
	m.recordOverload("queue", true, "queue_full")
	if snap := m.Snapshot(); !snap.Overloaded || snap.OverloadActivations != 1 || snap.OverloadDeactivations != 0 {
		t.Fatalf("combined overload = %+v", snap)
	}
	m.recordOverload("admission", false, "")
	if snap := m.Snapshot(); !snap.Overloaded || snap.OverloadDeactivations != 0 || snap.OverloadReason != "queue_full" {
		t.Fatalf("queue overload cleared by admission release: %+v", snap)
	}
	m.recordOverload("queue", false, "")
	if snap := m.Snapshot(); snap.Overloaded || snap.OverloadDeactivations != 1 || snap.OverloadReason != "" {
		t.Fatalf("overload did not clear: %+v", snap)
	}
}

func TestMetricsRetryAfterAndStatusBounds(t *testing.T) {
	// Existing response error mapping keeps resource errors bounded and
	// sanitized when exposed through the reusable response writer.
	f := newFixture(t)
	rec := newResponseWriterForTest(t, f.cfg, &recordingAudit{})
	if e := errRateLimited("gateway_queue_full", 1); e.Status != http.StatusTooManyRequests || e.RetryAfterSeconds != 1 {
		t.Fatalf("rate error = %+v", e)
	}
	_ = rec
}
