package publicgateway

import (
	"sync"
	"sync/atomic"
)

// Gateway health states reported by the reusable observability helpers. The
// final listener exposes them through local diagnostics; this package opens no
// listener of its own.
const (
	HealthDisabled           = "disabled"
	HealthEnabledHealthy     = "enabled_healthy"
	HealthEnabledUnavailable = "enabled_unavailable"
)

// Metrics is the bounded, race-safe counter set shared by the gateway
// admission, submission, processor and audit building blocks. Decision and
// rejection-reason maps are bounded: an unexpected or oversized reason is
// folded into the fixed "other" bucket so hostile input cannot grow memory.
type Metrics struct {
	decisions             atomic.Uint64
	accepted              atomic.Uint64
	authorized            atomic.Uint64
	denied                atomic.Uint64
	rejected              atomic.Uint64
	rateLimited           atomic.Uint64
	unavailable           atomic.Uint64
	auditFailures         atomic.Uint64
	replayFailures        atomic.Uint64
	registryFailures      atomic.Uint64
	queueRejections       atomic.Uint64
	pendingRejections     atomic.Uint64
	inflightRejections    atomic.Uint64
	rateRejections        atomic.Uint64
	connectionRejections  atomic.Uint64
	overloadActivations   atomic.Uint64
	overloadDeactivations atomic.Uint64

	mu              sync.Mutex
	decisionCounts  map[string]uint64
	reasonCounts    map[string]uint64
	overloadReason  string
	overloadSources map[string]string
}

// MetricsSnapshot is an immutable copy of the counters safe to serialize in
// local diagnostics. It contains no payload, credential or caller text.
type MetricsSnapshot struct {
	Decisions             map[string]uint64 `json:"decisions"`
	DecisionsTotal        uint64            `json:"decisions_total"`
	RejectionReasons      map[string]uint64 `json:"rejection_reasons"`
	AuditFailures         uint64            `json:"audit_failures"`
	ReplayFailures        uint64            `json:"replay_failures"`
	RegistryFailures      uint64            `json:"registry_failures"`
	QueueRejections       uint64            `json:"queue_rejections"`
	PendingRejections     uint64            `json:"pending_rejections"`
	InflightRejections    uint64            `json:"inflight_rejections"`
	RateLimitRejections   uint64            `json:"rate_limit_rejections"`
	ConnectionRejections  uint64            `json:"connection_rejections"`
	OverloadActivations   uint64            `json:"overload_activations"`
	OverloadDeactivations uint64            `json:"overload_deactivations"`
	Overloaded            bool              `json:"overloaded"`
	OverloadReason        string            `json:"overload_reason,omitempty"`
}

// NewMetrics returns a zeroed metrics set.
func NewMetrics() *Metrics {
	return &Metrics{
		decisionCounts:  map[string]uint64{},
		reasonCounts:    map[string]uint64{},
		overloadSources: map[string]string{},
	}
}

func (m *Metrics) ensureLocked() {
	if m.decisionCounts == nil {
		m.decisionCounts = map[string]uint64{}
	}
	if m.reasonCounts == nil {
		m.reasonCounts = map[string]uint64{}
	}
	if m.overloadSources == nil {
		m.overloadSources = map[string]string{}
	}
}

func safeMetricKey(s string) string {
	if s == "" || len(s) > 64 || !validAuditCode(s) {
		return "other"
	}
	return s
}

const maxMetricReasonKeys = 64

// ObserveDecision records one terminal or phase decision and, for non-success
// decisions, the bounded rejection reason.
func (m *Metrics) ObserveDecision(decision, reason string) {
	if m == nil {
		return
	}
	if !validAuditDecision(decision) {
		decision = AuditDecisionUnavailable
	}
	m.decisions.Add(1)
	m.mu.Lock()
	m.ensureLocked()
	m.decisionCounts[decision]++
	m.mu.Unlock()
	switch decision {
	case AuditDecisionAccepted:
		m.accepted.Add(1)
	case AuditDecisionAuthorized:
		m.authorized.Add(1)
	case AuditDecisionDenied:
		m.denied.Add(1)
	case AuditDecisionRejected:
		m.rejected.Add(1)
	case AuditDecisionRateLimited:
		m.rateLimited.Add(1)
	case AuditDecisionUnavailable:
		m.unavailable.Add(1)
	}
	if decision == AuditDecisionAccepted || decision == AuditDecisionAuthorized {
		return
	}
	m.recordReason(reason)
}

func (m *Metrics) recordReason(reason string) {
	if m == nil || reason == "" {
		return
	}
	key := safeMetricKey(reason)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLocked()
	if _, ok := m.reasonCounts[key]; !ok && len(m.reasonCounts) >= maxMetricReasonKeys {
		key = "other"
	}
	m.reasonCounts[key]++
}

// ObserveRejection records a rejection reason without a decision increment.
func (m *Metrics) ObserveRejection(reason string) {
	if m == nil || reason == "" {
		return
	}
	m.recordReason(reason)
}

func (m *Metrics) IncAuditFailure() {
	if m != nil {
		m.auditFailures.Add(1)
	}
}

func (m *Metrics) IncReplayFailure() {
	if m != nil {
		m.replayFailures.Add(1)
	}
}

func (m *Metrics) IncRegistryFailure() {
	if m != nil {
		m.registryFailures.Add(1)
	}
}

func (m *Metrics) IncQueueRejection() {
	if m != nil {
		m.queueRejections.Add(1)
	}
}

func (m *Metrics) IncPendingRejection() {
	if m != nil {
		m.pendingRejections.Add(1)
	}
}

func (m *Metrics) IncInflightRejection() {
	if m != nil {
		m.inflightRejections.Add(1)
	}
}

func (m *Metrics) IncRateLimitRejection() {
	if m != nil {
		m.rateRejections.Add(1)
	}
}

func (m *Metrics) IncConnectionRejection() {
	if m != nil {
		m.connectionRejections.Add(1)
	}
}

// RecordOverload records an overload state transition for the default source.
// Reasons are bounded safe codes and never contain caller text.
func (m *Metrics) RecordOverload(active bool, reason string) {
	m.recordOverload("default", active, reason)
}

// recordOverload tracks each component's overload state separately so an
// admission deactivation cannot clear a still-active queue overload (or the
// reverse). Activation/deactivation counters count transitions of the overall
// gateway overload state.
func (m *Metrics) recordOverload(source string, active bool, reason string) {
	if m == nil {
		return
	}
	if source == "" {
		source = "default"
	}
	if reason == "" {
		reason = "overloaded"
	}
	reason = safeMetricKey(reason)
	m.mu.Lock()
	m.ensureLocked()
	was := len(m.overloadSources) > 0
	if active {
		m.overloadSources[source] = reason
	} else {
		delete(m.overloadSources, source)
	}
	now := len(m.overloadSources) > 0
	switch {
	case !was && now:
		m.overloadActivations.Add(1)
		m.overloadReason = reason
	case was && !now:
		m.overloadDeactivations.Add(1)
		m.overloadReason = ""
	case now:
		if reason != "other" {
			m.overloadReason = reason
		}
	}
	m.mu.Unlock()
}

// Snapshot returns a defensive copy of the current counters.
func (m *Metrics) Snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{Decisions: map[string]uint64{}, RejectionReasons: map[string]uint64{}}
	}
	out := MetricsSnapshot{
		Decisions:             map[string]uint64{},
		DecisionsTotal:        m.decisions.Load(),
		RejectionReasons:      map[string]uint64{},
		AuditFailures:         m.auditFailures.Load(),
		ReplayFailures:        m.replayFailures.Load(),
		RegistryFailures:      m.registryFailures.Load(),
		QueueRejections:       m.queueRejections.Load(),
		PendingRejections:     m.pendingRejections.Load(),
		InflightRejections:    m.inflightRejections.Load(),
		RateLimitRejections:   m.rateRejections.Load(),
		ConnectionRejections:  m.connectionRejections.Load(),
		OverloadActivations:   m.overloadActivations.Load(),
		OverloadDeactivations: m.overloadDeactivations.Load(),
	}
	m.mu.Lock()
	m.ensureLocked()
	for k, v := range m.decisionCounts {
		out.Decisions[k] = v
	}
	for k, v := range m.reasonCounts {
		out.RejectionReasons[k] = v
	}
	out.Overloaded = len(m.overloadSources) > 0
	if out.Overloaded {
		out.OverloadReason = m.overloadReason
		for _, reason := range m.overloadSources {
			if reason != "" && reason != "other" {
				out.OverloadReason = reason
				break
			}
		}
	}
	m.mu.Unlock()
	return out
}

// DecisionCount returns the number of recorded decisions with that name.
func (m *Metrics) DecisionCount(decision string) uint64 {
	if m == nil {
		return 0
	}
	// The atomic counters are authoritative even if a caller asks for a
	// decision observed before a map was initialized.
	switch decision {
	case AuditDecisionAccepted:
		return m.accepted.Load()
	case AuditDecisionAuthorized:
		return m.authorized.Load()
	case AuditDecisionDenied:
		return m.denied.Load()
	case AuditDecisionRejected:
		return m.rejected.Load()
	case AuditDecisionRateLimited:
		return m.rateLimited.Load()
	case AuditDecisionUnavailable:
		return m.unavailable.Load()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.decisionCounts[decision]
}

// HealthReport combines counters with admission and queue gauges. It is safe
// to expose through local health diagnostics without opening a listener.
type HealthReport struct {
	State      string             `json:"state"`
	Reason     string             `json:"reason,omitempty"`
	Enabled    bool               `json:"enabled"`
	Available  bool               `json:"available"`
	Overloaded bool               `json:"overloaded"`
	Metrics    MetricsSnapshot    `json:"metrics"`
	Admission  AdmissionStats     `json:"admission"`
	Queue      QueueStats         `json:"queue"`
	Audit      *AuditStreamStatus `json:"audit,omitempty"`
}

// BuildHealth composes the reusable health report. A disabled gateway reports
// HealthDisabled with no counters noise; an enabled gateway that is unavailable
// reports a safe reason code.
func BuildHealth(enabled, available bool, reason string, metrics *Metrics, admission *AdmissionController, queue *QueueAdmission) HealthReport {
	rep := HealthReport{
		Enabled:   enabled,
		Available: available,
		Metrics:   metrics.Snapshot(),
	}
	if admission != nil {
		rep.Admission = admission.Stats()
	}
	if queue != nil {
		rep.Queue = queue.Stats()
	}
	rep.Overloaded = rep.Metrics.Overloaded || rep.Admission.Overloaded || rep.Queue.Overloaded
	if !enabled {
		rep.State = HealthDisabled
		rep.Reason = ""
		return rep
	}
	if !available {
		rep.State = HealthEnabledUnavailable
		if validAuditCode(reason) {
			rep.Reason = reason
		} else if reason != "" {
			rep.Reason = "unavailable"
		}
		return rep
	}
	rep.State = HealthEnabledHealthy
	if rep.Metrics.OverloadReason != "" && rep.Overloaded {
		rep.Reason = rep.Metrics.OverloadReason
	} else if rep.Admission.OverloadReason != "" && rep.Overloaded {
		rep.Reason = rep.Admission.OverloadReason
	} else if rep.Queue.OverloadReason != "" && rep.Overloaded {
		rep.Reason = rep.Queue.OverloadReason
	}
	return rep
}

// Health returns a health report carrying only this metrics set.
func (m *Metrics) Health(enabled, available bool, reason string) HealthReport {
	return BuildHealth(enabled, available, reason, m, nil, nil)
}

// DisabledHealth is the zero-effort health report for an absent or disabled
// gateway configuration.
func DisabledHealth() HealthReport {
	return HealthReport{State: HealthDisabled, Metrics: MetricsSnapshot{Decisions: map[string]uint64{}, RejectionReasons: map[string]uint64{}}}
}
