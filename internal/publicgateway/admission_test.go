package publicgateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

func testCaller(principal, key string, limits CallerLimits) Caller {
	return Caller{Principal: principal, GatewayAgent: "gateway", KeyID: key, Revision: 1, Limits: limits}
}

func callerLimits(rate, burst, inflight, pending int) CallerLimits {
	return CallerLimits{RatePerMinute: rate, Burst: burst, MaxInflight: inflight, MaxTextBytes: 64, MaxPending: pending, MaxDeadlineSeconds: 60}
}

func TestEffectiveLimitsAndTimeoutsBounded(t *testing.T) {
	var zero config.PublicGatewayConfig
	defaults := config.DefaultPublicGatewayLimits()
	got := EffectiveLimits(zero)
	if got != defaults {
		t.Fatalf("zero limits = %+v, want defaults", got)
	}
	over := config.PublicGatewayConfig{Limits: config.PublicGatewayLimitsConfig{
		MaxHeaderBytes: MaxHeaderBytes + 1, MaxBodyBytes: MaxBodyBytes + 1, MaxTextBytes: MaxTextBytes + 1,
		MaxResponseBytes: MaxResponseBytes + 1, MaxParts: MaxParts + 1, MaxContextIDBytes: MaxContextIDBytes + 1,
		ReadHeaderTimeoutSeconds: MaxTimeoutSeconds + 1, ReadBodyTimeoutSeconds: MaxTimeoutSeconds + 1,
		HandlerTimeoutSeconds: MaxTimeoutSeconds + 1, WriteTimeoutSeconds: MaxTimeoutSeconds + 1,
		IdleTimeoutSeconds: MaxTimeoutSeconds + 1, MaxConnections: MaxConnections + 1,
		MaxInflightGlobal: MaxInflightGlobal + 1, MaxInflightPerCaller: MaxInflightPerCaller + 1,
		RatePerCallerPerMinute: MaxRatePerMinute + 1, BurstPerCaller: MaxBurst + 1,
		RateUnauthenticatedPerSourcePerMin: MaxRatePerMinute + 1, BurstUnauthenticatedPerSource: MaxBurst + 1,
		MaxPendingPerCaller: MaxPendingPerCaller + 1, GatewayQueueSharePercent: MaxQueueSharePercent + 1,
		MaxDeadlineSeconds: MaxDeadlineSeconds + 1, DefaultDeadlineSeconds: MaxDeadlineSeconds + 1,
	}}
	got = EffectiveLimits(over)
	if got.MaxHeaderBytes != MaxHeaderBytes || got.MaxBodyBytes != MaxBodyBytes ||
		got.MaxTextBytes != MaxTextBytes || got.MaxResponseBytes != MaxResponseBytes ||
		got.MaxConnections != MaxConnections || got.MaxInflightGlobal != MaxInflightGlobal ||
		got.RatePerCallerPerMinute != MaxRatePerMinute || got.GatewayQueueSharePercent != MaxQueueSharePercent {
		t.Fatalf("over-max limits were not clamped: %+v", got)
	}
	timeouts := EffectiveTimeouts(zero)
	if timeouts.ReadHeaderTimeout != 5*time.Second || timeouts.ReadBodyTimeout != 10*time.Second ||
		timeouts.HandlerTimeout != 15*time.Second || timeouts.WriteTimeout != 15*time.Second ||
		timeouts.IdleTimeout != 30*time.Second || timeouts.MaxHeaderBytes != defaults.MaxHeaderBytes ||
		timeouts.MaxBodyBytes != defaults.MaxBodyBytes || timeouts.MaxConnections != defaults.MaxConnections {
		t.Fatalf("default timeouts = %+v", timeouts)
	}
	// Zero timeout values never mean unlimited.
	tiny := EffectiveTimeouts(config.PublicGatewayConfig{Limits: config.PublicGatewayLimitsConfig{
		ReadHeaderTimeoutSeconds: 0, HandlerTimeoutSeconds: -1,
	}})
	if tiny.ReadHeaderTimeout != 5*time.Second || tiny.HandlerTimeout != 15*time.Second {
		t.Fatalf("zero timeouts not defaulted: %+v", tiny)
	}
}

func TestDeadlinePolicyDefaultAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cfg := config.PublicGatewayConfig{Limits: config.DefaultPublicGatewayLimits()}
	cfg.Limits.MaxDeadlineSeconds = 60
	cfg.Limits.DefaultDeadlineSeconds = 30
	policy := NewDeadlinePolicy(cfg, callerLimits(10, 2, 1, 2))
	if policy.DefaultSeconds != 30 || policy.MaxSeconds != 60 {
		t.Fatalf("policy = %+v", policy)
	}
	deadline, seconds, apiErr := policy.Resolve(now, time.Time{}, false)
	if apiErr != nil || !deadline.Equal(now.Add(30*time.Second)) || seconds != 30 {
		t.Fatalf("default deadline = %v %d %v", deadline, seconds, apiErr)
	}
	requested := now.Add(45 * time.Second)
	deadline, seconds, apiErr = policy.Resolve(now, requested, true)
	if apiErr != nil || !deadline.Equal(requested) || seconds != 45 {
		t.Fatalf("explicit deadline = %v %d %v", deadline, seconds, apiErr)
	}
	// Caller maximum lowers both the default and explicit ceiling.
	restricted := NewDeadlinePolicy(cfg, CallerLimits{MaxDeadlineSeconds: 20})
	if restricted.DefaultSeconds != 20 || restricted.MaxSeconds != 20 {
		t.Fatalf("restricted policy = %+v", restricted)
	}
	if _, _, err := restricted.Resolve(now, now.Add(21*time.Second), true); err == nil || err.Status != 400 {
		t.Fatalf("over-max deadline accepted: %v", err)
	}
	if _, _, err := policy.Resolve(now, now.Add(500*time.Millisecond), true); err == nil || err.Status != 400 {
		t.Fatalf("sub-second deadline accepted: %v", err)
	}
	if _, _, err := policy.Resolve(now, now.Add(-time.Second), true); err == nil || err.Status != 400 {
		t.Fatalf("expired deadline accepted: %v", err)
	}
	if _, _, err := policy.Resolve(time.Time{}, time.Time{}, false); err == nil || err.Status != 503 {
		t.Fatalf("zero clock accepted: %v", err)
	}
	// Fractional requested deadline rounding is conservative.
	frac := now.Add(2500 * time.Millisecond)
	_, seconds, apiErr = policy.Resolve(now, frac, true)
	if apiErr != nil || seconds != 2 {
		t.Fatalf("fractional deadline seconds = %d %v", seconds, apiErr)
	}
}

func TestConnectionLimiterCapAndRelease(t *testing.T) {
	for _, bad := range []int{0, -1, MaxConnections + 1} {
		if _, err := NewConnectionLimiter(bad); err == nil {
			t.Fatalf("accepted connection cap %d", bad)
		}
	}
	limiter, err := NewConnectionLimiter(2)
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	limiter.SetMetrics(metrics)
	first, ok := limiter.TryAcquire()
	if !ok || limiter.Active() != 1 {
		t.Fatalf("first connection refused: %v", ok)
	}
	second, ok := limiter.Acquire()
	if !ok || limiter.Active() != 2 {
		t.Fatalf("second connection refused: %v", ok)
	}
	if third, ok := limiter.TryAcquire(); ok || third != nil || limiter.Active() != 2 {
		t.Fatal("connection over cap admitted")
	}
	if got := metrics.Snapshot().ConnectionRejections; got != 1 {
		t.Fatalf("connection rejections = %d, want 1", got)
	}
	first.Release()
	first.Release() // idempotent
	if limiter.Active() != 1 {
		t.Fatalf("active after release = %d", limiter.Active())
	}
	third, ok := limiter.TryAcquire()
	if !ok {
		t.Fatal("slot not reusable after release")
	}
	second.Release()
	third.Release()
	if limiter.Active() != 0 {
		t.Fatalf("active after drain = %d", limiter.Active())
	}
}

func TestUnauthenticatedSourceRateControlledClock(t *testing.T) {
	var cfg config.PublicGatewayConfig
	f := newFixture(t)
	cfg = f.cfg
	cfg.Limits.RateUnauthenticatedPerSourcePerMin = 2
	cfg.Limits.BurstUnauthenticatedPerSource = 2
	now := f.now.Truncate(time.Millisecond)
	clock := now
	metrics := NewMetrics()
	adm, err := NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Metrics: metrics, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if apiErr := adm.CheckUnauthenticated("127.0.0.1"); apiErr != nil {
			t.Fatalf("source request %d refused: %v", i+1, apiErr)
		}
	}
	apiErr := adm.CheckUnauthenticated("127.0.0.1")
	if apiErr == nil || apiErr.Status != http.StatusTooManyRequests || apiErr.Code != ErrorCodeRateLimited ||
		apiErr.Reason != "rate_limit_exceeded" || apiErr.RetryAfterSeconds != 0 {
		t.Fatalf("over-burst source = %+v", apiErr)
	}
	// A second source has its own bucket.
	if apiErr := adm.CheckUnauthenticated("127.0.0.2"); apiErr != nil {
		t.Fatalf("other source affected: %v", apiErr)
	}
	if got := metrics.Snapshot().RateLimitRejections; got != 1 {
		t.Fatalf("rate limit rejections = %d", got)
	}
	// Clock rollback never refills tokens.
	clock = now.Add(-time.Minute)
	if apiErr := adm.CheckUnauthenticated("127.0.0.1"); apiErr == nil {
		t.Fatal("clock rollback refilled the bucket")
	}
	clock = now.Add(29 * time.Second)
	if apiErr := adm.CheckUnauthenticated("127.0.0.1"); apiErr == nil {
		t.Fatal("token refilled before the rate allowed it")
	}
	clock = now.Add(30 * time.Second)
	if apiErr := adm.CheckUnauthenticated("127.0.0.1"); apiErr != nil {
		t.Fatalf("token not refilled after 30s at 2/min: %v", apiErr)
	}
	if apiErr := adm.CheckUnauthenticated("127.0.0.1"); apiErr == nil || apiErr.RetryAfterSeconds != 0 {
		t.Fatalf("unauthenticated retry-after = %+v, want coarse response without hint", apiErr)
	}
	if apiErr := adm.CheckUnauthenticated("not-an-address"); apiErr == nil || apiErr.Status != http.StatusForbidden {
		t.Fatalf("invalid source accepted: %v", apiErr)
	}
}

func TestAdmissionPerCallerConcurrencyPendingAndRate(t *testing.T) {
	f := newFixture(t)
	now := f.now.Truncate(time.Millisecond)
	cfg := f.cfg
	cfg.Limits.MaxInflightGlobal = 4
	cfg.Limits.MaxInflightPerCaller = 2
	cfg.Limits.RatePerCallerPerMinute = 10
	cfg.Limits.BurstPerCaller = 3
	cfg.Limits.MaxPendingPerCaller = 2
	clock := now
	metrics := NewMetrics()
	adm, err := NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Metrics: metrics, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	limits := callerLimits(10, 3, 1, 2)
	caller := testCaller("gateway-caller:c1", "k1", limits)

	lease1, apiErr := adm.Acquire(caller)
	if apiErr != nil {
		t.Fatalf("first acquire: %v", apiErr)
	}
	if adm.InflightGlobal() != 1 || adm.InflightFor(caller.Principal) != 1 || adm.PendingFor(caller.Principal) != 1 {
		t.Fatalf("gauges after first: %+v", adm.Stats())
	}
	// Second concurrent request for the same caller hits the per-caller cap
	// immediately without spending a rate token or pending slot.
	if apiErr := func() *APIError { _, err := adm.Acquire(caller); return err }(); apiErr == nil ||
		apiErr.Status != http.StatusTooManyRequests || apiErr.Reason != "caller_inflight_exhausted" || apiErr.RetryAfterSeconds != 1 {
		t.Fatalf("concurrent same caller = %+v", apiErr)
	}
	if adm.PendingFor(caller.Principal) != 1 || adm.InflightGlobal() != 1 {
		t.Fatalf("rejection changed gauges: %+v", adm.Stats())
	}
	lease1.Release()
	if adm.InflightGlobal() != 0 || adm.PendingFor(caller.Principal) != 0 {
		t.Fatalf("uncommitted release leaked: %+v", adm.Stats())
	}
	if got := metrics.Snapshot().InflightRejections; got != 1 {
		t.Fatalf("inflight rejections = %d", got)
	}
	// Commit two accepted sends: pending count stays until explicitly released.
	var tokens []string
	for i := 0; i < 2; i++ {
		lease, apiErr := adm.Acquire(caller)
		if apiErr != nil {
			t.Fatalf("acquire %d: %v", i+2, apiErr)
		}
		token := lease.Commit()
		if token == "" || lease.Token() != token {
			t.Fatalf("commit token = %q", token)
		}
		tokens = append(tokens, token)
		lease.Release()
	}
	if adm.PendingFor(caller.Principal) != 2 || adm.InflightGlobal() != 0 {
		t.Fatalf("pending after commits = %+v", adm.Stats())
	}
	// Third request while two rows are pending hits the pending quota before
	// touching the rate bucket.
	if apiErr := func() *APIError { _, err := adm.Acquire(caller); return err }(); apiErr == nil ||
		apiErr.Code != ErrorCodeRateLimited || apiErr.Reason != "pending_quota_exceeded" {
		t.Fatalf("pending quota = %+v", apiErr)
	}
	if got := metrics.Snapshot().PendingRejections; got != 1 {
		t.Fatalf("pending rejections = %d", got)
	}
	// Release one pending row; the next request passes pending but both burst
	// tokens were spent by the two accepted sends, so it is rate limited.
	if !adm.ReleasePending(tokens[0]) {
		t.Fatal("pending token not found")
	}
	if adm.ReleasePending(tokens[0]) {
		t.Fatal("pending token released twice")
	}
	apiErr = func() *APIError { _, err := adm.Acquire(caller); return err }()
	if apiErr == nil || apiErr.Code != ErrorCodeRateLimited || apiErr.Reason != "rate_limit_exceeded" || apiErr.RetryAfterSeconds != 6 {
		t.Fatalf("rate limit = %+v", apiErr)
	}
	if got := metrics.Snapshot().RateLimitRejections; got != 1 {
		t.Fatalf("rate limit rejections = %d", got)
	}
	clock = clock.Add(6 * time.Second)
	lease3, apiErr := adm.Acquire(caller)
	if apiErr != nil {
		t.Fatalf("acquire after refill: %v", apiErr)
	}
	thirdToken := lease3.Commit()
	lease3.Release()
	if adm.PendingFor(caller.Principal) != 2 {
		t.Fatalf("pending after third = %d", adm.PendingFor(caller.Principal))
	}
	// Release through the lease path as well.
	lease3.ReleasePending()
	if adm.PendingFor(caller.Principal) != 1 {
		t.Fatalf("pending after lease release = %d", adm.PendingFor(caller.Principal))
	}
	if thirdToken == "" || thirdToken == tokens[0] || thirdToken == tokens[1] {
		t.Fatalf("pending tokens not unique: %q %v", thirdToken, tokens)
	}
	if !adm.ReleasePending(tokens[1]) {
		t.Fatal("second pending token not released")
	}
	if adm.PendingFor(caller.Principal) != 0 || adm.InflightGlobal() != 0 {
		t.Fatalf("final gauges = %+v", adm.Stats())
	}
	// A separate caller is unaffected by the first caller's rate budget.
	caller2 := testCaller("gateway-caller:c2", "k2", limits)
	l2, apiErr := adm.Acquire(caller2)
	if apiErr != nil {
		t.Fatalf("second caller affected: %v", apiErr)
	}
	l2.Release()
}

func TestAdmissionDeferredPendingChargeAndRelease(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	metrics := NewMetrics()
	adm, err := NewAdmissionControllerWithOptions(f.cfg, AdmissionOptions{
		Metrics: metrics, Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	caller := testCaller("gateway-caller:c1", "k1", callerLimits(60, 10, 2, 1))
	lease1, apiErr := adm.AcquireContextDeferredPending(context.Background(), caller)
	if apiErr != nil {
		t.Fatalf("deferred acquire = %v", apiErr)
	}
	if adm.PendingFor(caller.Principal) != 0 || adm.InflightGlobal() != 1 {
		t.Fatalf("deferred acquire gauges = %+v", adm.Stats())
	}
	if apiErr := lease1.ChargePending(); apiErr != nil {
		t.Fatalf("charge pending = %v", apiErr)
	}
	if apiErr := lease1.ChargePending(); apiErr != nil || adm.PendingFor(caller.Principal) != 1 {
		t.Fatalf("second charge = %v gauges=%+v", apiErr, adm.Stats())
	}
	lease2, apiErr := adm.AcquireContextDeferredPending(context.Background(), caller)
	if apiErr != nil {
		t.Fatalf("second deferred acquire = %v", apiErr)
	}
	if apiErr := lease2.ChargePending(); apiErr == nil || apiErr.Status != http.StatusTooManyRequests ||
		apiErr.Reason != "pending_quota_exceeded" {
		t.Fatalf("charge past pending quota = %+v", apiErr)
	}
	if adm.PendingFor(caller.Principal) != 1 || metrics.Snapshot().PendingRejections != 1 {
		t.Fatalf("pending after rejection = %+v metrics=%+v", adm.Stats(), metrics.Snapshot())
	}
	lease2.Release()
	if adm.InflightGlobal() != 1 || adm.PendingFor(caller.Principal) != 1 {
		t.Fatalf("uncommitted deferred release gauges = %+v", adm.Stats())
	}
	token := lease1.Commit()
	if token == "" {
		t.Fatal("commit of charged pending lease returned no token")
	}
	lease1.Release()
	if adm.InflightGlobal() != 0 || adm.PendingFor(caller.Principal) != 1 {
		t.Fatalf("committed pending gauges = %+v", adm.Stats())
	}
	uncommitted, apiErr := adm.AcquireContextDeferredPending(context.Background(), caller)
	if apiErr != nil {
		t.Fatalf("third deferred acquire = %v", apiErr)
	}
	if uncommitted.Commit() != "" {
		t.Fatal("commit without charged pending returned a token")
	}
	uncommitted.Release()
	if !adm.ReleasePending(token) || adm.ReleasePending(token) || adm.PendingFor(caller.Principal) != 0 {
		t.Fatalf("pending release failed: %+v", adm.Stats())
	}
}

func TestAdmissionGlobalConcurrencyOverloadEvents(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	cfg := f.cfg
	cfg.Limits.MaxInflightGlobal = 2
	cfg.Limits.MaxInflightPerCaller = 2
	metrics := NewMetrics()
	hook := &recordingAudit{}
	adm, err := NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Metrics: metrics, Audit: hook, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	limits := callerLimits(10, 2, 2, 4)
	c1 := testCaller("gateway-caller:c1", "k1", limits)
	c2 := testCaller("gateway-caller:c2", "k2", limits)
	l1, err1 := adm.Acquire(c1)
	l2, err2 := adm.Acquire(c2)
	if err1 != nil || err2 != nil {
		t.Fatalf("acquire first two: %v %v", err1, err2)
	}
	// Overload is edge-triggered: repeated rejections emit one activation.
	for i := 0; i < 3; i++ {
		_, apiErr := adm.Acquire(c1)
		if apiErr == nil || apiErr.Status != http.StatusTooManyRequests || apiErr.Reason != "gateway_inflight_exhausted" {
			t.Fatalf("global cap rejection %d = %+v", i, apiErr)
		}
	}
	if !adm.Overloaded() || adm.Stats().OverloadReason != "inflight_exhausted" {
		t.Fatalf("overload not reported: %+v", adm.Stats())
	}
	snap := metrics.Snapshot()
	if snap.OverloadActivations != 1 || snap.OverloadDeactivations != 0 || !snap.Overloaded ||
		snap.InflightRejections != 3 {
		t.Fatalf("overload metrics = %+v", snap)
	}
	l1.Release()
	if adm.Overloaded() || adm.InflightGlobal() != 1 {
		t.Fatalf("overload did not clear: %+v", adm.Stats())
	}
	events := hook.snapshot()
	var activated, deactivated int
	for _, ev := range events {
		switch ev.Event {
		case AuditEventOverloadActivated:
			activated++
			if ev.Reason != "inflight_exhausted" || ev.Decision != AuditDecisionRateLimited {
				t.Fatalf("activation event = %+v", ev)
			}
		case AuditEventOverloadDeactivated:
			deactivated++
		}
	}
	if activated != 1 || deactivated != 1 {
		t.Fatalf("overload events = %+v", events)
	}
	l2.Release()
	if metrics.Snapshot().OverloadDeactivations != 1 {
		t.Fatalf("deactivation metric = %+v", metrics.Snapshot())
	}
	if got := adm.Stats(); got.InflightGlobal != 0 || got.PendingByCaller[c1.Principal] != 0 || got.PendingByCaller[c2.Principal] != 0 {
		t.Fatalf("final stats = %+v", got)
	}
}

func TestAdmissionRejectsInvalidCallerAndLimits(t *testing.T) {
	f := newFixture(t)
	adm, err := NewAdmissionController(f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	bad := []Caller{
		testCaller("operator", "k1", callerLimits(10, 2, 1, 2)),
		testCaller("gateway-caller:c1", "bad key", callerLimits(10, 2, 1, 2)),
		testCaller("gateway-caller:c1", "k1", CallerLimits{}),
		testCaller("gateway-caller:c1", "k1", callerLimits(MaxRatePerMinute+1, 2, 1, 2)),
		testCaller("gateway-caller:c1", "k1", callerLimits(10, 1, 1, 2)), // burst > rate? equal burst/rate is okay; modify below
	}
	// Fix the last case to a genuinely inconsistent limit (burst > rate).
	bad[len(bad)-1].Limits = CallerLimits{RatePerMinute: 2, Burst: 3, MaxInflight: 1, MaxTextBytes: 64, MaxPending: 2, MaxDeadlineSeconds: 60}
	for i, c := range bad {
		if lease, apiErr := adm.Acquire(c); apiErr == nil || lease != nil {
			t.Fatalf("invalid caller %d accepted: %+v", i, c)
		}
	}
	// Cancelled context leaves no reservation.
	c := testCaller("gateway-caller:c1", "k1", callerLimits(10, 2, 1, 2))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lease, apiErr := adm.AcquireContext(ctx, c); apiErr == nil || lease != nil {
		t.Fatal("cancelled acquire accepted")
	}
	if adm.InflightGlobal() != 0 || adm.PendingFor(c.Principal) != 0 {
		t.Fatalf("cancelled acquire left state: %+v", adm.Stats())
	}
	// Closed controller fails closed for new admissions.
	adm.Close()
	if _, apiErr := adm.Acquire(c); apiErr == nil || apiErr.Status != 503 {
		t.Fatalf("closed admission = %v", apiErr)
	}
}

func TestUnauthenticatedAdmissionWithAuthenticator(t *testing.T) {
	f := newAuthFixture(t)
	requireReplay(t)
	f.now = f.now.Truncate(time.Millisecond)
	f.cfg.Limits.RateUnauthenticatedPerSourcePerMin = 1
	f.cfg.Limits.BurstUnauthenticatedPerSource = 1
	metrics := NewMetrics()
	adm, err := NewAdmissionControllerWithOptions(f.cfg, AdmissionOptions{Metrics: metrics, Now: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	a := f.auth()
	req := f.signed(1, f.now, "a")
	if _, err := a.AuthenticateWithAdmission(req, adm); err != nil {
		t.Fatalf("first admitted auth: %v", err)
	}
	prepared := f.signed(2, f.now, "b")
	body := "payload-that-must-not-be-read"
	prepared.Body = io.NopCloser(strings.NewReader(body))
	_, err = a.AuthenticateWithAdmission(prepared, adm)
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second source request error = %v, want ErrRateLimited", err)
	}
	apiErr := APIErrorFrom(err)
	if apiErr == nil || apiErr.Status != http.StatusTooManyRequests || apiErr.Code != ErrorCodeRateLimited {
		t.Fatalf("mapped rate error = %+v", apiErr)
	}
	// The pre-auth limiter rejects before reading the body.
	remaining, _ := io.ReadAll(prepared.Body)
	if string(remaining) != body {
		t.Fatalf("body was read before pre-auth rate rejection: %q", remaining)
	}
	// The plain Authenticate entry point is unchanged and still enforces auth;
	// the source budget is an explicit admission integration.
	if _, err := a.Authenticate(f.signed(3, f.now, "c")); err != nil {
		t.Fatalf("plain Authenticate after admission rejection: %v", err)
	}
	if got := metrics.Snapshot().RateLimitRejections; got != 1 {
		t.Fatalf("unauth rate metric = %d", got)
	}
}

func TestConcurrentAdmissionRace(t *testing.T) {
	f := newFixture(t)
	cfg := f.cfg
	cfg.Limits.MaxInflightGlobal = 8
	cfg.Limits.MaxInflightPerCaller = 2
	cfg.Limits.RatePerCallerPerMinute = 600
	cfg.Limits.BurstPerCaller = 50
	cfg.Limits.MaxPendingPerCaller = 50
	var clockMu sync.Mutex
	now := f.now
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	metrics := NewMetrics()
	adm, err := NewAdmissionControllerWithOptions(cfg, AdmissionOptions{Metrics: metrics, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	limits := callerLimits(600, 50, 2, 50)
	callers := []Caller{
		testCaller("gateway-caller:c1", "k1", limits),
		testCaller("gateway-caller:c2", "k2", limits),
		testCaller("gateway-caller:c3", "k3", limits),
	}
	var active atomic.Int64
	var peak atomic.Int64
	var wg sync.WaitGroup
	const workers = 120
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := callers[i%len(callers)]
			lease, apiErr := adm.Acquire(c)
			if apiErr != nil {
				return
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			if cur > int64(cfg.Limits.MaxInflightGlobal) {
				t.Errorf("active in-flight %d exceeded global cap", cur)
			}
			if adm.InflightGlobal() > cfg.Limits.MaxInflightGlobal {
				t.Errorf("global gauge exceeded cap")
			}
			active.Add(-1)
			lease.Release()
		}(i)
	}
	wg.Wait()
	if adm.InflightGlobal() != 0 {
		t.Fatalf("in-flight leaked: %d", adm.InflightGlobal())
	}
	for _, c := range callers {
		if adm.PendingFor(c.Principal) != 0 || adm.InflightFor(c.Principal) != 0 {
			t.Fatalf("caller gauge leaked: %+v", adm.Stats())
		}
	}
	if peak.Load() > int64(cfg.Limits.MaxInflightGlobal) {
		t.Fatalf("peak active %d > cap", peak.Load())
	}
}

func TestAdmissionBoundIsImmediateUnderContextDeadline(t *testing.T) {
	f := newFixture(t)
	cfg := f.cfg
	cfg.Limits.MaxInflightGlobal = 1
	cfg.Limits.MaxInflightPerCaller = 1
	adm, err := NewAdmissionController(cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	c := testCaller("gateway-caller:c1", "k1", callerLimits(10, 2, 1, 2))
	lease, apiErr := adm.Acquire(c)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	defer lease.Release()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, apiErr := adm.AcquireContext(ctx, testCaller("gateway-caller:c2", "k2", callerLimits(10, 2, 1, 2))); apiErr == nil || apiErr.Status != http.StatusTooManyRequests {
		t.Fatalf("overload did not reject immediately: %v", apiErr)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("overload rejection waited %v", elapsed)
	}
	// Sanity: an HTTP status from the config path is still bounded.
	rec := httptest.NewRecorder()
	w := newResponseWriterForTest(t, f.cfg, &recordingAudit{})
	if out := w.WriteError(context.Background(), rec, nil, errRateLimited("gateway_inflight_exhausted", 1)); out.Status != 429 || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("rate response = %+v headers=%v", out, rec.Header())
	}
}

func TestConnectionLimiterConcurrentRace(t *testing.T) {
	limiter, err := NewConnectionLimiter(8)
	if err != nil {
		t.Fatal(err)
	}
	metrics := NewMetrics()
	limiter.SetMetrics(metrics)
	var active, peak atomic.Int64
	release := make(chan struct{})
	var attempts sync.WaitGroup
	var done sync.WaitGroup
	const workers = 80
	for i := 0; i < workers; i++ {
		attempts.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			lease, ok := limiter.TryAcquire()
			attempts.Done()
			if !ok {
				return
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			if cur > 8 || limiter.Active() > 8 {
				t.Errorf("connection cap exceeded: %d/%d", cur, limiter.Active())
			}
			<-release
			active.Add(-1)
			lease.Release()
		}()
	}
	attempts.Wait()
	if limiter.Active() != 8 || peak.Load() != 8 {
		t.Fatalf("active=%d peak=%d, want 8", limiter.Active(), peak.Load())
	}
	close(release)
	done.Wait()
	if limiter.Active() != 0 {
		t.Fatalf("active after release = %d", limiter.Active())
	}
	if got := metrics.Snapshot().ConnectionRejections; got != workers-8 {
		t.Fatalf("connection rejections = %d, want %d", got, workers-8)
	}
}
