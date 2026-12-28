package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/delegationcheck"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
)

type policyReadinessView struct {
	Ready      bool   `json:"ready"`
	State      string `json:"state"`
	Source     string `json:"source"`
	Predicates []struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Result string `json:"result"`
		Detail string `json:"detail"`
	} `json:"predicates"`
}

func (v policyReadinessView) predicate(name string) (ok bool, result, detail string) {
	for _, p := range v.Predicates {
		if p.Name == name {
			return p.OK, p.Result, p.Detail
		}
	}
	return false, "", ""
}

func (v policyReadinessView) policyCurrent() (ok bool, result, detail string) {
	return v.predicate("policy_current")
}

func injectLiveEvaluationTime(t *testing.T, initial time.Time) func(time.Time) {
	t.Helper()
	var mu sync.Mutex
	now := initial.UTC()
	restore := delegationcheck.SetNowForTest(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})
	t.Cleanup(restore)
	return func(next time.Time) {
		mu.Lock()
		now = next.UTC()
		mu.Unlock()
	}
}

func enableSenderPolicySwitch(t *testing.T, dir string) {
	t.Helper()
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyEnabled = true
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startReadinessDaemon(t *testing.T, dir string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, dir, Version, io.Discard) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil && !strings.Contains(err.Error(), "context canceled") {
					t.Fatalf("daemon stop: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("daemon did not stop")
			}
		})
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "run", "ready.json")); err == nil {
			return
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("daemon exited before readiness: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("ready.json was not written for %s", dir)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func liveCheckView(t *testing.T, dir string) policyReadinessView {
	t.Helper()
	code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("check --live: code %d out %q err %q", code, out, errs)
	}
	var v policyReadinessView
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("check --live JSON: %v\n%s", err, out)
	}
	return v
}

func summaryView(t *testing.T, dir string) (bool, string, policyReadinessView) {
	t.Helper()
	code, out, errs := runCLI(t, "protected", "summary", "--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("summary: code %d out %q err %q", code, out, errs)
	}
	var sum struct {
		Ready      bool                `json:"ready"`
		ReadyState string              `json:"ready_state"`
		Readiness  policyReadinessView `json:"readiness"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, out)
	}
	return sum.Ready, sum.ReadyState, sum.Readiness
}

func daemonSummaryView(t *testing.T, dir string) (bool, string, policyReadinessView) {
	t.Helper()
	cl, err := localapi.NewClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 5 * time.Second
	var sum struct {
		Ready      bool                `json:"ready"`
		ReadyState string              `json:"ready_state"`
		Readiness  policyReadinessView `json:"readiness"`
	}
	if err := cl.Do("GET", "/local/v1/protected/summary", nil, &sum); err != nil {
		t.Fatalf("daemon protected summary: %v", err)
	}
	return sum.Ready, sum.ReadyState, sum.Readiness
}

// readinessSourceForRunningDaemon returns the source a live readiness check
// must report while a daemon holds its lock: runtime where lock-owner identity
// is available, otherwise disk fallback.
func readinessSourceForRunningDaemon(dir string) string {
	holder, known := config.LockHolderPID(filepath.Join(dir, "run", "daemon.lock"))
	if known && holder > 0 {
		return "runtime"
	}
	return "disk"
}

func assertPolicyExpired(t *testing.T, what string, ready bool, state string, view policyReadinessView) {
	t.Helper()
	if ready || state != "not_ready" || view.Ready || view.State != "not_ready" {
		t.Fatalf("%s reported ready after policy expiration: ready=%v state=%q readiness=%+v", what, ready, state, view)
	}
	ok, result, detail := view.policyCurrent()
	if ok || result != "fail" || !strings.Contains(detail, "policy expired") {
		t.Fatalf("%s policy_current = ok=%v result=%q detail=%q, want failed expired detail", what, ok, result, detail)
	}
}

// Blocker 3 before startup: an already expired policy fails policy_current in
// disk live check, summary, and the daemon's startup and live readiness.
func TestPolicyCurrentRejectsPolicyExpiredBeforeStartup(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	baseNow := time.Now().UTC()
	_ = injectLiveEvaluationTime(t, baseNow)
	f := newCallerFixture(t)
	f.basePolicy.IssuedAt = formatTime(baseNow.Add(-2 * time.Hour))
	f.basePolicy.NotAfter = formatTime(baseNow.Add(-time.Hour))
	_ = f.fullFlow(t, "agent-a", "rule-send")
	enableSenderPolicySwitch(t, f.dir)

	view := liveCheckView(t, f.dir)
	if view.Source != "disk" {
		t.Fatalf("live check source before daemon = %q, want disk", view.Source)
	}
	assertPolicyExpired(t, "disk live check", view.Ready, view.State, view)
	if ok, result, detail := view.predicate("caller_activation_verified"); !ok || result != "pass" {
		t.Fatalf("disk live check caller_activation_verified = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}
	ready, state, sumView := summaryView(t, f.dir)
	assertPolicyExpired(t, "disk summary", ready, state, sumView)

	startReadinessDaemon(t, f.dir)
	wantSource := readinessSourceForRunningDaemon(f.dir)
	raw, err := os.ReadFile(filepath.Join(f.dir, "run", "ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var startup struct {
		Ready      bool                `json:"ready"`
		State      string              `json:"state"`
		Predicates []json.RawMessage   `json:"predicates"`
		Readiness  policyReadinessView `json:"readiness"`
	}
	if err := json.Unmarshal(raw, &startup); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, raw)
	}
	// The startup snapshot's top-level predicates are checked through its
	// embedded report (the same schema as check --live).
	if startup.Ready || startup.State != "not_ready" {
		t.Fatalf("startup ready.json reported ready for expired policy: %s", raw)
	}
	assertPolicyExpired(t, "startup ready.json", startup.Readiness.Ready, startup.Readiness.State, startup.Readiness)
	if startup.Readiness.Source != "disk" {
		t.Fatalf("startup nested source = %q, want disk", startup.Readiness.Source)
	}

	view = liveCheckView(t, f.dir)
	if view.Source != wantSource {
		t.Fatalf("live check source with daemon = %q, want %s", view.Source, wantSource)
	}
	assertPolicyExpired(t, "live check with daemon", view.Ready, view.State, view)
	ready, state, sumView = summaryView(t, f.dir)
	if sumView.Source != wantSource {
		t.Fatalf("summary source with daemon = %q, want %s", sumView.Source, wantSource)
	}
	assertPolicyExpired(t, "summary with daemon", ready, state, sumView)
	ready, state, apiView := daemonSummaryView(t, f.dir)
	assertPolicyExpired(t, "daemon summary", ready, state, apiView)
}

// Blocker 3 after startup: a daemon that starts with a valid policy starts
// ready, then reports policy_current failed as soon as the validity interval
// ends, without restarting.
func TestPolicyCurrentRejectsPolicyExpiringAfterStartup(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	now := time.Now().UTC()
	setNow := injectLiveEvaluationTime(t, now)
	f := newCallerFixture(t)
	notAfter := now.Add(time.Hour)
	f.basePolicy.IssuedAt = formatTime(now.Add(-time.Hour))
	f.basePolicy.NotAfter = formatTime(notAfter)
	_ = f.fullFlow(t, "agent-a", "rule-send")
	enableSenderPolicySwitch(t, f.dir)

	startReadinessDaemon(t, f.dir)
	wantSource := readinessSourceForRunningDaemon(f.dir)
	rawStart, err := os.ReadFile(filepath.Join(f.dir, "run", "ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var startup policyReadinessView
	if err := json.Unmarshal(rawStart, &startup); err != nil {
		t.Fatal(err)
	}
	if !startup.Ready || startup.State != "ready" {
		t.Fatalf("startup ready.json not ready before expiry: %s", rawStart)
	}
	if ok, result, detail := startup.policyCurrent(); !ok || result != "pass" {
		t.Fatalf("startup policy_current = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}
	view := liveCheckView(t, f.dir)
	if !view.Ready || view.Source != wantSource || view.State != "ready" {
		t.Fatalf("live before expiry = %+v, want %s ready", view, wantSource)
	}
	if ok, result, detail := view.policyCurrent(); !ok || result != "pass" {
		t.Fatalf("live policy_current before expiry = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}
	ready, state, sumView := summaryView(t, f.dir)
	if !ready || state != "ready" || !sumView.Ready || sumView.Source != wantSource {
		t.Fatalf("summary before expiry = ready %v state %q view %+v, want %s", ready, state, sumView, wantSource)
	}

	// Advance the injectable evaluation time past the policy window without
	// sleeping on the wall clock.
	setNow(notAfter.Add(time.Second))

	view = liveCheckView(t, f.dir)
	if view.Source != wantSource {
		t.Fatalf("live check source after expiry = %q, want %s", view.Source, wantSource)
	}
	assertPolicyExpired(t, "live check after expiry", view.Ready, view.State, view)
	ready, state, sumView = summaryView(t, f.dir)
	if sumView.Source != wantSource {
		t.Fatalf("summary source after expiry = %q, want %s", sumView.Source, wantSource)
	}
	assertPolicyExpired(t, "summary after expiry", ready, state, sumView)
	ready, state, apiView := daemonSummaryView(t, f.dir)
	assertPolicyExpired(t, "daemon summary", ready, state, apiView)

	// run/ready.json is the documented startup snapshot and stays ready.
	rawAfter, err := os.ReadFile(filepath.Join(f.dir, "run", "ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshotAfter policyReadinessView
	if err := json.Unmarshal(rawAfter, &snapshotAfter); err != nil {
		t.Fatal(err)
	}
	if !snapshotAfter.Ready || snapshotAfter.State != "ready" {
		t.Fatalf("startup ready.json unexpectedly mutated: %s", rawAfter)
	}
}

// Blocker 3 not-yet-valid -> valid transition: a sender started before its
// policy's issued_at keeps caller_activation_verified passing (verification is
// independent of temporal validity), and live check reports ready=true when
// the policy window becomes valid without a restart.
func TestPolicyCurrentRecoversWhenPolicyBecomesValidAfterStartup(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	now := time.Now().UTC()
	setNow := injectLiveEvaluationTime(t, now)
	f := newCallerFixture(t)
	issued := now.Add(time.Hour)
	notAfter := now.Add(2 * time.Hour)
	f.basePolicy.IssuedAt = formatTime(issued)
	f.basePolicy.NotAfter = formatTime(notAfter)
	_ = f.fullFlow(t, "agent-a", "rule-send")
	enableSenderPolicySwitch(t, f.dir)

	diskView := liveCheckView(t, f.dir)
	if diskView.Source != "disk" || diskView.Ready || diskView.State != "not_ready" {
		t.Fatalf("disk live before issued_at = %+v, want not_ready", diskView)
	}
	if ok, result, detail := diskView.policyCurrent(); ok || result != "fail" || !strings.Contains(detail, "policy not yet valid") {
		t.Fatalf("disk policy_current = ok=%v result=%q detail=%q, want temporal failure", ok, result, detail)
	}
	if ok, result, detail := diskView.predicate("caller_activation_verified"); !ok || result != "pass" {
		t.Fatalf("disk caller_activation_verified = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}

	startReadinessDaemon(t, f.dir)
	wantSource := readinessSourceForRunningDaemon(f.dir)
	rawStart, err := os.ReadFile(filepath.Join(f.dir, "run", "ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var startup struct {
		Ready     bool                `json:"ready"`
		State     string              `json:"state"`
		Readiness policyReadinessView `json:"readiness"`
	}
	if err := json.Unmarshal(rawStart, &startup); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, rawStart)
	}
	if startup.Ready || startup.State != "not_ready" || startup.Readiness.Ready || startup.Readiness.State != "not_ready" {
		t.Fatalf("startup readiness not not_ready before issued_at: %s", rawStart)
	}
	if ok, result, detail := startup.Readiness.policyCurrent(); ok || result != "fail" || !strings.Contains(detail, "policy not yet valid") {
		t.Fatalf("startup policy_current = ok=%v result=%q detail=%q, want temporal failure", ok, result, detail)
	}
	if ok, result, detail := startup.Readiness.predicate("caller_activation_verified"); !ok || result != "pass" {
		t.Fatalf("startup caller_activation_verified = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}

	view := liveCheckView(t, f.dir)
	if view.Source != wantSource || view.Ready || view.State != "not_ready" {
		t.Fatalf("live before issued_at = %+v, want %s not_ready", view, wantSource)
	}
	if ok, result, detail := view.predicate("caller_activation_verified"); !ok || result != "pass" {
		t.Fatalf("live caller_activation_verified before issued_at = ok=%v result=%q detail=%q, want pass", ok, result, detail)
	}

	// The policy window becomes valid: live check re-evaluates temporal
	// validity and activation without restarting the daemon.
	setNow(issued.Add(time.Minute))
	view = liveCheckView(t, f.dir)
	if view.Source != wantSource || !view.Ready || view.State != "ready" {
		t.Fatalf("live after issued_at = %+v, want %s ready", view, wantSource)
	}
	for _, name := range []string{"policy_current", "caller_activation_verified"} {
		if ok, result, detail := view.predicate(name); !ok || result != "pass" {
			t.Fatalf("live %s after issued_at = ok=%v result=%q detail=%q, want pass", name, ok, result, detail)
		}
	}
	ready, state, sumView := summaryView(t, f.dir)
	if !ready || state != "ready" || !sumView.Ready || sumView.Source != wantSource {
		t.Fatalf("summary after issued_at = ready %v state %q view %+v, want %s", ready, state, sumView, wantSource)
	}
	ready, state, apiView := daemonSummaryView(t, f.dir)
	if !ready || state != "ready" || !apiView.Ready {
		t.Fatalf("daemon summary after issued_at = ready %v state %q view %+v", ready, state, apiView)
	}

	// run/ready.json remains the startup snapshot.
	rawAfter, err := os.ReadFile(filepath.Join(f.dir, "run", "ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshotAfter policyReadinessView
	if err := json.Unmarshal(rawAfter, &snapshotAfter); err != nil {
		t.Fatal(err)
	}
	if snapshotAfter.Ready || snapshotAfter.State != "not_ready" {
		t.Fatalf("startup ready.json unexpectedly mutated: %s", rawAfter)
	}
}

func idsNowString(tm time.Time) string { return tm.UTC().Format(time.RFC3339) }
