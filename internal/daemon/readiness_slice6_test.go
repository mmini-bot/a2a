package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationcheck"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/service"
)

// daemonRuntimeReadyAvailable reports whether this platform exposes the
// exclusive flock holder for the running daemon's lock. Platforms without that
// capability must report disk-derived readiness instead of trusting ready.json.
func daemonRuntimeReadyAvailable(dir string) bool {
	holder, known := config.LockHolderPID(filepath.Join(dir, "run", "daemon.lock"))
	return known && holder > 0
}

func TestDefaultOffReadinessUnchangedAndCreatesNoProtectedArtifacts(t *testing.T) {
	listen := freeAddr(t)
	dir := batch29Node(t, listen)
	// A stale refusal from an earlier start is cleared by a good start.
	if err := service.WriteConfigRefusal(dir, service.ConfigRefusal{At: "2026-01-01T00:00:00Z", PID: 1, Exit: 78, Reason: "stale"}); err != nil {
		t.Fatal(err)
	}
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	b, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		PID        int      `json:"pid"`
		Mode       string   `json:"mode"`
		Roles      []string `json:"roles"`
		State      string   `json:"state"`
		Ready      bool     `json:"ready"`
		Predicates []any    `json:"predicates"`
		Readiness  *struct {
			Mode  string `json:"mode"`
			Ready bool   `json:"ready"`
			State string `json:"state"`
		} `json:"readiness"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, b)
	}
	if rec.Mode != "unprovisioned" || !rec.Ready || rec.State != "ready" || len(rec.Roles) != 0 || len(rec.Predicates) != 0 {
		t.Fatalf("default-off readiness = %s", b)
	}
	if rec.Readiness == nil || rec.Readiness.Mode != "unprovisioned" || !rec.Readiness.Ready {
		t.Fatalf("readiness nested report = %s", b)
	}
	if _, err := os.Stat(service.ConfigRefusalPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("config_refusal survived a successful start: %v", err)
	}
	for _, p := range []string{
		filepath.Join(dir, "protected"),
		filepath.Join(dir, "state", "protection"),
		filepath.Join(dir, "state", "delegation-policy"),
		filepath.Join(dir, "state", "delegation-admin-audit"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("default-off startup created protected artifact %s: %v", p, err)
		}
	}
	if err := d.stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, err := os.Stat(ReadyPath(dir)); !os.IsNotExist(err) {
		t.Fatal("ready.json stayed after clean stop")
	}
}

func TestProvisionedReceiverReadinessFieldsAgreeWithLiveCheck(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 2000
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	forceClockSynchronized(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("ready.json did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Mode       string   `json:"mode"`
		Roles      []string `json:"roles"`
		State      string   `json:"state"`
		Ready      bool     `json:"ready"`
		Predicates []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
		} `json:"predicates"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, b)
	}
	if rec.Mode != "normal" || len(rec.Roles) != 1 || rec.Roles[0] != "R" || rec.State != "ready" || !rec.Ready {
		t.Fatalf("receiver readiness = %s", b)
	}
	byName := map[string]bool{}
	for _, p := range rec.Predicates {
		byName[p.Name] = p.OK
		if p.Result != "pass" {
			t.Fatalf("predicate %s result = %q, want pass", p.Name, p.Result)
		}
	}
	for _, name := range []string{"mode_normal", "clock_synchronized", "receiver_loaded", "protection_audited"} {
		if !byName[name] {
			t.Fatalf("ready predicate %s missing/false: %s", name, b)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func TestConfigurationRefusalRecordsReasonAndLeavesNoReadiness(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	// Switches on with no manifest is a configuration refusal.
	n.cfg.DelegationPolicyEnabled = true
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	// A stale ready file from a crashed process must not survive a refusal.
	if err := os.MkdirAll(filepath.Join(n.dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ReadyPath(n.dir), []byte(`{"stale":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), n.dir, "test", io.Discard)
	if err == nil || !errors.Is(err, ErrConfig) {
		t.Fatalf("refused start error = %v, want ErrConfig", err)
	}
	if _, serr := os.Stat(ReadyPath(n.dir)); !os.IsNotExist(serr) {
		t.Fatalf("stale ready.json survived refused configuration: %v", serr)
	}
	rec, ok := service.ReadConfigRefusalRecord(n.dir)
	if !ok || rec.Exit != service.ExitConfigError || !strings.Contains(rec.Reason, "storage_integrity_failure") {
		t.Fatalf("refusal record = %+v ok=%v", rec, ok)
	}
}

// Blocker 4: a refused second start with an invalid configuration happens
// before lock acquisition and must not erase or modify the running daemon's
// ready.json or refusal file.
func TestRefusedSecondStartWithInvalidConfigPreservesRunningDaemonFiles(t *testing.T) {
	listen := freeAddr(t)
	dir := batch29Node(t, listen)
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	readyBefore, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	readyInfo, err := os.Stat(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	// Seed a daemon-owned refusal record so the second start's failure to modify
	// it is observable too.
	refusalPath := service.ConfigRefusalPath(dir)
	refusalBefore := []byte(`{"reason":"sentinel-running-daemon-refusal","at":"2026-01-01T00:00:00Z"}`)
	if err := os.WriteFile(refusalPath, refusalBefore, 0o644); err != nil {
		t.Fatal(err)
	}
	markerBefore, err := os.ReadFile(service.RunMarkerPath(dir))
	if err != nil {
		t.Fatalf("running daemon marker: %v", err)
	}
	// Malformed config fails at config.Load, before lock acquisition.
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{broken config"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = Run(context.Background(), dir, "test", io.Discard)
	if err == nil || !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid second start = %v, want ErrConfig", err)
	}
	readyAfter, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatalf("running daemon's ready.json disappeared: %v", err)
	}
	if string(readyAfter) != string(readyBefore) {
		t.Fatal("refused second start modified the running daemon's ready.json")
	}
	readyInfoAfter, err := os.Stat(ReadyPath(dir))
	if err != nil || !readyInfoAfter.ModTime().Equal(readyInfo.ModTime()) {
		t.Fatalf("refused second start rewrote ready.json: %v", err)
	}
	refusalAfter, err := os.ReadFile(refusalPath)
	if err != nil || string(refusalAfter) != string(refusalBefore) {
		t.Fatalf("refused second start modified the refusal record: %v %q", err, refusalAfter)
	}
	markerAfter, err := os.ReadFile(service.RunMarkerPath(dir))
	if err != nil || string(markerAfter) != string(markerBefore) {
		t.Fatalf("refused second start modified the running daemon's marker: %v", err)
	}
	if err := d.stop(); err != nil {
		t.Fatalf("running daemon stop: %v", err)
	}
}

// Clock reader failure must publish ready=false with the clock predicate failing
// in the daemon's readiness file, and live/summary while the daemon holds the
// lock must report that runtime ready state.
func TestDaemonClockReaderFailureReadiness(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 2000
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return 0, 0, errors.New("injected clock reader failure")
	}, true)
	defer restoreClock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("ready.json did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	type liveRep struct {
		Ready      bool   `json:"ready"`
		State      string `json:"state"`
		Source     string `json:"source"`
		Predicates []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
		} `json:"predicates"`
	}
	check := func(t *testing.T, what string, r liveRep) {
		t.Helper()
		if r.Ready || r.State != "not_ready" {
			t.Fatalf("%s readiness = %v/%q, want false/not_ready", what, r.Ready, r.State)
		}
		found := false
		for _, p := range r.Predicates {
			if p.Name == "clock_synchronized" {
				found = true
				if p.OK || p.Result != "fail" {
					t.Fatalf("%s clock predicate = %v/%q, want false/fail", what, p.OK, p.Result)
				}
			}
		}
		if !found {
			t.Fatalf("%s missing clock_synchronized predicate", what)
		}
	}
	var rec struct {
		Ready      bool   `json:"ready"`
		State      string `json:"state"`
		Predicates []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
		} `json:"predicates"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, b)
	}
	check(t, "ready.json", liveRep{Ready: rec.Ready, State: rec.State, Predicates: rec.Predicates})
	wantSource := "disk"
	if daemonRuntimeReadyAvailable(n.dir) {
		wantSource = "runtime"
	}
	live, err := delegationcheck.Live(n.dir)
	if err != nil {
		t.Fatalf("live: %v", err)
	}
	if live.Source != wantSource {
		t.Fatalf("live source = %q, want %s: %+v", live.Source, wantSource, live)
	}
	check(t, "live", liveRep{Ready: live.Ready, State: live.State, Source: live.Source, Predicates: func() []struct {
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Result string `json:"result"`
	} {
		out := make([]struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
		}, len(live.Predicates))
		for i, p := range live.Predicates {
			out[i] = struct {
				Name   string `json:"name"`
				OK     bool   `json:"ok"`
				Result string `json:"result"`
			}{p.Name, p.OK, p.Result}
		}
		return out
	}()})
	sum, err := delegationcheck.Summary(n.dir)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Ready || sum.ReadyState != "not_ready" || sum.Readiness == nil || sum.Readiness.Source != wantSource {
		t.Fatalf("summary readiness = ready %v state %q readiness %+v, want source %s", sum.Ready, sum.ReadyState, sum.Readiness, wantSource)
	}
	liveSum := liveRep{Ready: sum.Readiness.Ready, State: sum.Readiness.State, Source: sum.Readiness.Source}
	for _, p := range sum.Readiness.Predicates {
		liveSum.Predicates = append(liveSum.Predicates, struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
		}{p.Name, p.OK, p.Result})
	}
	check(t, "summary", liveSum)
	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

// When a running daemon owns the lock, live readiness and summary prefer its
// runtime ready.json over re-deriving predicates from on-disk configuration.
func TestLiveReadinessPrefersRunningDaemonRuntimeReadyFile(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 2000
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	forceClockSynchronized(t, true)
	restoreLiveClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreLiveClock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("ready.json did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var ready struct {
		Ready bool `json:"ready"`
	}
	raw, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil || json.Unmarshal(raw, &ready) != nil || !ready.Ready {
		t.Fatalf("runtime ready.json = %s (%v)", raw, err)
	}
	// Change switches on disk so a disk re-derivation would say not ready; the
	// running daemon still serves the configuration it loaded.
	diskCfg := *n.cfg
	diskCfg.DelegationReceiverEnabled = false
	diskCfg.DelegationClockEnabled = false
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), &diskCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	runtimeSupported := daemonRuntimeReadyAvailable(n.dir)
	live, err := delegationcheck.Live(n.dir)
	if err != nil {
		t.Fatalf("live: %v", err)
	}
	if runtimeSupported {
		if !live.Ready || live.Source != "runtime" {
			t.Fatalf("live after config change = ready %v source %q, want runtime ready", live.Ready, live.Source)
		}
	} else if live.Ready || live.Source != "disk" || live.State != "not_ready" {
		t.Fatalf("live after config change without lock ownership = ready %v state %q source %q, want disk fallback not_ready",
			live.Ready, live.State, live.Source)
	}
	sum, err := delegationcheck.Summary(n.dir)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if runtimeSupported {
		if !sum.Ready || sum.ReadyState != "ready" || sum.Readiness == nil || sum.Readiness.Source != "runtime" {
			t.Fatalf("summary after config change = ready %v state %q readiness %+v", sum.Ready, sum.ReadyState, sum.Readiness)
		}
	} else if sum.Ready || sum.ReadyState != "not_ready" || sum.Readiness == nil || sum.Readiness.Source != "disk" {
		t.Fatalf("summary after config change without lock ownership = ready %v state %q readiness %+v, want disk fallback not_ready",
			sum.Ready, sum.ReadyState, sum.Readiness)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

// Blocker 1: live clock sampling must use the effective uncertainty threshold
// captured at startup in run/ready.json, not a threshold reloaded from disk. A
// receiver started with 100 ms must fail live readiness when the actual clock
// check exceeds 100 ms even if the on-disk config is changed to 2000 ms.
func TestLiveReadinessUsesStartupClockUncertaintyAfterConfigChange(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 100
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	var maxError atomic.Int64
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return 0, time.Duration(maxError.Load()), nil
	}, true)
	defer restoreClock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("ready.json did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}
	raw, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	var ready struct {
		Ready              bool `json:"ready"`
		ClockUncertaintyMS int  `json:"clock_uncertainty_ms"`
	}
	if err := json.Unmarshal(raw, &ready); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, raw)
	}
	if !ready.Ready || ready.ClockUncertaintyMS != 100 {
		t.Fatalf("startup ready.json = %s, want ready with clock_uncertainty_ms=100", raw)
	}

	// Change the on-disk threshold to 2000 ms; the running daemon's captured
	// startup threshold remains 100 ms. The actual check now reports 500 ms,
	// which passes 2000 ms but fails the captured 100 ms threshold.
	diskCfg := *n.cfg
	diskCfg.DelegationClockUncertaintyMS = 2000
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), &diskCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	maxError.Store(int64(500 * time.Millisecond))
	runtimeSupported := daemonRuntimeReadyAvailable(n.dir)
	wantSource := "disk"
	if runtimeSupported {
		wantSource = "runtime"
	}
	live, err := delegationcheck.Live(n.dir)
	if err != nil {
		t.Fatalf("live: %v", err)
	}
	if runtimeSupported {
		if live.Source != wantSource || live.Ready || live.State != "not_ready" {
			t.Fatalf("live after config change = source %q ready %v state %q, want runtime not_ready: %+v",
				live.Source, live.Ready, live.State, live)
		}
	} else if live.Source != wantSource || !live.Ready || live.State != "ready" {
		t.Fatalf("live after config change without lock ownership = source %q ready %v state %q, want disk ready: %+v",
			live.Source, live.Ready, live.State, live)
	}
	found := false
	for _, p := range live.Predicates {
		if p.Name != "clock_synchronized" {
			continue
		}
		found = true
		if runtimeSupported {
			if p.OK || p.Result != "fail" {
				t.Fatalf("clock predicate after config change = %+v, want fail", p)
			}
		} else if !p.OK || p.Result != "pass" {
			t.Fatalf("clock predicate after config change without lock ownership = %+v, want disk pass", p)
		}
	}
	if !found {
		t.Fatalf("missing clock_synchronized predicate: %+v", live)
	}
	sum, err := delegationcheck.Summary(n.dir)
	if runtimeSupported {
		if err != nil || sum.Ready || sum.ReadyState != "not_ready" || sum.Readiness == nil || sum.Readiness.Source != wantSource {
			t.Fatalf("summary after config change = %+v, %v", sum, err)
		}
	} else if err != nil || !sum.Ready || sum.ReadyState != "ready" || sum.Readiness == nil || sum.Readiness.Source != wantSource {
		t.Fatalf("summary after config change without lock ownership = %+v, %v", sum, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

// Blocker 1: a daemon that starts with a synchronized clock and later loses
// the clock reader must be reported not ready by live check, summary, and the
// daemon's protected summary endpoint on the very next request. run/ready.json
// remains the documented startup snapshot and is not rewritten.
func TestDaemonClockReaderFailureAfterStartupLiveReadiness(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleReceiver)
	n.cfg.DelegationPolicyEnabled = true
	n.cfg.ProtectionEnabled = true
	n.cfg.DelegationReceiverEnabled = true
	n.cfg.DelegationClockEnabled = true
	n.cfg.DelegationClockUncertaintyMS = 2000
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	var failClock atomic.Bool
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		if failClock.Load() {
			return 0, 0, errors.New("injected post-start clock reader failure")
		}
		return 0, 0, nil
	}, true)
	defer restoreClock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("daemon exited before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("ready.json did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}

	type readiness struct {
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
	check := func(t *testing.T, what string, r readiness, wantReady bool) {
		t.Helper()
		wantState := "not_ready"
		if wantReady {
			wantState = "ready"
		}
		if r.Ready != wantReady || r.State != wantState {
			t.Fatalf("%s readiness = ready %v state %q, want %v/%s (%+v)", what, r.Ready, r.State, wantReady, wantState, r)
		}
		found := false
		for _, p := range r.Predicates {
			if p.Name != "clock_synchronized" {
				continue
			}
			found = true
			if wantReady {
				if !p.OK || p.Result != "pass" {
					t.Fatalf("%s clock predicate = %+v, want pass", what, p)
				}
			} else if p.OK || p.Result != "fail" || !strings.Contains(p.Detail, "injected post-start clock reader failure") {
				t.Fatalf("%s clock predicate = %+v, want fail with reader error", what, p)
			}
		}
		if !found {
			t.Fatalf("%s missing clock_synchronized predicate: %+v", what, r)
		}
	}
	fromLive := func(r *delegationcheck.LiveReport) readiness {
		out := readiness{Ready: r.Ready, State: r.State, Source: r.Source}
		for _, p := range r.Predicates {
			out.Predicates = append(out.Predicates, struct {
				Name   string `json:"name"`
				OK     bool   `json:"ok"`
				Result string `json:"result"`
				Detail string `json:"detail"`
			}{p.Name, p.OK, p.Result, p.Detail})
		}
		return out
	}

	// Startup snapshot and live views start ready.
	rawReady, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	var startup readiness
	if err := json.Unmarshal(rawReady, &startup); err != nil {
		t.Fatalf("ready.json: %v\n%s", err, rawReady)
	}
	if !startup.Ready || startup.State != "ready" {
		t.Fatalf("startup snapshot not ready: %s", rawReady)
	}
	wantSource := "disk"
	if daemonRuntimeReadyAvailable(n.dir) {
		wantSource = "runtime"
	}
	live, err := delegationcheck.Live(n.dir)
	if err != nil {
		t.Fatalf("live before failure: %v", err)
	}
	if live.Source != wantSource {
		t.Fatalf("live source = %q, want %s: %+v", live.Source, wantSource, live)
	}
	check(t, "live before failure", fromLive(live), true)
	sum, err := delegationcheck.Summary(n.dir)
	if err != nil || sum.Readiness == nil {
		t.Fatalf("summary before failure: %+v, %v", sum, err)
	}
	if sum.Readiness.Source != wantSource {
		t.Fatalf("summary source = %q, want %s", sum.Readiness.Source, wantSource)
	}
	check(t, "summary before failure", fromLive(sum.Readiness), true)

	// The daemon's own protected summary endpoint agrees before failure.
	cl, err := localapi.NewClient(n.dir)
	if err != nil {
		t.Fatal(err)
	}
	cl.HTTP.Timeout = 5 * time.Second
	var apiSummary struct {
		Ready      bool      `json:"ready"`
		ReadyState string    `json:"ready_state"`
		Readiness  readiness `json:"readiness"`
	}
	getSummary := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			err := cl.Do("GET", "/local/v1/protected/summary", nil, &apiSummary)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("daemon protected summary: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	getSummary()
	if !apiSummary.Ready || apiSummary.ReadyState != "ready" {
		t.Fatalf("daemon summary before failure = %v/%q, want true/ready", apiSummary.Ready, apiSummary.ReadyState)
	}
	check(t, "daemon summary before failure", apiSummary.Readiness, true)

	// Lose clock synchronization after successful startup.
	failClock.Store(true)
	live, err = delegationcheck.Live(n.dir)
	if err != nil {
		t.Fatalf("live after failure: %v", err)
	}
	if live.Source != wantSource {
		t.Fatalf("live after failure source = %q, want %s", live.Source, wantSource)
	}
	check(t, "live after failure", fromLive(live), false)
	sum, err = delegationcheck.Summary(n.dir)
	if err != nil || sum.Ready || sum.ReadyState != "not_ready" || sum.Readiness == nil {
		t.Fatalf("summary after failure = %+v, %v", sum, err)
	}
	check(t, "summary after failure", fromLive(sum.Readiness), false)

	// The daemon's own protected summary endpoint reflects the same live state.
	getSummary()
	if apiSummary.Ready || apiSummary.ReadyState != "not_ready" {
		t.Fatalf("daemon summary readiness = %v/%q, want false/not_ready", apiSummary.Ready, apiSummary.ReadyState)
	}
	check(t, "daemon summary after failure", apiSummary.Readiness, false)

	// The startup readiness snapshot stays as published (section 9.5): it is
	// the startup view, not refreshed on later clock changes.
	rawAfter, err := os.ReadFile(ReadyPath(n.dir))
	if err != nil {
		t.Fatal(err)
	}
	var snapshotAfter readiness
	if err := json.Unmarshal(rawAfter, &snapshotAfter); err != nil {
		t.Fatal(err)
	}
	if !snapshotAfter.Ready || snapshotAfter.State != "ready" {
		t.Fatalf("startup ready.json unexpectedly mutated: %s", rawAfter)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("daemon stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

// Policy temporal validity is re-evaluated for every provisioned role: an
// issuer, receiver or combined node reports not_ready after expiration and
// ready once the policy window becomes valid without a restart, matching disk
// derivation, while service-loaded predicates stay independent of temporal
// validity.
func TestDaemonPolicyValidityTransitionsAllRoles(t *testing.T) {
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	for _, tc := range []struct {
		name  string
		roles []delegationprovisioning.Role
	}{
		{"issuer", []delegationprovisioning.Role{delegationprovisioning.RoleIssuer}},
		{"receiver", []delegationprovisioning.Role{delegationprovisioning.RoleReceiver}},
		{"combined", []delegationprovisioning.Role{delegationprovisioning.RoleIssuer, delegationprovisioning.RoleReceiver}},
		{"sender+issuer+receiver", []delegationprovisioning.Role{
			delegationprovisioning.RoleSender, delegationprovisioning.RoleIssuer, delegationprovisioning.RoleReceiver,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newProvisioningNode(t, "n1")
			n.provision(t, tc.roles...)
			for _, role := range tc.roles {
				if role == delegationprovisioning.RoleSender {
					n.activateSender(t)
				}
			}
			n.cfg.DelegationPolicyEnabled = true
			n.cfg.ProtectionEnabled = true
			for _, role := range tc.roles {
				switch role {
				case delegationprovisioning.RoleIssuer:
					n.cfg.DelegationIssuerEnabled = true
					n.cfg.DelegationStatusEnabled = true
				case delegationprovisioning.RoleReceiver:
					n.cfg.DelegationReceiverEnabled = true
					n.cfg.DelegationClockEnabled = true
					n.cfg.DelegationClockUncertaintyMS = 2000
				}
			}
			if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
				t.Fatal(err)
			}
			issued, err := ids.Parse(n.policy.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			notAfter, err := ids.Parse(n.policy.NotAfter)
			if err != nil {
				t.Fatal(err)
			}
			var eval atomic.Int64
			eval.Store(issued.Add(-10 * time.Minute).UnixNano())
			restoreNow := delegationcheck.SetNowForTest(func() time.Time {
				return time.Unix(0, eval.Load()).UTC()
			})
			defer restoreNow()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Run(ctx, n.dir, "test", io.Discard) }()
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := os.Stat(ReadyPath(n.dir)); err == nil {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("daemon exited before ready: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("ready.json did not appear")
				}
				time.Sleep(20 * time.Millisecond)
			}
			defer func() {
				cancel()
				select {
				case err := <-done:
					if err != nil && !strings.Contains(err.Error(), "context canceled") {
						t.Fatalf("daemon stop: %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("daemon did not stop")
				}
			}()

			wantSource := "disk"
			if daemonRuntimeReadyAvailable(n.dir) {
				wantSource = "runtime"
			}
			assertReadiness := func(what string, wantReady bool, wantDetail string) {
				t.Helper()
				check := func(view string, rep *delegationcheck.LiveReport) {
					t.Helper()
					wantState := "not_ready"
					if wantReady {
						wantState = "ready"
					}
					if rep.Ready != wantReady || rep.State != wantState {
						t.Fatalf("%s %s = ready %v state %q, want %v/%s (%+v)",
							what, view, rep.Ready, rep.State, wantReady, wantState, rep)
					}
					pi := -1
					for i, p := range rep.Predicates {
						if p.Name == "policy_current" {
							pi = i
						}
						switch p.Name {
						case "caller_activation_verified", "issuer_loaded", "status_loaded", "receiver_loaded":
							if !p.OK || p.Result != "pass" {
								t.Fatalf("%s %s %s = %+v, want pass independently of temporal validity", what, view, p.Name, p)
							}
						}
					}
					if pi < 0 {
						t.Fatalf("%s %s has no policy_current predicate: %+v", what, view, rep)
					}
					p := rep.Predicates[pi]
					if p.OK != wantReady {
						t.Fatalf("%s %s policy_current = %+v, want ok=%v", what, view, p, wantReady)
					}
					if wantDetail != "" && !strings.Contains(p.Detail, wantDetail) {
						t.Fatalf("%s %s policy_current detail = %q, want %q", what, view, p.Detail, wantDetail)
					}
				}
				live, err := delegationcheck.Live(n.dir)
				if err != nil {
					t.Fatalf("%s live: %v", what, err)
				}
				if live.Source != wantSource {
					t.Fatalf("%s live source = %q, want %s", what, live.Source, wantSource)
				}
				check("live", live)
				disk, err := delegationcheck.LiveWithOptions(n.dir, delegationcheck.LiveOptions{DiskOnly: true})
				if err != nil {
					t.Fatalf("%s disk: %v", what, err)
				}
				if disk.Source != "disk" {
					t.Fatalf("%s disk source = %q, want disk", what, disk.Source)
				}
				check("disk", disk)
				sum, err := delegationcheck.Summary(n.dir)
				if err != nil {
					t.Fatalf("%s summary: %v", what, err)
				}
				if sum.Readiness == nil || sum.Readiness.Source != wantSource {
					t.Fatalf("%s summary readiness source = %+v, want %s", what, sum.Readiness, wantSource)
				}
				check("summary", sum.Readiness)
			}

			assertReadiness("before issued_at", false, "policy not yet valid")
			eval.Store(issued.Add(time.Minute).UnixNano())
			assertReadiness("inside window", true, "")
			eval.Store(notAfter.Add(time.Minute).UnixNano())
			assertReadiness("after expiration", false, "policy expired")
		})
	}
}

// Ready and refusal files must never carry secret sentinel values from keys or
// bearers.
func TestReadyAndRefusalFilesNoSentinelLeak(t *testing.T) {
	sentinels := func(dir string) []string {
		var out []string
		for _, path := range []string{
			filepath.Join(dir, "keys", "node.ed25519"),
			filepath.Join(dir, "run", "api.token"),
		} {
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			out = append(out, string(raw), strings.TrimSpace(string(raw)))
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if len(line) >= 24 && !strings.HasPrefix(line, "-----") {
					out = append(out, line[:24])
				}
			}
		}
		return out
	}
	scan := func(what string, raw []byte, secrets []string) {
		t.Helper()
		for _, s := range secrets {
			if s != "" && strings.Contains(string(raw), s) {
				t.Fatalf("%s leaked sentinel %q: %s", what, s, raw)
			}
		}
	}

	listen := freeAddr(t)
	dir := batch29Node(t, listen)
	d := startDaemonForTest(t, dir)
	d.waitForFile(ReadyPath(dir), 10*time.Second)
	readyRaw, err := os.ReadFile(ReadyPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	secrets := sentinels(dir)
	if len(secrets) == 0 {
		t.Fatal("test fixture produced no secret sentinels")
	}
	scan("ready.json", readyRaw, secrets)
	if err := d.stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}

	// Refusal file path.
	refDir := batch29Node(t, freeAddr(t))
	if err := os.MkdirAll(filepath.Join(refDir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refDir, "run", "api.token"), []byte("SENTINEL-REFUSAL-BEARER-1a2b3c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refDir, "config.json"), []byte("{broken config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), refDir, "test", io.Discard); err == nil || !errors.Is(err, ErrConfig) {
		t.Fatalf("refused start = %v, want ErrConfig", err)
	}
	refusalRaw, err := os.ReadFile(service.ConfigRefusalPath(refDir))
	if err != nil {
		t.Fatalf("config_refusal.json: %v", err)
	}
	refSecrets := sentinels(refDir)
	refSecrets = append(refSecrets, "SENTINEL-REFUSAL-BEARER-1a2b3c")
	scan("config_refusal.json", refusalRaw, refSecrets)
}
