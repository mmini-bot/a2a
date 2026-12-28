package delegationcheck

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/service"
)

func newLiveTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := config.Init(dir, &config.Config{NodeID: "n1", APIAddr: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Init(dir, "n1"); err != nil {
		t.Fatal(err)
	}
	return dir
}

func syncClockForLiveTest(t *testing.T) func() {
	t.Helper()
	restore := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	t.Cleanup(restore)
	return restore
}

func validRuntimeReadyRecord(t *testing.T, dir string, pid int, started time.Time, mode string, roles []string) runtimeReadyRecord {
	t.Helper()
	var preds []Predicate
	switch mode {
	case string(delegationprovisioning.ModeNormal):
		preds = []Predicate{predPass("mode_normal"), predPass("clock_synchronized")}
		if len(roles) > 0 {
			preds = append(preds, predPass("policy_current"))
		}
		for _, r := range roles {
			switch r {
			case "S":
				preds = append(preds, predPass("caller_activation_verified"))
			case "I":
				preds = append(preds, predPass("issuer_loaded"), predPass("status_loaded"), predPass("protection_audited"))
			case "R":
				preds = append(preds, predPass("receiver_loaded"), predPass("protection_audited"))
			}
		}
	default:
		preds = []Predicate{}
	}
	roles = append([]string{}, roles...)
	rep := &LiveReport{Version: ReportVersion, Mode: mode, Roles: roles, Ready: true, State: "ready", Predicates: preds, Source: "disk"}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := runtimeReadyRecord{
		Version: ReportVersion, PID: pid, Started: started.UTC().Format(time.RFC3339),
		DataDir: abs, APIAddr: "127.0.0.1:1", At: now.Format(time.RFC3339),
		Mode: mode, Roles: roles, State: "ready", Ready: true,
		Predicates: preds, Readiness: rep,
		ClockUncertaintyMS: int(delegationclock.MaxUncertainty / time.Millisecond),
	}
	if mode == string(delegationprovisioning.ModeNormal) && len(roles) > 0 {
		rec.PolicyIssuedAt = ids.Format(now.Add(-time.Hour))
		rec.PolicyNotAfter = ids.Format(now.Add(time.Hour))
	}
	return rec
}

func writeReadyRecord(t *testing.T, dir string, rec any) {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func holdDataDirLock(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := config.AcquireLock(filepath.Join(dir, "run", "daemon.lock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lock.Release)
}

// runtimeReadyLockOwnerAvailable reports whether this platform exposes the
// exclusive flock holder for the test's daemon lock. Platforms without that
// capability must fall back to disk derivation instead of trusting ready.json.
func runtimeReadyLockOwnerAvailable(dir string) bool {
	holder, known := config.LockHolderPID(filepath.Join(dir, "run", "daemon.lock"))
	return known && holder == os.Getpid()
}

func TestLiveRuntimeReadyRecordStrictValidation(t *testing.T) {
	syncClockForLiveTest(t)
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	disk, err := Live(dir)
	if err != nil || disk.Source != "disk" || disk.Mode != "unprovisioned" || !disk.Ready {
		t.Fatalf("baseline disk readiness = %+v, %v", disk, err)
	}
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	runtimeSupported := runtimeReadyLockOwnerAvailable(dir)
	// A well-formed runtime record for a live process is accepted where lock
	// ownership is available; otherwise the runtime record must fall back to
	// disk derivation.
	writeReadyRecord(t, dir, validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"}))
	live, err := Live(dir)
	if runtimeSupported {
		if err != nil || live.Source != "runtime" || live.Mode != "normal" || !live.Ready {
			t.Fatalf("valid runtime record = %+v, %v", live, err)
		}
	} else if err != nil || live.Source != "disk" || live.Mode != "unprovisioned" || live.Ready != disk.Ready {
		t.Fatalf("valid runtime record without lock ownership = %+v, %v; want disk fallback", live, err)
	}

	fallback := func(t *testing.T, what string) {
		t.Helper()
		got, err := Live(dir)
		if err != nil {
			t.Fatalf("%s: live: %v", what, err)
		}
		if got.Source != "disk" || got.Mode != "unprovisioned" || got.Ready != disk.Ready {
			t.Fatalf("%s: trusted invalid runtime record: %+v", what, got)
		}
	}

	t.Run("stale started timestamp for live pid", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started.Add(-time.Hour), "normal", []string{"R"})
		writeReadyRecord(t, dir, rec)
		fallback(t, "pid reuse")
	})
	t.Run("dead pid", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, 1<<30, started, "normal", []string{"R"})
		writeReadyRecord(t, dir, rec)
		fallback(t, "dead pid")
	})
	t.Run("minimal legacy pid and ready only", func(t *testing.T) {
		writeReadyRecord(t, dir, map[string]any{"pid": os.Getpid(), "started": started.UTC().Format(time.RFC3339), "ready": true})
		fallback(t, "minimal record")
	})
	t.Run("missing version", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.Version = 0
		writeReadyRecord(t, dir, rec)
		fallback(t, "missing version")
	})
	t.Run("invalid mode", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.Mode = "bogus"
		rec.Readiness.Mode = "bogus"
		writeReadyRecord(t, dir, rec)
		fallback(t, "invalid mode")
	})
	t.Run("state mismatch", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.State = "not_ready"
		rec.Readiness.State = "not_ready"
		writeReadyRecord(t, dir, rec)
		fallback(t, "state mismatch")
	})
	t.Run("empty predicates for normal mode", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.Predicates = []Predicate{}
		rec.Readiness.Predicates = []Predicate{}
		writeReadyRecord(t, dir, rec)
		fallback(t, "missing predicates")
	})
	t.Run("predicate result mismatch", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.Predicates[1].Result = "fail"
		rec.Readiness.Predicates[1].Result = "fail"
		writeReadyRecord(t, dir, rec)
		fallback(t, "predicate mismatch")
	})
	t.Run("nested readiness disagrees with top level", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.Ready = false
		rec.State = "not_ready"
		rec.Reason = "tampered"
		writeReadyRecord(t, dir, rec)
		fallback(t, "nested mismatch")
	})
	t.Run("normal mode with empty roles", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{})
		writeReadyRecord(t, dir, rec)
		fallback(t, "empty roles")
	})
	t.Run("non-canonical role order", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R", "I"})
		writeReadyRecord(t, dir, rec)
		fallback(t, "non-canonical roles")
	})
	t.Run("passing sender without policy validity timestamps", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"S"})
		rec.PolicyIssuedAt, rec.PolicyNotAfter = "", ""
		writeReadyRecord(t, dir, rec)
		fallback(t, "missing sender policy window")
	})
	t.Run("normal mode without startup clock uncertainty", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.ClockUncertaintyMS = 0
		writeReadyRecord(t, dir, rec)
		fallback(t, "missing clock uncertainty")
	})
	t.Run("duplicate JSON member", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		dup := strings.Replace(string(raw), `"v":1`, `"v":1,"v":1`, 1)
		if dup == string(raw) {
			t.Fatalf("could not inject duplicate member into %s", raw)
		}
		if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), []byte(dup), 0o644); err != nil {
			t.Fatal(err)
		}
		fallback(t, "duplicate member")
	})
	t.Run("case-conflicting top-level JSON member", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		conflict := strings.Replace(string(raw), `"clock_uncertainty_ms":`, `"clock_uncertainty_ms":100,"CLOCK_UNCERTAINTY_MS":`, 1)
		if conflict == string(raw) {
			t.Fatalf("could not inject case-conflicting member into %s", raw)
		}
		if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), []byte(conflict), 0o644); err != nil {
			t.Fatal(err)
		}
		fallback(t, "case-conflicting top-level member")
	})
	t.Run("case-conflicting nested JSON member", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		conflict := strings.Replace(string(raw), `"name":"mode_normal"`, `"name":"mode_normal","Name":"mode_normal"`, 1)
		if conflict == string(raw) {
			t.Fatalf("could not inject nested case-conflicting member into %s", raw)
		}
		if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), []byte(conflict), 0o644); err != nil {
			t.Fatal(err)
		}
		fallback(t, "case-conflicting nested member")
	})
	t.Run("unknown field", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		m := map[string]any{}
		raw, _ := json.Marshal(rec)
		_ = json.Unmarshal(raw, &m)
		m["unexpected"] = true
		writeReadyRecord(t, dir, m)
		fallback(t, "unknown field")
	})
	t.Run("wrong data directory", func(t *testing.T) {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		rec.DataDir = "/nonexistent/other-dir"
		writeReadyRecord(t, dir, rec)
		fallback(t, "wrong data dir")
	})
	t.Run("live lock holder without a valid daemon record", func(t *testing.T) {
		if err := os.Remove(filepath.Join(dir, "run", "ready.json")); err != nil {
			t.Fatal(err)
		}
		fallback(t, "missing record")
	})
	// Blocker 2: ready (both document and nested report) and predicate ok must
	// be explicit non-null booleans. A coherent not-ready record would decode
	// a missing or null bool as false and pass semantic validation if the
	// schema did not require the member, so every case falls back to disk.
	notReady := func() runtimeReadyRecord {
		rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
		i := -1
		for j := range rec.Predicates {
			if rec.Predicates[j].Name == "receiver_loaded" {
				i = j
				break
			}
		}
		if i < 0 {
			t.Fatal("fixture has no receiver_loaded predicate")
		}
		rec.Predicates[i] = predFail("receiver_loaded", "injected receiver unavailable")
		rec.Ready = false
		rec.State = "not_ready"
		rec.Reason = "receiver_loaded: injected receiver unavailable"
		rec.Readiness.Predicates = append([]Predicate{}, rec.Predicates...)
		rec.Readiness.Ready = false
		rec.Readiness.State = "not_ready"
		rec.Readiness.Reason = rec.Reason
		return rec
	}
	writeReadyRecord(t, dir, notReady())
	if got, err := Live(dir); runtimeSupported {
		if err != nil || got.Source != "runtime" || got.Ready || got.State != "not_ready" {
			t.Fatalf("coherent not-ready runtime fixture = %+v, %v", got, err)
		}
	} else {
		fallback(t, "coherent not-ready runtime fixture without lock ownership")
	}
	writeMutated := func(t *testing.T, rec runtimeReadyRecord, mutate func(doc, readiness map[string]any)) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		readiness, ok := doc["readiness"].(map[string]any)
		if !ok {
			t.Fatalf("fixture has no nested readiness object: %s", raw)
		}
		mutate(doc, readiness)
		writeReadyRecord(t, dir, doc)
	}
	firstPredicate := func(doc map[string]any) map[string]any {
		preds, ok := doc["predicates"].([]any)
		if !ok || len(preds) == 0 {
			t.Fatalf("fixture has no predicates array: %v", doc["predicates"])
		}
		p, ok := preds[0].(map[string]any)
		if !ok {
			t.Fatalf("fixture predicate is not an object: %v", preds[0])
		}
		return p
	}
	for _, tc := range []struct {
		name   string
		mutate func(doc, readiness map[string]any)
	}{
		{"omitted document ready", func(doc, _ map[string]any) { delete(doc, "ready") }},
		{"null document ready", func(doc, _ map[string]any) { doc["ready"] = nil }},
		{"omitted nested ready", func(_, readiness map[string]any) { delete(readiness, "ready") }},
		{"null nested ready", func(_, readiness map[string]any) { readiness["ready"] = nil }},
		{"omitted document predicate ok", func(doc, _ map[string]any) { delete(firstPredicate(doc), "ok") }},
		{"null document predicate ok", func(doc, _ map[string]any) { firstPredicate(doc)["ok"] = nil }},
		{"omitted nested predicate ok", func(_, readiness map[string]any) {
			delete(firstPredicate(readiness), "ok")
		}},
		{"null nested predicate ok", func(_, readiness map[string]any) { firstPredicate(readiness)["ok"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeMutated(t, notReady(), tc.mutate)
			fallback(t, tc.name)
		})
	}
	// The nested readiness object itself must be present and non-null: an
	// omitted or null report must never be reconstructed from top-level fields.
	for _, tc := range []struct {
		name   string
		mutate func(doc map[string]any)
	}{
		{"omitted nested readiness object", func(doc map[string]any) { delete(doc, "readiness") }},
		{"null nested readiness object", func(doc map[string]any) { doc["readiness"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(notReady())
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			tc.mutate(doc)
			raw, err = json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeRuntimeReadyRecord(raw); err == nil {
				t.Fatalf("%s: decoder accepted invalid record: %s", tc.name, raw)
			}
			if err := os.WriteFile(filepath.Join(dir, "run", "ready.json"), raw, 0o644); err != nil {
				t.Fatal(err)
			}
			fallback(t, tc.name)
		})
	}
	// Restore the valid ready record for the remaining identity checks.
	writeReadyRecord(t, dir, validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"}))
	// Blocker 1: if the platform cannot establish who holds the lock, the
	// runtime record must not be trusted even though its PID and start time
	// match a live process.
	t.Run("lock ownership unavailable", func(t *testing.T) {
		old := lockHolderPID
		lockHolderPID = func(string) (int, bool) { return 0, false }
		defer func() { lockHolderPID = old }()
		fallback(t, "unknown lock owner")
	})
	t.Run("lock holder is not the recorded process", func(t *testing.T) {
		other := os.Getppid()
		otherStart, perr := service.ProcessStart(other)
		lockPath := filepath.Join(dir, "run", "daemon.lock")
		holder, known := config.LockHolderPID(lockPath)
		if perr != nil || !known || holder != os.Getpid() {
			t.Skip("platform cannot identify the flock holder; covered by process identity where available")
		}
		rec := validRuntimeReadyRecord(t, dir, other, otherStart, "normal", []string{"R"})
		writeReadyRecord(t, dir, rec)
		fallback(t, "holder mismatch")
	})
}

func TestLiveRuntimeClockResampledOnEveryRequest(t *testing.T) {
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	writeReadyRecord(t, dir, validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"}))
	if !runtimeReadyLockOwnerAvailable(dir) {
		live, err := Live(dir)
		if err != nil || live.Source != "disk" {
			t.Fatalf("runtime record without lock ownership = %+v, %v; want disk fallback", live, err)
		}
		return
	}

	synced := true
	restore := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		if !synced {
			return 0, 0, errors.New("injected post-start clock reader failure")
		}
		return 0, 0, nil
	}, true)
	defer restore()

	live, err := Live(dir)
	if err != nil || !live.Ready || live.Source != "runtime" {
		t.Fatalf("live before clock failure = %+v, %v", live, err)
	}
	synced = false
	live, err = Live(dir)
	if err != nil || live.Ready || live.State != "not_ready" || live.Source != "runtime" {
		t.Fatalf("live after clock failure = %+v, %v", live, err)
	}
	if p := live.Predicates[predicateIndex(live.Predicates, "clock_synchronized")]; p.OK || p.Result != "fail" ||
		!strings.Contains(p.Detail, "injected post-start clock reader failure") {
		t.Fatalf("clock predicate after failure = %+v", p)
	}
	if !strings.Contains(live.Reason, "clock_synchronized") {
		t.Fatalf("reason after clock failure = %q", live.Reason)
	}
	// Recovery of the reader is reflected on the next request too.
	synced = true
	live, err = Live(dir)
	if err != nil || !live.Ready || live.State != "ready" || live.Source != "runtime" {
		t.Fatalf("live after clock recovery = %+v, %v", live, err)
	}
}

func TestLiveRuntimePolicyValidityWindow(t *testing.T) {
	syncClockForLiveTest(t)
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		name     string
		issued   string
		notAfter string
		wantOK   bool
		wantText string
	}{
		{"inside window", ids.Format(now.Add(-time.Hour)), ids.Format(now.Add(time.Hour)), true, ""},
		{"expired after startup", ids.Format(now.Add(-2 * time.Hour)), ids.Format(now.Add(-time.Minute)), false, "policy expired"},
		{"not yet valid", ids.Format(now.Add(time.Hour)), ids.Format(now.Add(2 * time.Hour)), false, "policy not yet valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"S"})
			rec.PolicyIssuedAt, rec.PolicyNotAfter = tc.issued, tc.notAfter
			writeReadyRecord(t, dir, rec)
			if !runtimeReadyLockOwnerAvailable(dir) {
				live, err := Live(dir)
				if err != nil || live.Source != "disk" {
					t.Fatalf("runtime record without lock ownership = %+v, %v; want disk fallback", live, err)
				}
				return
			}
			live, err := Live(dir)
			if err != nil {
				t.Fatal(err)
			}
			p := live.Predicates[predicateIndex(live.Predicates, "policy_current")]
			if p.OK != tc.wantOK {
				t.Fatalf("policy_current = %+v, want ok=%v", p, tc.wantOK)
			}
			if p.OK != live.Ready {
				t.Fatalf("ready %v disagrees with policy predicate %+v", live.Ready, p)
			}
			if tc.wantText != "" && !strings.Contains(p.Detail, tc.wantText) {
				t.Fatalf("policy detail = %q, want %q", p.Detail, tc.wantText)
			}
		})
	}
}

func TestLiveRuntimeClockUsesCapturedStartupUncertainty(t *testing.T) {
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"R"})
	rec.ClockUncertaintyMS = 100
	writeReadyRecord(t, dir, rec)
	if !runtimeReadyLockOwnerAvailable(dir) {
		live, err := Live(dir)
		if err != nil || live.Source != "disk" {
			t.Fatalf("runtime record without lock ownership = %+v, %v; want disk fallback", live, err)
		}
		return
	}
	// A disk configuration change to a looser threshold must not affect live
	// sampling: the runtime record captured the effective startup threshold.
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationClockUncertaintyMS = 2000
	if _, err := writeConfigForTest(dir, cfg); err != nil {
		t.Fatal(err)
	}
	restore := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return 0, 500 * time.Millisecond, nil
	}, true)
	defer restore()
	live, err := Live(dir)
	if err != nil {
		t.Fatal(err)
	}
	if live.Source != "runtime" || live.Ready || live.State != "not_ready" {
		t.Fatalf("live with 100ms captured threshold = %+v, want runtime not_ready", live)
	}
	p := live.Predicates[predicateIndex(live.Predicates, "clock_synchronized")]
	if p.OK || p.Result != "fail" || !strings.Contains(p.Detail, "unsynchronized") {
		t.Fatalf("clock predicate = %+v, want unsynchronized failure", p)
	}
}

func TestLiveRuntimeSenderPolicyWindowTransition(t *testing.T) {
	syncClockForLiveTest(t)
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	issued := ids.Format(now.Add(time.Hour))
	notAfter := ids.Format(now.Add(2 * time.Hour))
	rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", []string{"S"})
	rec.PolicyIssuedAt, rec.PolicyNotAfter = issued, notAfter
	// Startup snapshot: temporal policy failure, structural activation passed.
	rec.Predicates[2] = predFail("policy_current", "policy not yet valid: issued_at "+issued+" is after now "+ids.Format(now))
	rec.Readiness.Predicates = append([]Predicate{}, rec.Predicates...)
	rec.Ready, rec.Readiness.Ready = false, false
	rec.State, rec.Readiness.State = "not_ready", "not_ready"
	rec.Reason, rec.Readiness.Reason = "policy_current: "+rec.Predicates[2].Detail, "policy_current: "+rec.Predicates[2].Detail
	writeReadyRecord(t, dir, rec)
	if !runtimeReadyLockOwnerAvailable(dir) {
		live, err := Live(dir)
		if err != nil || live.Source != "disk" {
			t.Fatalf("runtime record without lock ownership = %+v, %v; want disk fallback", live, err)
		}
		return
	}

	later := now.Add(90 * time.Minute)
	restore := SetNowForTest(func() time.Time { return later })
	defer restore()
	live, err := Live(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !live.Ready || live.State != "ready" || live.Source != "runtime" {
		t.Fatalf("live after policy becomes valid = %+v, want ready runtime", live)
	}
	for _, name := range []string{"policy_current", "caller_activation_verified"} {
		if p := live.Predicates[predicateIndex(live.Predicates, name)]; !p.OK || p.Result != "pass" {
			t.Fatalf("%s after transition = %+v, want pass", name, p)
		}
	}
	// Moving past the window fails temporal validity again without restart.
	SetNowForTest(func() time.Time { return now.Add(3 * time.Hour) })
	live, err = Live(dir)
	if err != nil {
		t.Fatal(err)
	}
	if live.Ready || live.State != "not_ready" {
		t.Fatalf("live after policy expires = %+v, want not_ready", live)
	}
	if p := live.Predicates[predicateIndex(live.Predicates, "caller_activation_verified")]; !p.OK {
		t.Fatalf("temporal expiry marked activation failed: %+v", p)
	}
}

func TestLiveRuntimePolicyWindowTransitionAllRoles(t *testing.T) {
	syncClockForLiveTest(t)
	dir := newLiveTestDir(t)
	holdDataDirLock(t, dir)
	started, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	issued := ids.Format(now.Add(time.Hour))
	notAfter := ids.Format(now.Add(2 * time.Hour))
	for _, roles := range [][]string{
		{"I"},
		{"R"},
		{"I", "R"},
		{"S", "I", "R"},
	} {
		t.Run(strings.Join(roles, "+"), func(t *testing.T) {
			rec := validRuntimeReadyRecord(t, dir, os.Getpid(), started, "normal", roles)
			rec.PolicyIssuedAt, rec.PolicyNotAfter = issued, notAfter
			pi := predicateIndex(rec.Predicates, "policy_current")
			if pi < 0 {
				t.Fatalf("runtime fixture for roles %v has no policy_current: %+v", roles, rec.Predicates)
			}
			rec.Predicates[pi] = predFail("policy_current", "policy not yet valid: issued_at "+issued+" is after now "+ids.Format(now))
			rec.Readiness.Predicates = append([]Predicate{}, rec.Predicates...)
			rec.Ready, rec.Readiness.Ready = false, false
			rec.State, rec.Readiness.State = "not_ready", "not_ready"
			rec.Reason, rec.Readiness.Reason = "policy_current: "+rec.Predicates[pi].Detail, "policy_current: "+rec.Predicates[pi].Detail
			writeReadyRecord(t, dir, rec)
			if !runtimeReadyLockOwnerAvailable(dir) {
				live, err := Live(dir)
				if err != nil || live.Source != "disk" {
					t.Fatalf("runtime record without lock ownership for roles %v = %+v, %v; want disk fallback", roles, live, err)
				}
				return
			}

			servicePredicates := []string{"caller_activation_verified", "issuer_loaded", "status_loaded", "receiver_loaded"}
			checkService := func(t *testing.T, live *LiveReport) {
				t.Helper()
				for _, name := range servicePredicates {
					i := predicateIndex(live.Predicates, name)
					if i < 0 {
						continue
					}
					if p := live.Predicates[i]; !p.OK || p.Result != "pass" {
						t.Fatalf("%s = %+v, want pass independently of policy temporal validity", name, p)
					}
				}
			}

			eval := now.Add(90 * time.Minute)
			restore := SetNowForTest(func() time.Time { return eval })
			defer restore()
			live, err := Live(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !live.Ready || live.State != "ready" || live.Source != "runtime" {
				t.Fatalf("live after policy becomes valid for roles %v = %+v, want ready runtime", roles, live)
			}
			if p := live.Predicates[predicateIndex(live.Predicates, "policy_current")]; !p.OK || p.Result != "pass" {
				t.Fatalf("policy_current after valid transition = %+v, want pass", p)
			}
			checkService(t, live)

			eval = now.Add(3 * time.Hour)
			live, err = Live(dir)
			if err != nil {
				t.Fatal(err)
			}
			if live.Ready || live.State != "not_ready" || live.Source != "runtime" {
				t.Fatalf("live after policy expires for roles %v = %+v, want not_ready runtime", roles, live)
			}
			if p := live.Predicates[predicateIndex(live.Predicates, "policy_current")]; p.OK || p.Result != "fail" || !strings.Contains(p.Detail, "policy expired") {
				t.Fatalf("policy_current after expiry = %+v, want expired failure", p)
			}
			checkService(t, live)
		})
	}
}

func writeConfigForTest(dir string, cfg *config.Config) ([]byte, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	err = os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600)
	return raw, err
}
