package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Blocker 1: offline check must keep one stable lock inode for the life of the
// data directory; removing it after release lets concurrent acquirers hold two
// different inodes at once.
func TestProtectedCheckLockStableInodeAndConcurrentAcquisition(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "run", "daemon.lock")
	release, err := protectedAcquireCheckLock(dir)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	fi, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lock file: %v", err)
	}
	if _, err := protectedAcquireCheckLock(dir); err == nil || !strings.Contains(err.Error(), "another a2a daemon") {
		t.Fatalf("second acquisition while held = %v, want lock contention", err)
	}
	release()
	after, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("lock file removed after release: %v", err)
	}
	if !os.SameFile(fi, after) {
		t.Fatal("lock inode changed after release")
	}

	const workers = 8
	const iterations = 25
	var active, maxActive int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < iterations; i++ {
				var rel func()
				for {
					var err error
					rel, err = protectedAcquireCheckLock(dir)
					if err == nil {
						break
					}
					if !strings.Contains(err.Error(), "another a2a daemon") {
						errs <- err
						return
					}
				}
				if cur := atomic.AddInt32(&active, 1); cur > 1 {
					errs <- errors.New("two concurrent holders acquired the offline check lock")
					atomic.AddInt32(&active, -1)
					rel()
					return
				}
				if cur := atomic.LoadInt32(&active); cur > maxActive {
					atomic.StoreInt32(&maxActive, cur)
				}
				fiNow, statErr := os.Lstat(lockPath)
				if statErr != nil || !os.SameFile(fi, fiNow) {
					errs <- errors.New("lock inode changed during concurrent acquisition")
					atomic.AddInt32(&active, -1)
					rel()
					return
				}
				time.Sleep(50 * time.Microsecond)
				atomic.AddInt32(&active, -1)
				rel()
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	final, err := os.Lstat(lockPath)
	if err != nil || !os.SameFile(fi, final) {
		t.Fatalf("final lock inode changed or missing: %v", err)
	}

	// A process that acquires the lock directly also sees ErrLocked while the
	// check holds it and can acquire the same inode after release.
	release, err = protectedAcquireCheckLock(dir)
	if err != nil {
		t.Fatalf("reacquire: %v", err)
	}
	if _, err := config.AcquireLock(lockPath); !errors.Is(err, config.ErrLocked) {
		t.Fatalf("AcquireLock while check holds lock = %v, want ErrLocked", err)
	}
	release()
	direct, err := config.AcquireLock(lockPath)
	if err != nil {
		t.Fatalf("direct acquire after check release: %v", err)
	}
	direct.Release()
}

// Blocker 2: offline inspection must run the read-only P5-equivalent activation
// validation and report damage for an established sender, while a durable
// pending activation is pending work, not damage.
func TestProtectedCheckOfflineActivationValidation(t *testing.T) {
	parseInconsistent := func(t *testing.T, out string) []struct {
		Kind   string `json:"kind"`
		Store  string `json:"store"`
		Detail string `json:"detail"`
	} {
		t.Helper()
		var rep struct {
			Inconsistent []struct {
				Kind   string `json:"kind"`
				Store  string `json:"store"`
				Detail string `json:"detail"`
			} `json:"inconsistent"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("offline JSON: %v\n%s", err, out)
		}
		return rep.Inconsistent
	}

	t.Run("established missing active key", func(t *testing.T) {
		f := newCallerFixture(t)
		fl := f.fullFlow(t, "agent-a", "rule-send")
		if err := os.Remove(delegationcaller.CallerKeyPath(f.dir, "agent-a")); err != nil {
			t.Fatal(err)
		}
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitProtectedInconsistent {
			t.Fatalf("offline missing active key exit = %d, want %d; out=%s errs=%s", code, ExitProtectedInconsistent, out, errs)
		}
		bad := parseInconsistent(t, out)
		found := false
		for _, b := range bad {
			if b.Kind == "storage_integrity_failure" && b.Store == "caller-activations" && strings.Contains(b.Detail, "active caller key") {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing active key not reported as caller activation damage: %s", out)
		}
		after := cliSnapshot(t, f.dir)
		for name, want := range before {
			if after[name] != want {
				t.Fatalf("offline activation check mutated %s", name)
			}
		}
		_ = fl
	})

	t.Run("established substituted active key", func(t *testing.T) {
		f := newCallerFixture(t)
		_ = f.fullFlow(t, "agent-a", "rule-send")
		_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		writePrivKey(t, delegationcaller.CallerKeyPath(f.dir, "agent-a"), otherPriv)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitProtectedInconsistent {
			t.Fatalf("offline substituted active key exit = %d, want %d; out=%s errs=%s", code, ExitProtectedInconsistent, out, errs)
		}
		bad := parseInconsistent(t, out)
		if len(bad) == 0 || !strings.Contains(bad[0].Detail, "active caller key") {
			t.Fatalf("substituted active key report = %s", out)
		}
	})

	for _, tc := range []struct {
		name  string
		fault func(func() error) func()
	}{
		{"after pending write", delegationcaller.InjectFaultAfterPendingWrite},
		{"after activation record write", delegationcaller.InjectFaultAfterRecordWrite},
	} {
		t.Run("pending activation is not damage/"+tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			fl := f.prepareFlow(t, "agent-a", "rule-send")
			crash := errors.New("injected activation crash")
			restore := tc.fault(func() error { return crash })
			code, _, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected activation crash") {
				t.Fatalf("activation crash: code %d stderr %q", code, errs)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorActivation {
				t.Fatalf("pending after crash = %+v, %v", pending, err)
			}
			code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
			if code != ExitProtectedPending {
				t.Fatalf("offline with durable pending activation exit = %d, want %d; out=%s errs=%s", code, ExitProtectedPending, out, errs)
			}
			if bad := parseInconsistent(t, out); len(bad) != 0 {
				t.Fatalf("durable pending activation reported as damage: %s", out)
			}
		})
	}

	t.Run("installed rule scope digest and registration audit event", func(t *testing.T) {
		f := newCallerFixture(t)
		_ = f.fullFlow(t, "agent-a", "rule-send")
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil {
			t.Fatal(err)
		}
		insp, err := delegationadminaudit.InspectAllowAhead(
			filepath.Join(f.dir, "state", "delegation-admin-audit"),
			filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := delegationcaller.InspectInstalledActivations(f.dir, "n1", keys.Sign, f.policyPub, policy, insp.Records); err != nil {
			t.Fatalf("healthy activation validation: %v", err)
		}
		changed := *policy
		changed.Rules = append([]delegationpolicy.Rule(nil), policy.Rules...)
		changed.Rules[0].MaxLifetimeSeconds++
		if err := delegationcaller.InspectInstalledActivations(f.dir, "n1", keys.Sign, f.policyPub, &changed, insp.Records); err == nil || !strings.Contains(err.Error(), "scope digest") {
			t.Fatalf("scope digest mismatch = %v, want scope digest error", err)
		}
		var filtered []delegationadminaudit.Record
		for _, rec := range insp.Records {
			if rec.Event.Kind != "caller_registration" {
				filtered = append(filtered, rec)
			}
		}
		if err := delegationcaller.InspectInstalledActivations(f.dir, "n1", keys.Sign, f.policyPub, policy, filtered); err == nil || !strings.Contains(err.Error(), "caller_registration event") {
			t.Fatalf("missing registration audit event = %v, want event error", err)
		}
	})
}

// Blocker 3: a pending lifecycle event belonging to a promoted .next successor
// is evaluated against the projected post-P1 manifest and is applied, not
// predicted as discarded.
func TestProtectedCheckOfflinePromotableNextSuccessorLifecycle(t *testing.T) {
	build := func(t *testing.T, appendAudit bool) (dir string, currentLen int) {
		t.Helper()
		f := newSlice5CLIFixture(t)
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		m, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		origCur, err := os.ReadFile(delegationprovisioning.ManifestPath(f.dir))
		if err != nil {
			t.Fatal(err)
		}
		origEntries := m.Entries()
		last := origEntries[len(origEntries)-1]
		lastDigest, err := last.Digest()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := delegationprovisioning.PrepareLifecycleEntry(m, delegationprovisioning.Entry{
			Kind: delegationprovisioning.KindRetired,
		})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := delegationprovisioning.DeterministicLifecycleEvent(prepared, last.Kind)
		if err != nil {
			t.Fatal(err)
		}
		rawEv, err := ev.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		entryDigest, err := prepared.Digest()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Append(prepared); err != nil {
			t.Fatal(err)
		}
		nextRaw, err := os.ReadFile(delegationprovisioning.ManifestPath(f.dir))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(delegationprovisioning.ManifestPath(f.dir), origCur, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(delegationprovisioning.ManifestNextPath(f.dir), nextRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		loc := delegationwriteahead.Locator{
			Type: delegationwriteahead.LocatorLifecycle, Kind: string(prepared.Kind),
			Sequence: int64(len(origEntries) + 1), Prev: lastDigest, EntryDigest: entryDigest,
		}
		rec, recRaw, err := delegationwriteahead.NewRecord(rawEv, loc, keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := delegationwriteahead.Write(f.dir, rec.EventID, recRaw); err != nil {
			t.Fatal(err)
		}
		if appendAudit {
			s, err := delegationadminaudit.Open(
				filepath.Join(f.dir, "state", "delegation-admin-audit"),
				filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Append(*ev); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}
		return f.dir, len(origEntries)
	}
	for _, tc := range []struct {
		name        string
		appendAudit bool
		wantDetail  string
	}{
		{"event pending", false, "apply_pending_lifecycle_event"},
		{"event already audited", true, "remove_pending_after_lifecycle_event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, currentLen := build(t, tc.appendAudit)
			before := cliSnapshot(t, dir)
			code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", dir, "--json")
			if code != ExitProtectedPending {
				t.Fatalf("exit = %d, want %d; out=%s errs=%s", code, ExitProtectedPending, out, errs)
			}
			var rep struct {
				Manifest struct {
					HeadSeq    int    `json:"head_seq"`
					NextAction string `json:"next_action"`
					Entries    []any  `json:"entries"`
				} `json:"manifest"`
				ExpectedBeforeStart []struct {
					Kind   string `json:"kind"`
					Detail string `json:"detail"`
				} `json:"expected_before_start"`
				Inconsistent []any `json:"inconsistent"`
			}
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Manifest.HeadSeq != currentLen || len(rep.Manifest.Entries) != currentLen ||
				rep.Manifest.NextAction != "promote_existing" {
				t.Fatalf("current on-disk manifest view changed: %s", out)
			}
			if len(rep.Inconsistent) != 0 {
				t.Fatalf("promoted successor lifecycle reported inconsistent: %s", out)
			}
			found := false
			for _, e := range rep.ExpectedBeforeStart {
				if e.Kind == "lifecycle_transition" {
					if strings.Contains(e.Detail, "discard") {
						t.Fatalf("promoted successor lifecycle predicted discarded: %s", out)
					}
					if e.Detail == tc.wantDetail {
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("expected lifecycle detail %q not reported: %s", tc.wantDetail, out)
			}
			after := cliSnapshot(t, dir)
			if len(before) != len(after) {
				t.Fatalf("offline check changed file count: %d -> %d", len(before), len(after))
			}
			for name, want := range before {
				if after[name] != want {
					t.Fatalf("offline check mutated %s", name)
				}
			}
		})
	}
}

// Clock reader failure must make readiness not-ready with the clock predicate
// failing across CLI live check and summary, in JSON and text.
func TestProtectedCheckLiveAndSummaryClockReaderFailureReadiness(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
		c.DelegationClockUncertaintyMS = 2000
	})
	restore := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return 0, 0, errors.New("injected clock reader failure")
	}, true)
	defer restore()

	type liveRep struct {
		Ready      bool   `json:"ready"`
		State      string `json:"state"`
		Reason     string `json:"reason"`
		Predicates []struct {
			Name   string `json:"name"`
			OK     bool   `json:"ok"`
			Result string `json:"result"`
			Detail string `json:"detail"`
		} `json:"predicates"`
	}
	checkClockPred := func(t *testing.T, r liveRep) {
		t.Helper()
		if r.Ready || r.State != "not_ready" {
			t.Fatalf("clock failure readiness = ready %v state %q, want false/not_ready", r.Ready, r.State)
		}
		found := false
		for _, p := range r.Predicates {
			if p.Name == "clock_synchronized" {
				found = true
				if p.OK || p.Result != "fail" {
					t.Fatalf("clock predicate = ok %v result %q, want fail", p.OK, p.Result)
				}
			}
		}
		if !found {
			t.Fatalf("clock_synchronized predicate missing: %+v", r.Predicates)
		}
	}

	code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("live JSON: code %d out %q err %q", code, out, errs)
	}
	var live liveRep
	if err := json.Unmarshal([]byte(out), &live); err != nil {
		t.Fatalf("live JSON: %v\n%s", err, out)
	}
	checkClockPred(t, live)

	code, out, errs = runCLI(t, "protected", "check", "--live", "--data-dir", f.dir)
	if code != ExitOK || !strings.Contains(out, "ready: false") || !strings.Contains(out, "predicate: clock_synchronized=fail") {
		t.Fatalf("live text: code %d out %q err %q", code, out, errs)
	}

	code, out, errs = runCLI(t, "protected", "summary", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("summary JSON: code %d out %q err %q", code, out, errs)
	}
	var sum struct {
		Ready      bool    `json:"ready"`
		ReadyState string  `json:"ready_state"`
		Readiness  liveRep `json:"readiness"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, out)
	}
	if sum.Ready || sum.ReadyState != "not_ready" {
		t.Fatalf("summary readiness = %v/%q, want false/not_ready", sum.Ready, sum.ReadyState)
	}
	checkClockPred(t, sum.Readiness)

	code, out, errs = runCLI(t, "protected", "summary", "--data-dir", f.dir)
	if code != ExitOK || !strings.Contains(out, "ready: false") || !strings.Contains(out, "predicate: clock_synchronized=fail") {
		t.Fatalf("summary text: code %d out %q err %q", code, out, errs)
	}
}

// Blocker 5: lock contention is not a refused configuration and must not exit
// 78 through the CLI.
func TestDaemonLockContentionExitIsNotConfigRefusal(t *testing.T) {
	f := newSlice5CLIFixture(t)
	runDir := filepath.Join(f.dir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := config.AcquireLock(filepath.Join(runDir, "daemon.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	readyBefore := []byte(`{"sentinel":"running daemon ready"}`)
	if err := os.WriteFile(filepath.Join(runDir, "ready.json"), readyBefore, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "daemon", "--data-dir", f.dir)
	if code == ExitConfig {
		t.Fatalf("lock contention exited %d (config refusal): out=%q err=%q", code, out, errs)
	}
	if code != ExitError {
		t.Fatalf("lock contention exit = %d, want %d (out=%q err=%q)", code, ExitError, out, errs)
	}
	if !strings.Contains(errs, "lock") {
		t.Fatalf("lock contention stderr = %q", errs)
	}
	readyAfter, err := os.ReadFile(filepath.Join(runDir, "ready.json"))
	if err != nil || string(readyAfter) != string(readyBefore) {
		t.Fatalf("lock contention modified ready.json: %v %q", err, readyAfter)
	}
	if _, err := os.Stat(filepath.Join(runDir, "config_refusal.json")); !os.IsNotExist(err) {
		t.Fatalf("lock contention wrote config_refusal.json: %v", err)
	}
}

// Sentinel coverage across offline/live/summary success and failure paths,
// JSON and text output, and stderr. Secrets exist in the real key and token
// files; none may appear in any slice-6 operator output channel.
func TestProtectedViewsSentinelCoverage(t *testing.T) {
	f := newCallerFixture(t)
	_ = f.fullFlow(t, "agent-a", "rule-send")
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyEnabled = true
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()

	// Plant token sentinels where a daemon would keep its bearers.
	runDir := filepath.Join(f.dir, "run")
	if err := os.MkdirAll(filepath.Join(runDir, "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	const operatorTokenSentinel = "SENTINEL-OPERATOR-BEARER-8f2c4a1e"
	const agentTokenSentinel = "SENTINEL-AGENT-BEARER-9d7b3e5f"
	if err := os.WriteFile(filepath.Join(runDir, "api.token"), []byte(operatorTokenSentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "agents", "agent-a.token"), []byte(agentTokenSentinel+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sentinels := []string{operatorTokenSentinel, agentTokenSentinel}
	for _, path := range []string{
		filepath.Join(f.dir, "keys", "node.ed25519"),
		delegationcaller.CallerKeyPath(f.dir, "agent-a"),
		f.policyKeyPath,
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read secret file %s: %v", path, err)
		}
		sentinels = append(sentinels, string(raw))
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if len(line) >= 24 && !strings.HasPrefix(line, "-----") {
				sentinels = append(sentinels, line[:24])
			}
		}
	}
	scan := func(what, out, errs string) {
		t.Helper()
		for _, s := range sentinels {
			if s == "" {
				continue
			}
			if strings.Contains(out, s) {
				t.Fatalf("%s stdout leaked sentinel %q", what, s)
			}
			if strings.Contains(errs, s) {
				t.Fatalf("%s stderr leaked sentinel %q", what, s)
			}
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"offline json", []string{"protected", "check", "--offline", "--data-dir", f.dir, "--json"}, ExitOK},
		{"offline text", []string{"protected", "check", "--offline", "--data-dir", f.dir}, ExitOK},
		{"live json", []string{"protected", "check", "--live", "--data-dir", f.dir, "--json"}, ExitOK},
		{"live text", []string{"protected", "check", "--live", "--data-dir", f.dir}, ExitOK},
		{"summary json", []string{"protected", "summary", "--data-dir", f.dir, "--json"}, ExitOK},
		{"summary text", []string{"protected", "summary", "--data-dir", f.dir}, ExitOK},
	} {
		code, out, errs := runCLI(t, tc.args...)
		if code != tc.want {
			t.Fatalf("%s: code %d want %d out=%q errs=%q", tc.name, code, tc.want, out, errs)
		}
		scan(tc.name, out, errs)
	}

	// Failure paths: damaged activation makes offline inconsistent (JSON/text),
	// and an unreadable configuration makes all views fail on stderr.
	if err := os.Remove(delegationcaller.CallerKeyPath(f.dir, "agent-a")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"protected", "check", "--offline", "--data-dir", f.dir, "--json"},
		{"protected", "check", "--offline", "--data-dir", f.dir},
		{"protected", "check", "--live", "--data-dir", f.dir, "--json"},
		{"protected", "summary", "--data-dir", f.dir, "--json"},
	} {
		_, out, errs := runCLI(t, args...)
		scan("failure "+strings.Join(args, " "), out, errs)
	}
	cfgPath := filepath.Join(f.dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"protected", "check", "--offline", "--data-dir", f.dir, "--json"},
		{"protected", "check", "--live", "--data-dir", f.dir},
		{"protected", "summary", "--data-dir", f.dir},
	} {
		code, out, errs := runCLI(t, args...)
		if code == ExitOK || errs == "" {
			t.Fatalf("config failure %v: code %d out=%q errs=%q", args, code, out, errs)
		}
		scan("config failure "+strings.Join(args, " "), out, errs)
	}
}
