package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestProtectedCheckOfflineAndSummaryHealthyReceiver(t *testing.T) {
	f := newSlice5CLIFixture(t)
	code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("check offline healthy: exit %d out %q stderr %q", code, out, errs)
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("offline JSON: %v\n%s", err, out)
	}
	for _, key := range []string{"recovery_pending", "admin_pending", "expected_before_start", "inconsistent", "audit"} {
		if _, ok := rep[key]; !ok {
			t.Fatalf("offline report lacks %q: %s", key, out)
		}
	}
	// Byte-identical repeated output.
	code2, out2, errs2 := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
	if code2 != ExitOK || out2 != out || errs2 != "" {
		t.Fatalf("repeat offline output changed: code %d stderr %q", code2, errs2)
	}
	code, out, errs = runCLI(t, "protected", "summary", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("summary: exit %d out %q err %q", code, out, errs)
	}
	var sum map[string]any
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("summary JSON: %v\n%s", err, out)
	}
	if sum["mode"] != "normal" || sum["ready"] == nil {
		t.Fatalf("summary missing mode/ready: %s", out)
	}
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "token") {
		t.Fatalf("summary leaked secret material")
	}
}

func TestProtectedCheckLiveClockSeam(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
		c.DelegationClockUncertaintyMS = 2000
	})
	code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("live: exit %d out %q err %q", code, out, errs)
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("live JSON: %v\n%s", err, out)
	}
	if rep["mode"] != "normal" || rep["ready"] == nil {
		t.Fatalf("live report = %s", out)
	}
}

func TestProtectedCheckOfflineCategoriesAndNoMutation(t *testing.T) {
	t.Run("recovery_pending", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		adminDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
		adminCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
		s, err := delegationadminaudit.Open(adminDir, adminCP, keys.Sign)
		if err != nil {
			t.Fatal(err)
		}
		ev := &delegationadminaudit.Event{
			V: 1, Type: delegationadminaudit.EventType, EventID: ids.UUIDv7(), EventTime: ids.Now(),
			ReceiverNode: "n1", ActorKID: keys.KeyID(), Kind: "integrity_failure",
			Domain: "protected-delegation", Reason: "injected_journal_sync",
			DetailDigest: "sha256:" + strings.Repeat("00", 32),
		}
		crash := errors.New("crash")
		triggered := false
		restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error {
			if !triggered {
				triggered = true
				return crash
			}
			return nil
		})
		_, err = s.Append(*ev)
		restore()
		if !errors.Is(err, crash) || !triggered {
			t.Fatalf("append = %v", err)
		}
		_ = s.Close()
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitProtectedPending {
			t.Fatalf("recovery_pending exit = %d, want %d; out=%s errs=%s", code, ExitProtectedPending, out, errs)
		}
		var rep struct {
			Mode            string `json:"mode"`
			FirstPhase      string `json:"first_phase"`
			RecoveryPending []struct {
				Store string `json:"store"`
				Phase string `json:"phase"`
			} `json:"recovery_pending"`
			Inconsistent []any `json:"inconsistent"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.FirstPhase != "P2" || len(rep.RecoveryPending) != 1 ||
			rep.RecoveryPending[0].Store != "admin-audit" || rep.RecoveryPending[0].Phase != "P2" || len(rep.Inconsistent) != 0 {
			t.Fatalf("recovery report = %s", out)
		}
		after := cliSnapshot(t, f.dir)
		if len(before) != len(after) {
			t.Fatalf("check offline changed file count: %d -> %d", len(before), len(after))
		}
		for name, want := range before {
			if after[name] != want {
				t.Fatalf("check offline mutated %s", name)
			}
		}
	})
	t.Run("admin_pending_expected_before_start_and_promotable_next", func(t *testing.T) {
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
		// Capture the current manifest facts before building the .next entry.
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
		// Build a promotable .next containing the successor entry named by the
		// pending lifecycle record (the entry prepared above).
		nextRaw := func() []byte {
			if _, err := m.Append(prepared); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(delegationprovisioning.ManifestPath(f.dir))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}()
		if err := os.WriteFile(delegationprovisioning.ManifestPath(f.dir), origCur, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(delegationprovisioning.ManifestNextPath(f.dir), nextRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		// A pending lifecycle record for the next manifest entry (sequence len+1).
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
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitProtectedPending {
			t.Fatalf("pending exit = %d want %d out=%s errs=%s", code, ExitProtectedPending, out, errs)
		}
		var rep struct {
			AdminPending        []any `json:"admin_pending"`
			ExpectedBeforeStart []struct {
				Kind   string `json:"kind"`
				Phase  string `json:"phase"`
				Detail string `json:"detail"`
			} `json:"expected_before_start"`
			Inconsistent []any  `json:"inconsistent"`
			FirstPhase   string `json:"first_phase"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.AdminPending) != 1 || len(rep.ExpectedBeforeStart) < 2 || len(rep.Inconsistent) != 0 || rep.FirstPhase != "P1" {
			t.Fatalf("pending report = %s", out)
		}
		lifecycleDetail := ""
		for _, e := range rep.ExpectedBeforeStart {
			if e.Kind == "lifecycle_transition" {
				lifecycleDetail = e.Detail
			}
			if strings.Contains(e.Detail, "discard_pending_lifecycle_record") {
				t.Fatalf("promoted successor's pending lifecycle event predicted as discarded: %s", out)
			}
		}
		if lifecycleDetail != "apply_pending_lifecycle_event" {
			t.Fatalf("promoted successor lifecycle prediction = %q, want apply_pending_lifecycle_event: %s", lifecycleDetail, out)
		}
		after := cliSnapshot(t, f.dir)
		if len(before) != len(after) {
			t.Fatalf("check offline changed file count: %d -> %d", len(before), len(after))
		}
		for name, want := range before {
			if after[name] != want {
				t.Fatalf("check offline mutated %s", name)
			}
			if name == "protected/provisioning.json.next" && after[name] != want {
				t.Fatal(".next was mutated")
			}
		}
	})
	t.Run("inconsistent", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		jpath := filepath.Join(f.dir, "state", "delegation-admin-audit", "admin.journal")
		raw, err := os.ReadFile(jpath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jpath, append(raw, []byte("corrupt\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitProtectedInconsistent {
			t.Fatalf("inconsistent exit = %d want %d out=%s errs=%s", code, ExitProtectedInconsistent, out, errs)
		}
		var rep struct {
			Inconsistent []struct {
				Kind string `json:"kind"`
			} `json:"inconsistent"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Inconsistent) == 0 {
			t.Fatalf("inconsistent report = %s", out)
		}
		after := cliSnapshot(t, f.dir)
		if len(before) != len(after) {
			t.Fatal("inconsistent check changed file count")
		}
		for name, want := range before {
			if after[name] != want {
				t.Fatalf("inconsistent check mutated %s", name)
			}
		}
	})
	t.Run("since", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("offline: code %d out %q errs %q", code, out, errs)
		}
		var all struct {
			Audit struct {
				Entries []struct {
					Seq    uint64 `json:"seq"`
					Digest string `json:"digest"`
				} `json:"entries"`
				HeadSeq    uint64 `json:"head_seq"`
				HeadDigest string `json:"head_digest"`
			} `json:"audit"`
		}
		if err := json.Unmarshal([]byte(out), &all); err != nil {
			t.Fatal(err)
		}
		if len(all.Audit.Entries) < 2 {
			t.Fatalf("audit entries = %d", len(all.Audit.Entries))
		}
		since := all.Audit.Entries[0].Digest
		code, out2, errs2 := runCLI(t, "protected", "check", "--offline", "--since", since, "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("offline since: code %d out %q errs %q", code, out2, errs2)
		}
		var tail struct {
			Audit struct {
				Entries []struct {
					Seq uint64 `json:"seq"`
				} `json:"entries"`
				SinceFound bool   `json:"since_found"`
				HeadSeq    uint64 `json:"head_seq"`
				HeadDigest string `json:"head_digest"`
			} `json:"audit"`
		}
		if err := json.Unmarshal([]byte(out2), &tail); err != nil {
			t.Fatal(err)
		}
		if !tail.Audit.SinceFound || len(tail.Audit.Entries) != len(all.Audit.Entries)-1 ||
			tail.Audit.HeadSeq != all.Audit.HeadSeq || tail.Audit.HeadDigest != all.Audit.HeadDigest {
			t.Fatalf("since report = %s", out2)
		}
	})
}

func TestProtectedCheckLivePredicateMatrix(t *testing.T) {
	parsePredicates := func(t *testing.T, out string) (bool, string, map[string]bool) {
		t.Helper()
		var rep struct {
			Mode       string `json:"mode"`
			Ready      bool   `json:"ready"`
			State      string `json:"state"`
			Predicates []struct {
				Name string `json:"name"`
				OK   bool   `json:"ok"`
			} `json:"predicates"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("live JSON: %v\n%s", err, out)
		}
		m := map[string]bool{}
		for _, p := range rep.Predicates {
			m[p.Name] = p.OK
		}
		return rep.Ready, rep.State, m
	}
	syncClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer syncClock()

	t.Run("sender_normal_ready", func(t *testing.T) {
		f := newCallerFixture(t)
		fl := f.fullFlow(t, "agent-a", "rule-send")
		cfg, err := config.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg.DelegationPolicyEnabled = true
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dir, "config.json"), cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("live sender: code %d out %q err %q", code, out, errs)
		}
		ready, state, preds := parsePredicates(t, out)
		if !ready || state != "ready" || !preds["mode_normal"] || !preds["clock_synchronized"] ||
			!preds["policy_current"] || !preds["caller_activation_verified"] {
			t.Fatalf("sender normal ready predicates = %s", out)
		}
		if err := os.Remove(delegationcaller.ActivationRecordPath(f.dir, fl.callerFP)); err != nil {
			t.Fatal(err)
		}
		code, out, errs = runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("live sender missing activation: code %d err %q", code, errs)
		}
		ready, _, preds = parsePredicates(t, out)
		if ready || !preds["policy_current"] || preds["caller_activation_verified"] {
			t.Fatalf("sender missing activation predicates = %s", out)
		}
	})
	t.Run("receiver_normal_and_contained", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		f.writeSwitches(t, func(c *config.Config) {
			c.DelegationReceiverEnabled = true
			c.ProtectionEnabled = true
			c.DelegationPolicyEnabled = true
			c.DelegationClockEnabled = true
			c.DelegationClockUncertaintyMS = 2000
		})
		code, out, errs := runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("live receiver: code %d out %q err %q", code, out, errs)
		}
		ready, state, preds := parsePredicates(t, out)
		if !ready || state != "ready" || !preds["receiver_loaded"] || !preds["protection_audited"] || !preds["clock_synchronized"] {
			t.Fatalf("receiver normal predicates = %s", out)
		}
		// Contained mode is never ready for normal delegation services.
		f.writeSwitches(t, func(c *config.Config) {
			c.DelegationReceiverEnabled = false
			c.ProtectionEnabled = true
			c.DelegationPolicyEnabled = true
			c.DelegationClockEnabled = true
		})
		code, out, errs = runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("contain: code %d out %q err %q", code, out, errs)
		}
		code, out, errs = runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("live contained: code %d err %q", code, errs)
		}
		ready, _, preds = parsePredicates(t, out)
		if ready || preds["mode_normal"] || preds["receiver_loaded"] || preds["protection_audited"] {
			t.Fatalf("contained readiness = %s", out)
		}
	})
	t.Run("issuer_normal_missing_keys", func(t *testing.T) {
		f := newProtectedInitFixture(t)
		kid := identity.Fingerprint(f.policyPub)
		code, out, errs := runCLI(t, "protected", "init", "--roles", "issuer",
			"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("init issuer: code %d out %q err %q", code, out, errs)
		}
		cfg, err := config.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg.DelegationPolicyEnabled = true
		cfg.ProtectionEnabled = true
		cfg.DelegationIssuerEnabled = true
		cfg.DelegationStatusEnabled = true
		if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dir, "config.json"), cfg, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs = runCLI(t, "protected", "check", "--live", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("live issuer: code %d err %q", code, errs)
		}
		ready, _, preds := parsePredicates(t, out)
		if ready || preds["issuer_loaded"] || preds["status_loaded"] {
			t.Fatalf("issuer missing keys predicates = %s", out)
		}
	})
}

func TestProtectedSummaryDeterministicAndNoSecrets(t *testing.T) {
	f := newCallerFixture(t)
	_ = f.fullFlow(t, "agent-a", "rule-send")
	if code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", f.dir, "--json"); code != ExitOK {
		t.Fatalf("offline check on activated sender: code %d out %s errs %s", code, out, errs)
	}
	code, out1, errs := runCLI(t, "protected", "summary", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("summary: exit %d err %q", code, errs)
	}
	code, out2, _ := runCLI(t, "protected", "summary", "--data-dir", f.dir, "--json")
	if code != ExitOK || out1 != out2 {
		t.Fatal("summary output is not deterministic")
	}
	keyRaw, err := os.ReadFile(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", string(keyRaw[:minInt(len(keyRaw), 40)]), "api.token", "Bearer"} {
		if strings.Contains(out1, forbidden) {
			t.Fatalf("summary output leaked secret material %q", forbidden)
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestProtectedCheckAndSummaryDefaultOff(t *testing.T) {
	dir := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "n1", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("init: code %d err %q", code, errs)
	}
	before := cliSnapshot(t, dir)
	code, out, errs := runCLI(t, "protected", "check", "--offline", "--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("default-off offline check: code %d out %q err %q", code, out, errs)
	}
	var rep struct {
		Mode  string `json:"mode"`
		Clean bool   `json:"clean"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != "unprovisioned" || !rep.Clean {
		t.Fatalf("default-off offline report = %s (%v)", out, err)
	}
	after := cliSnapshot(t, dir)
	for name, want := range before {
		if after[name] != want {
			t.Fatalf("default-off check mutated %s", name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok && name != filepath.Join("run", "daemon.lock") {
			t.Fatalf("default-off check created unexpected artifact %s", name)
		}
	}
	if _, ok := after[filepath.Join("run", "daemon.lock")]; !ok {
		t.Fatal("default-off check did not create the stable daemon lock")
	}
	// The lock file stays once created; the summary must not mutate anything.
	beforeSummary := cliSnapshot(t, dir)
	code, out, errs = runCLI(t, "protected", "summary", "--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("default-off summary: code %d out %q err %q", code, out, errs)
	}
	var sum struct {
		Mode  string `json:"mode"`
		Ready bool   `json:"ready"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil || sum.Mode != "unprovisioned" || !sum.Ready {
		t.Fatalf("default-off summary = %s (%v)", out, err)
	}
	if afterSummary := cliSnapshot(t, dir); len(afterSummary) != len(beforeSummary) {
		t.Fatalf("default-off summary changed file count: %d -> %d", len(beforeSummary), len(afterSummary))
	}
}
