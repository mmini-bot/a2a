package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func protectionPreviewFixture(t *testing.T) *slice5CLIFixture {
	t.Helper()
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
		c.DelegationClockUncertaintyMS = 2000
	})
	return f
}

func mustLoadKeys(t *testing.T, dir string) *identity.Keys {
	t.Helper()
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func inspectProtectionHeadReadOnly(t *testing.T, dir string) (uint64, string) {
	t.Helper()
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	insp, err := dp.InspectRecovery(filepath.Join(dir, "state", "protection"),
		filepath.Join(dir, "protected", "protection.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if insp.Head == nil {
		t.Fatal("missing protection head")
	}
	return insp.HeadSeq, insp.HeadDigest
}

func inspectAdminAuditRecords(t *testing.T, dir string) []delegationadminaudit.Record {
	t.Helper()
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(dir, "state", "delegation-admin-audit"),
		filepath.Join(dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func protectionAuditEvents(t *testing.T, dir, digest string) int {
	t.Helper()
	n := 0
	for _, rec := range inspectAdminAuditRecords(t, dir) {
		if rec.Event.DetailDigest == digest &&
			(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade") {
			n++
		}
	}
	return n
}

func TestProtectedProtectionRecoverAdminResolvesPendingAudit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seam   func(func(*dp.Change) error) func()
		reason string
	}{
		{"after journal commit before audit append", dp.InjectFaultAfterJournalCommit, "enable_observe"},
		{"after audit append before pending removal", dp.InjectFaultAfterAuditAppend, "enable_observe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := protectionPreviewFixture(t)
			_, digest := protectionHeadForTest(t, f.dir)
			rulesObserve := writeProtectionRules(t, f.dir, "observe")
			args := []string{"protected", "protection", "apply", "--in", rulesObserve,
				"--expect-prev", digest, "--reason", tc.reason, "--data-dir", f.dir}
			code, out, errs := runCLI(t, args...)
			if code != ExitRejected {
				t.Fatalf("preview: %d %q %q", code, out, errs)
			}
			confirm := parseDiffDigest(t, out)
			crash := errors.New("crash boundary")
			restore := tc.seam(func(*dp.Change) error { return crash })
			code, out, errs = runCLI(t, append(args, "--confirm", confirm)...)
			restore()
			if code == ExitOK || !strings.Contains(errs, "crash boundary") {
				t.Fatalf("crash apply: %d %q %q", code, out, errs)
			}
			rev, headDigest := inspectProtectionHeadReadOnly(t, f.dir)
			if rev != 2 {
				t.Fatalf("head revision after crash = %d, want 2", rev)
			}
			wantAudit := 0
			if tc.seam != nil && strings.Contains(tc.name, "after audit append") {
				wantAudit = 1
			}
			if got := protectionAuditEvents(t, f.dir, headDigest); got != wantAudit {
				t.Fatalf("audit events after crash = %d, want %d", got, wantAudit)
			}
			code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("recover --admin: %d %q %q", code, out, errs)
			}
			if got := protectionAuditEvents(t, f.dir, headDigest); got != 1 {
				t.Fatalf("audit events after recovery = %d, want 1", got)
			}
			code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("second recover --admin: %d %q %q", code, out, errs)
			}
			if got := protectionAuditEvents(t, f.dir, headDigest); got != 1 {
				t.Fatalf("duplicate audit after second recovery = %d, want 1", got)
			}
			if _, err := delegationprovisioning.LoadProtectionHead(f.dir, mustLoadKeys(t, f.dir).Sign); err != nil {
				t.Fatalf("load protection head after recovery: %v", err)
			}
			// Retry the mutation after the interrupted publication completed.
			rulesRetry := writeProtectionRules(t, f.dir, "disabled")
			retryArgs := []string{"protected", "protection", "apply", "--in", rulesRetry,
				"--expect-prev", headDigest, "--reason", "withdraw_rule", "--data-dir", f.dir}
			code, out, errs = runCLI(t, retryArgs...)
			if code != ExitRejected {
				t.Fatalf("retry preview: %d %q %q", code, out, errs)
			}
			retryConfirm := parseDiffDigest(t, out)
			if code, out, errs := runCLI(t, append(retryArgs, "--confirm", retryConfirm)...); code != ExitOK {
				t.Fatalf("retry apply: %d %q %q", code, out, errs)
			}
			if rev, _ := inspectProtectionHeadReadOnly(t, f.dir); rev != 3 {
				t.Fatalf("head revision after retry = %d, want 3", rev)
			}
		})
	}
}

func TestProtectedProtectionPreviewLaggingCheckpointReadOnly(t *testing.T) {
	f := protectionPreviewFixture(t)
	_, digest := protectionHeadForTest(t, f.dir)
	rulesObserve := writeProtectionRules(t, f.dir, "observe")
	args := []string{"protected", "protection", "apply", "--in", rulesObserve,
		"--expect-prev", digest, "--reason", "enable_observe", "--data-dir", f.dir}
	code, out, errs := runCLI(t, args...)
	if code != ExitRejected {
		t.Fatalf("preview: %d %q %q", code, out, errs)
	}
	confirm := parseDiffDigest(t, out)
	code, out, errs = runCLI(t, append(args, "--confirm", confirm)...)
	if code != ExitOK {
		t.Fatalf("apply rev2: %d %q %q", code, out, errs)
	}
	_, rev2Digest := inspectProtectionHeadReadOnly(t, f.dir)

	rulesFresh := writeProtectionRules(t, f.dir, "required-fresh")
	argsFresh := []string{"protected", "protection", "apply", "--in", rulesFresh,
		"--expect-prev", rev2Digest, "--reason", "enable_fresh", "--data-dir", f.dir}
	code, out, errs = runCLI(t, argsFresh...)
	if code != ExitRejected {
		t.Fatalf("fresh preview: %d %q %q", code, out, errs)
	}
	freshConfirm := parseDiffDigest(t, out)
	cpPath := filepath.Join(f.dir, "protected", "protection.head")
	oldCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, append(argsFresh, "--confirm", freshConfirm)...)
	if code != ExitOK {
		t.Fatalf("apply rev3: %d %q %q", code, out, errs)
	}
	// Simulate an interrupted checkpoint publication: the journal has rev3
	// committed while the signed checkpoint still names rev2.
	if err := os.WriteFile(cpPath, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	rev, rev3Digest := inspectProtectionHeadReadOnly(t, f.dir)
	if rev != 3 {
		t.Fatalf("head revision after lagging apply = %d, want 3", rev)
	}
	insp, err := dp.InspectRecovery(filepath.Join(f.dir, "state", "protection"),
		filepath.Join(f.dir, "protected", "protection.head"), mustLoadKeys(t, f.dir).Sign)
	if err != nil || !insp.Ahead {
		t.Fatalf("protection inspection ahead = %v, %v", insp, err)
	}

	rulesDisabled := writeProtectionRules(t, f.dir, "disabled")
	previewArgs := []string{"protected", "protection", "apply", "--in", rulesDisabled,
		"--expect-prev", rev3Digest, "--reason", "withdraw_rule", "--data-dir", f.dir}
	before := cliSnapshot(t, f.dir)
	code, laggingOut, errs := runCLI(t, previewArgs...)
	if code != ExitRejected || !strings.Contains(errs, "--confirm is required") ||
		!strings.Contains(errs, "recover --admin") || !strings.Contains(laggingOut, "diff_digest:") {
		t.Fatalf("lagging preview: code %d out %q err %q", code, laggingOut, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "lagging preview")

	code, _, errs = runCLI(t, append(previewArgs, "--confirm", "sha256:"+strings.Repeat("0", 64))...)
	if code != ExitRejected || !strings.Contains(errs, "does not equal diff digest") {
		t.Fatalf("wrong confirm while lagging: code %d err %q", code, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "wrong confirm while lagging")

	code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover --admin: %d %q %q", code, out, errs)
	}
	recovered := 0
	for _, rec := range inspectAdminAuditRecords(t, f.dir) {
		if rec.Event.Kind == "storage_recovery" && rec.Event.Reason == "startup_recovery" {
			recovered++
		}
	}
	if recovered != 1 {
		t.Fatalf("storage_recovery events after recovery = %d, want 1", recovered)
	}
	before = cliSnapshot(t, f.dir)
	code, cleanOut, errs := runCLI(t, previewArgs...)
	if code != ExitRejected || !strings.Contains(errs, "--confirm is required") {
		t.Fatalf("clean preview: code %d out %q err %q", code, cleanOut, errs)
	}
	if cleanOut != laggingOut {
		t.Fatalf("preview bytes changed with lagging checkpoint:\nlagging=%q\nclean=%q", laggingOut, cleanOut)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "clean preview")
}

func TestProtectedProtectionApplyRecoversLaggingCheckpointExplicitly(t *testing.T) {
	f := protectionPreviewFixture(t)
	_, digest := protectionHeadForTest(t, f.dir)
	rulesObserve := writeProtectionRules(t, f.dir, "observe")
	args := []string{"protected", "protection", "apply", "--in", rulesObserve,
		"--expect-prev", digest, "--reason", "enable_observe", "--data-dir", f.dir}
	code, out, errs := runCLI(t, args...)
	if code != ExitRejected {
		t.Fatalf("preview rev2: %d %q %q", code, out, errs)
	}
	if code, out, errs := runCLI(t, append(args, "--confirm", parseDiffDigest(t, out))...); code != ExitOK {
		t.Fatalf("apply rev2: %d %q %q", code, out, errs)
	}
	_, rev2Digest := inspectProtectionHeadReadOnly(t, f.dir)

	cpPath := filepath.Join(f.dir, "protected", "protection.head")
	oldCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	rulesFresh := writeProtectionRules(t, f.dir, "required-fresh")
	argsFresh := []string{"protected", "protection", "apply", "--in", rulesFresh,
		"--expect-prev", rev2Digest, "--reason", "enable_fresh", "--data-dir", f.dir}
	code, out, errs = runCLI(t, argsFresh...)
	if code != ExitRejected {
		t.Fatalf("preview rev3: %d %q %q", code, out, errs)
	}
	if code, out, errs := runCLI(t, append(argsFresh, "--confirm", parseDiffDigest(t, out))...); code != ExitOK {
		t.Fatalf("apply rev3: %d %q %q", code, out, errs)
	}
	if err := os.WriteFile(cpPath, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	_, rev3Digest := inspectProtectionHeadReadOnly(t, f.dir)

	rulesDisabled := writeProtectionRules(t, f.dir, "disabled")
	argsDown := []string{"protected", "protection", "apply", "--in", rulesDisabled,
		"--expect-prev", rev3Digest, "--reason", "withdraw_rule", "--data-dir", f.dir}
	code, out, errs = runCLI(t, argsDown...)
	if code != ExitRejected || !strings.Contains(errs, "recover --admin") {
		t.Fatalf("lagging preview: %d %q %q", code, out, errs)
	}
	confirm := parseDiffDigest(t, out)
	code, out, errs = runCLI(t, append(argsDown, "--confirm", confirm)...)
	if code != ExitOK {
		t.Fatalf("confirmed apply with recovery: %d %q %q", code, out, errs)
	}
	if rev, _ := inspectProtectionHeadReadOnly(t, f.dir); rev != 4 {
		t.Fatalf("head revision = %d, want 4", rev)
	}
	storageRecovery := 0
	for _, rec := range inspectAdminAuditRecords(t, f.dir) {
		if rec.Event.Kind == "storage_recovery" && rec.Event.DetailDigest == rev3Digest {
			storageRecovery++
		}
	}
	if storageRecovery != 1 {
		t.Fatalf("storage_recovery events for lagging protection = %d, want 1", storageRecovery)
	}
}

func TestProtectedProtectionGenesisPreviewWarnsOnLaggingAdminAuditCheckpoint(t *testing.T) {
	f := protectionPreviewFixture(t)
	rev, digest := protectionHeadForTest(t, f.dir)
	if rev != 1 {
		t.Fatalf("genesis revision = %d, want 1", rev)
	}
	keys := mustLoadKeys(t, f.dir)
	adminDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
	oldCP, err := os.ReadFile(adminCP)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationadminaudit.Open(adminDir, adminCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewIntegrityFailureEvent("n1", keys.KeyID(), "protected-delegation",
		"preview_lag", "sha256:"+strings.Repeat("a", 64), ids.Now(), "genesis_preview_lag")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Append(*ev); err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adminCP, oldCP, 0o600); err != nil {
		t.Fatal(err)
	}
	insp, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign)
	if err != nil || !insp.Ahead {
		t.Fatalf("admin audit ahead = %+v, %v", insp, err)
	}
	rulesObserve := writeProtectionRules(t, f.dir, "observe")
	args := []string{"protected", "protection", "apply", "--in", rulesObserve,
		"--expect-prev", digest, "--reason", "enable_observe", "--data-dir", f.dir}
	before := cliSnapshot(t, f.dir)
	code, out, errs := runCLI(t, args...)
	if code != ExitRejected || !strings.Contains(errs, "--confirm is required") ||
		!strings.Contains(errs, "recover --admin") || !strings.Contains(out, "diff_digest:") {
		t.Fatalf("genesis lagging-admin preview: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "genesis lagging-admin preview")
	after, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign)
	if err != nil || !after.Ahead || after.HeadSeq != insp.HeadSeq || after.CheckpointSeq != insp.CheckpointSeq {
		t.Fatalf("preview consumed admin checkpoint evidence: before=%+v after=%+v err=%v", insp, after, err)
	}
}
