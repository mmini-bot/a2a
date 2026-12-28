package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/identity"
)

func writeProtectionRules(t *testing.T, dir, state string) string {
	t.Helper()
	doc := map[string]any{
		"default_state": "disabled",
		"rules": []map[string]string{{
			"operation":         "send.text",
			"message_kind":      "msg.text",
			"represented_agent": "sender-a",
			"destination_agent": "dest-n1",
			"state":             state,
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "rules-"+state+".json")
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func protectionHeadForTest(t *testing.T, dir string) (uint64, string) {
	t.Helper()
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	head, err := delegationprovisioning.LoadProtectionHead(dir, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if head == nil {
		t.Fatal("missing protection head")
	}
	digest, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return head.Revision, digest
}

func parseDiffDigest(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "diff_digest: "); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no diff_digest in output:\n%s", out)
	return ""
}

func snapshotEqual(t *testing.T, before, after map[string]string, context string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s: file count changed %d -> %d", context, len(before), len(after))
	}
	for name, want := range before {
		if after[name] != want {
			t.Fatalf("%s: %s changed", context, name)
		}
	}
}

func TestProtectedProtectionApplyDiffConfirmAndStale(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
		c.DelegationClockUncertaintyMS = 2000
	})
	rev, digest := protectionHeadForTest(t, f.dir)
	if rev != 1 {
		t.Fatalf("genesis revision = %d", rev)
	}
	rulesObserve := writeProtectionRules(t, f.dir, "observe")
	args := []string{"protected", "protection", "apply", "--in", rulesObserve,
		"--expect-prev", digest, "--reason", "enable_observe", "--data-dir", f.dir}

	before := cliSnapshot(t, f.dir)
	code, out, errs := runCLI(t, args...)
	if code != ExitRejected || !strings.Contains(errs, "--confirm is required") ||
		!strings.Contains(out, "diff_digest:") || !strings.Contains(out, "observe") {
		t.Fatalf("missing confirm: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "missing confirm")
	diffDigest := parseDiffDigest(t, out)

	before = cliSnapshot(t, f.dir)
	code, out, errs = runCLI(t, append(args, "--confirm", "sha256:"+strings.Repeat("0", 64))...)
	if code != ExitRejected || !strings.Contains(errs, "does not equal diff digest") {
		t.Fatalf("wrong confirm: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "wrong confirm")

	code, out, errs = runCLI(t, append(args, "--confirm", diffDigest)...)
	if code != ExitOK || !strings.Contains(out, "applied: true") {
		t.Fatalf("correct confirm: code %d out %q err %q", code, out, errs)
	}
	rev, newDigest := protectionHeadForTest(t, f.dir)
	if rev != 2 || newDigest == digest {
		t.Fatalf("head after apply = rev %d digest %s", rev, newDigest)
	}
	keys, _ := identity.Load(f.dir)
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rec := range recs {
		if rec.Event.Kind == "protection_state_change" && rec.Event.Reason == "enable_observe" &&
			rec.Event.DetailDigest == newDigest {
			found = true
		}
	}
	if !found {
		t.Fatal("protection_state_change audit event missing")
	}

	// Stale expected predecessor refuses before applying anything.
	rulesDisabled := writeProtectionRules(t, f.dir, "disabled")
	before = cliSnapshot(t, f.dir)
	code, out, errs = runCLI(t, "protected", "protection", "apply", "--in", rulesDisabled,
		"--expect-prev", digest, "--reason", "withdraw_rule", "--confirm", diffDigest, "--data-dir", f.dir)
	if code != ExitRejected || !strings.Contains(errs, "stale_predecessor") {
		t.Fatalf("stale predecessor: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "stale predecessor")
	if r, d := protectionHeadForTest(t, f.dir); r != 2 || d != newDigest {
		t.Fatalf("stale predecessor mutated head to %d %s", r, d)
	}

	// JSON diff/confirm around a downgrade.
	jsonArgs := []string{"protected", "protection", "apply", "--in", rulesDisabled,
		"--expect-prev", newDigest, "--reason", "withdraw_rule", "--data-dir", f.dir, "--json"}
	before = cliSnapshot(t, f.dir)
	code, out, errs = runCLI(t, jsonArgs...)
	if code != ExitRejected {
		t.Fatalf("json missing confirm: code %d out %q err %q", code, out, errs)
	}
	var preview struct {
		DiffDigest string `json:"diff_digest"`
		Confirmed  bool   `json:"confirmed"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &preview); err != nil || preview.DiffDigest == "" || preview.Confirmed || preview.Error == "" {
		t.Fatalf("json preview = %q (%v)", out, err)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "json missing confirm")
	code, out, errs = runCLI(t, append(jsonArgs, "--confirm", preview.DiffDigest)...)
	if code != ExitOK {
		t.Fatalf("json apply: code %d out %q err %q", code, out, errs)
	}
	var applied struct {
		Applied    bool   `json:"applied"`
		Revision   uint64 `json:"revision"`
		Digest     string `json:"digest"`
		DiffDigest string `json:"diff_digest"`
		Confirmed  bool   `json:"confirmed"`
	}
	if err := json.Unmarshal([]byte(out), &applied); err != nil || !applied.Applied || applied.Revision != 3 ||
		applied.Digest == "" || applied.DiffDigest != preview.DiffDigest || !applied.Confirmed {
		t.Fatalf("json applied = %q (%v)", out, err)
	}
}

func TestProtectedProtectionApplyContainedAndReleasedRules(t *testing.T) {
	f := newSlice5CLIFixture(t)
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = true
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
		c.DelegationClockUncertaintyMS = 2000
	})
	rev, digest := protectionHeadForTest(t, f.dir)
	if rev != 1 {
		t.Fatalf("genesis rev = %d", rev)
	}
	rulesObserve := writeProtectionRules(t, f.dir, "observe")
	args := []string{"protected", "protection", "apply", "--in", rulesObserve,
		"--expect-prev", digest, "--reason", "enable_observe", "--data-dir", f.dir}
	code, out, errs := runCLI(t, args...)
	if code != ExitRejected {
		t.Fatalf("preview: %d %q %q", code, out, errs)
	}
	confirm := parseDiffDigest(t, out)
	if code, out, errs := runCLI(t, append(args, "--confirm", confirm)...); code != ExitOK {
		t.Fatalf("normal apply: %d %q %q", code, out, errs)
	}
	// Enter contained mode with receiver off, protection/policy/clock on.
	f.writeSwitches(t, func(c *config.Config) {
		c.DelegationReceiverEnabled = false
		c.ProtectionEnabled = true
		c.DelegationPolicyEnabled = true
		c.DelegationClockEnabled = true
	})
	if code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-one", "--reason", "compromise", "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("contain: %d %q %q", code, out, errs)
	}
	rev, digest = protectionHeadForTest(t, f.dir)
	if rev != 2 {
		t.Fatalf("contained head rev = %d", rev)
	}

	// Upgrade while contained is refused without mutation.
	rulesUpgrade := writeProtectionRules(t, f.dir, "required-fresh")
	before := cliSnapshot(t, f.dir)
	code, out, errs = runCLI(t, "protected", "protection", "apply", "--in", rulesUpgrade,
		"--expect-prev", digest, "--reason", "upgrade_rule", "--data-dir", f.dir)
	if code != ExitRejected || !strings.Contains(errs, "contained") || !strings.Contains(errs, "downgrade") {
		t.Fatalf("contained upgrade: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "contained upgrade")
	if r, d := protectionHeadForTest(t, f.dir); r != 2 || d != digest {
		t.Fatalf("contained upgrade mutated head %d %s", r, d)
	}

	// Downgrade while contained is accepted.
	rulesDowngrade := writeProtectionRules(t, f.dir, "disabled")
	downArgs := []string{"protected", "protection", "apply", "--in", rulesDowngrade,
		"--expect-prev", digest, "--reason", "downgrade_rule", "--data-dir", f.dir}
	code, out, errs = runCLI(t, downArgs...)
	if code != ExitRejected {
		t.Fatalf("downgrade preview: %d %q %q", code, out, errs)
	}
	if !strings.Contains(out, "downgrade") {
		t.Fatalf("downgrade diff missing: %s", out)
	}
	downConfirm := parseDiffDigest(t, out)
	if code, out, errs := runCLI(t, append(downArgs, "--confirm", downConfirm)...); code != ExitOK {
		t.Fatalf("contained downgrade: %d %q %q", code, out, errs)
	}
	if r, _ := protectionHeadForTest(t, f.dir); r != 3 {
		t.Fatalf("contained downgrade rev = %d", r)
	}

	// Release, then released mode refuses apply.
	if code, out, errs := runCLI(t, "protected", "contain", "--release", "--reason", "containment_released", "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("release: %d %q %q", code, out, errs)
	}
	rev, digest = protectionHeadForTest(t, f.dir)
	before = cliSnapshot(t, f.dir)
	code, out, errs = runCLI(t, "protected", "protection", "apply", "--in", rulesDowngrade,
		"--expect-prev", digest, "--reason", "apply_released", "--data-dir", f.dir)
	if code != ExitRejected || !strings.Contains(errs, "released") {
		t.Fatalf("released apply: code %d out %q err %q", code, out, errs)
	}
	snapshotEqual(t, before, cliSnapshot(t, f.dir), "released apply")
	if r, d := protectionHeadForTest(t, f.dir); r != rev || d != digest {
		t.Fatalf("released apply mutated head %d %s", r, d)
	}
}

func TestProtectedProtectionApplyProfileRejectionPaths(t *testing.T) {
	t.Run("normal tuple does not match an enabled rule", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		f.writeSwitches(t, func(c *config.Config) {
			c.DelegationReceiverEnabled = true
			c.ProtectionEnabled = true
			c.DelegationPolicyEnabled = true
			c.DelegationClockEnabled = true
			c.DelegationClockUncertaintyMS = 2000
		})
		_, digest := protectionHeadForTest(t, f.dir)
		doc := map[string]any{
			"default_state": "disabled",
			"rules": []map[string]string{{
				"operation": "send.text", "message_kind": "msg.text",
				"represented_agent": "sender-a", "destination_agent": "agent-a", "state": "observe",
			}},
		}
		raw, _ := json.Marshal(doc)
		path := filepath.Join(f.dir, "unmatched.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "protection", "apply", "--in", path,
			"--expect-prev", digest, "--reason", "observe_rule", "--data-dir", f.dir)
		if code != ExitRejected || !strings.Contains(errs, "does not match an enabled rule") {
			t.Fatalf("unmatched tuple: code %d out %q err %q", code, out, errs)
		}
		snapshotEqual(t, before, cliSnapshot(t, f.dir), "unmatched tuple")
	})

	t.Run("normal requires protection switch", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		f.writeSwitches(t, func(c *config.Config) {
			c.ProtectionEnabled = false
			c.DelegationPolicyEnabled = true
		})
		_, digest := protectionHeadForTest(t, f.dir)
		path := writeProtectionRules(t, f.dir, "observe")
		before := cliSnapshot(t, f.dir)
		code, out, errs := runCLI(t, "protected", "protection", "apply", "--in", path,
			"--expect-prev", digest, "--reason", "observe_rule", "--data-dir", f.dir)
		if code != ExitRejected || !strings.Contains(errs, "protection_enabled") {
			t.Fatalf("protection switch off: code %d out %q err %q", code, out, errs)
		}
		snapshotEqual(t, before, cliSnapshot(t, f.dir), "protection switch off")
	})

	t.Run("malformed rules document", func(t *testing.T) {
		f := newSlice5CLIFixture(t)
		_, digest := protectionHeadForTest(t, f.dir)
		for _, raw := range []string{
			`{}`, `{"default_state":"disabled"}`, `{"rules":[]}`,
			`{"default_state":"disabled","rules":[],"extra":1}`,
			`{"default_state":"disabled","rules":[{"operation":"send.text","message_kind":"msg.text","represented_agent":"sender-a","destination_agent":"dest-n1","state":"bogus"}]}`,
		} {
			path := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			before := cliSnapshot(t, f.dir)
			code, out, errs := runCLI(t, "protected", "protection", "apply", "--in", path,
				"--expect-prev", digest, "--reason", "observe_rule", "--data-dir", f.dir)
			if code != ExitRejected {
				t.Fatalf("malformed %s accepted: code %d out %q err %q", raw, code, out, errs)
			}
			snapshotEqual(t, before, cliSnapshot(t, f.dir), "malformed rules")
		}
	})
}

var _ = dp.Disabled
