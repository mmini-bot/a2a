package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func initSenderFixture(t *testing.T) *protectedInitFixture {
	t.Helper()
	f := newProtectedInitFixture(t)
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs := runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", f.policyPath, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("protected init: exit %d out %q err %q", code, out, errs)
	}
	return f
}

func cliSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		out[rel] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestProtectedRecoverAdminRefusesCorruptAuditWithoutMutation(t *testing.T) {
	f := initSenderFixture(t)
	dir := filepath.Join(f.dir, "state", "delegation-admin-audit")
	jpath := filepath.Join(dir, "admin.journal")
	raw, err := os.ReadFile(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jpath, append(raw, []byte("corrupt\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	before := cliSnapshot(t, f.dir)
	code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code == ExitOK {
		t.Fatalf("recover corrupt audit succeeded: %s", out)
	}
	if !strings.Contains(errs, "storage_integrity_failure") {
		t.Fatalf("recover corrupt audit stderr = %q", errs)
	}
	after := cliSnapshot(t, f.dir)
	if len(before) != len(after) {
		t.Fatalf("file count changed: %d -> %d", len(before), len(after))
	}
	for name, want := range before {
		if after[name] != want {
			t.Fatalf("%s changed on corrupt recover", name)
		}
	}
}

func TestProtectedRecoverAdminRepairsAuditAhead(t *testing.T) {
	f := initSenderFixture(t)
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
		t.Fatalf("append = %v triggered=%v", err, triggered)
	}
	_ = s.Close()
	code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover: exit %d out %q err %q", code, out, errs)
	}
	var res struct {
		Mode      string   `json:"mode"`
		Recovered []string `json:"recovered"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("recover JSON: %v\n%s", err, out)
	}
	if res.Mode != "normal" || len(res.Recovered) != 1 || res.Recovered[0] != "admin-audit" {
		t.Fatalf("recover result = %+v", res)
	}
	recs, err := delegationadminaudit.Inspect(adminDir, adminCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Event.Kind == "storage_recovery" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("storage_recovery events = %d, want 1", n)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %d, %v", len(pending), err)
	}
	if _, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign); err != nil {
		t.Fatal(err)
	}
}
