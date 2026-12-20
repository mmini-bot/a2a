package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/service"
)

func inventoryFixture(t *testing.T) (string, *credential.Store) {
	t.Helper()
	dd := t.TempDir()
	keys, err := identity.Init(dd, "issuer")
	if err != nil {
		t.Fatal(err)
	}
	st, err := credential.Open(filepath.Join(dd, "state", "credentials"))
	if err != nil {
		t.Fatal(err)
	}
	c := credential.Credential{ID: "legacy", Issuer: keys.NodeID, SubjectNode: "peer",
		SubjectAgent: "worker", Scope: []string{"message:read"}, RosterSeq: 1}
	raw, err := credential.Sign(&c, keys.Sign, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(raw); err != nil {
		t.Fatal(err)
	}
	return dd, st
}

func TestCredentialVerifyInventoryOffline(t *testing.T) {
	dd, st := inventoryFixture(t)
	old := instancePlan
	instancePlan = func() service.Plan {
		t.Fatal("offline command tried to resolve a live instance")
		return service.Plan{}
	}
	t.Cleanup(func() { instancePlan = old })

	args := []string{"credential", "verify-inventory", "--data-dir", dd}
	code, out, stderr := runCLI(t, args...)
	if code != ExitOK || out != "v1=1 v2=0 revoked=0 expired=0 not_yet_valid=0 problems=0\n" {
		t.Fatalf("clean: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
	if err := st.Revoke("orphan", time.Now()); err != nil {
		t.Fatal(err)
	}
	code, out, stderr = runCLI(t, args...)
	if code != ExitError || strings.Count(out, "\n") != 2 || !strings.Contains(out, "problems=1") ||
		!strings.Contains(out, "orphan_marker") || !strings.Contains(out, "orphan.json.revoked") {
		t.Fatalf("orphan: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
}

func TestCredentialVerifyInventoryJSON(t *testing.T) {
	dd, _ := inventoryFixture(t)
	// Only the signing key is needed, even on a host without TLS material.
	for _, name := range []string{"tls.pem", "node.x25519", "node.id"} {
		if err := os.Remove(filepath.Join(dd, "keys", name)); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"credential", "verify-inventory", "--data-dir", dd, "--json"}
	code, out, stderr := runCLI(t, args...)
	var report struct {
		Counts    map[string]int      `json:"counts"`
		Documents []map[string]any    `json:"documents"`
		Problems  []map[string]string `json:"problems"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil || code != ExitOK ||
		len(report.Counts) != 6 || report.Counts["v1"] != 1 || len(report.Documents) != 1 ||
		report.Problems == nil || len(report.Problems) != 0 {
		t.Fatalf("clean JSON: exit %d, stdout %q, stderr %q, decode %v", code, out, stderr, err)
	}
	row := report.Documents[0]
	if row["v"] != float64(1) || row["id"] != "legacy" || row["issuer"] != "issuer" ||
		row["subject_node"] != "peer" || row["subject_agent"] != "worker" || row["scope"] == nil ||
		row["not_before"] == nil || row["not_after"] == nil || row["window"] != "valid" ||
		row["revocation"] != "not_revoked" || row["signature"] != "valid" ||
		row["sig"] != nil || row["allow"] != nil || row["deny"] != nil {
		t.Fatalf("unexpected document: %+v", row)
	}

	keyPath := filepath.Join(dd, "keys", "node.ed25519")
	if err := os.Rename(keyPath, keyPath+".saved"); err != nil {
		t.Fatal(err)
	}
	checkUnavailable := func(reason string) {
		t.Helper()
		code, out, stderr := runCLI(t, args...)
		var got credential.InventoryReport
		if err := json.Unmarshal([]byte(out), &got); err != nil || code != ExitError ||
			got.Counts.Problems != 1 || len(got.Problems) != 1 ||
			got.Problems[0].Kind != "key_unavailable" || got.Problems[0].File != keyPath ||
			got.Problems[0].Detail != "expected an unencrypted Ed25519 signing key in PKCS8 PEM format" ||
			len(got.Documents) != 1 || got.Documents[0].Signature != "not_checked" {
			t.Fatalf("%s key: exit %d, stdout %q, stderr %q, decode %v", reason, code, out, stderr, err)
		}
	}
	checkUnavailable("missing")
	if err := os.Symlink(keyPath+".saved", keyPath); err == nil {
		checkUnavailable("symlink")
		if err := os.Remove(keyPath); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := identity.GenerateCoordinatorKeyEncrypted(keyPath, []byte("test passphrase")); err != nil {
		t.Fatal(err)
	}
	checkUnavailable("encrypted")
	if err := os.WriteFile(keyPath, []byte("invalid PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkUnavailable("malformed")
}

func TestCredentialVerifyInventoryMissingDirectory(t *testing.T) {
	dd := t.TempDir()
	if _, err := identity.Init(dd, "issuer"); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runCLI(t, "credential", "verify-inventory", "--data-dir", dd)
	if code != ExitError || !strings.Contains(out, "read_directory") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, stderr)
	}
	if _, err := os.Stat(filepath.Join(dd, "state")); !os.IsNotExist(err) {
		t.Fatalf("expected no state directory, got %v", err)
	}
}

type inventoryWriter struct{ writesLeft int }

func (w *inventoryWriter) Write(p []byte) (int, error) {
	if w.writesLeft == 0 {
		return 0, io.ErrClosedPipe
	}
	w.writesLeft--
	return len(p), nil
}

func TestCredentialVerifyInventoryWriteErrors(t *testing.T) {
	dd, st := inventoryFixture(t)
	args := []string{"--data-dir", dd}
	if err := runCredentialVerifyInventory(args, &inventoryWriter{}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("summary write: %v", err)
	}
	if err := st.Revoke("orphan", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := runCredentialVerifyInventory(args, &inventoryWriter{writesLeft: 1}, io.Discard); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("problem write: %v", err)
	}
}
