package doctor

// Batch thirty-three: doctor has a line for the secret files. It fails when any
// of them is reachable by another user and passes with the platform's own
// evidence otherwise - the mode on Unix, the trustee list on Windows - and it
// says so when the protection cannot be read at all.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/secretfile"
)

func secretFilesCheck(t *testing.T, rep *Report) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == "secret_files" {
			return c
		}
	}
	t.Fatalf("doctor ran no secret_files check: %+v", rep.Checks)
	return Check{}
}

// writeSecret lays a file down with an explicit mode (umask would narrow it).
func writeSecret(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSecretFilesCheckPassesWithThePlatformEvidence(t *testing.T) {
	dir := t.TempDir()
	writeSecret(t, filepath.Join(dir, "run", "api.token"), 0o640)
	writeSecret(t, filepath.Join(dir, "run", "agents", "alpha.token"), 0o600)
	writeSecret(t, filepath.Join(dir, "keys", "node.ed25519"), 0o600)
	writeSecret(t, filepath.Join(dir, "keys", "node.x25519"), 0o600)
	writeSecret(t, filepath.Join(dir, "keys", "tls.pem"), 0o600)
	writeSecret(t, filepath.Join(dir, "state", "enc-keys", "abcd.x25519"), 0o600)

	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, dir)
	c := secretFilesCheck(t, rep)
	if c.Status != Pass {
		t.Fatalf("six protected files were not a pass: %+v", c)
	}
	for _, want := range []string{"6 secret file(s) protected", "run/api.token mode 0640", "keys/node.ed25519 mode 0600"} {
		if !strings.Contains(c.Detail, want) {
			t.Fatalf("the pass does not carry %q: %s", want, c.Detail)
		}
	}
}

func TestSecretFilesCheckFailsOnAWorldWritableToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "run", "api.token")
	writeSecret(t, p, 0o666)

	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, dir)
	c := secretFilesCheck(t, rep)
	if c.Status != Fail {
		t.Fatalf("a world-writable token was not a failure: %+v", c)
	}
	if !strings.Contains(c.Detail, "writable by group or other (mode 0666)") {
		t.Fatalf("the failure does not say what the platform saw: %s", c.Detail)
	}
	if rep.Fail != 1 {
		t.Fatalf("the report counted %d failures; want 1", rep.Fail)
	}
}

func TestSecretFilesCheckFailsOnAnAgentToken(t *testing.T) {
	dir := t.TempDir()
	writeSecret(t, filepath.Join(dir, "run", "api.token"), 0o600)
	p := filepath.Join(dir, "run", "agents", "beta.token")
	writeSecret(t, p, 0o660)

	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, dir)
	c := secretFilesCheck(t, rep)
	if c.Status != Fail || !strings.Contains(c.Detail, "beta.token") {
		t.Fatalf("an agent token writable by its group was not named: %+v", c)
	}
}

func TestSecretFilesCheckSaysUnknownWhenThereIsNothingToCheck(t *testing.T) {
	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, t.TempDir())
	c := secretFilesCheck(t, rep)
	if c.Status != Unknown {
		t.Fatalf("an empty data directory was reported as %q: %+v", c.Status, c)
	}
	if rep.Fail != 0 {
		t.Fatalf("an empty data directory failed the gate")
	}
}

// On Windows the evidence is the trustee list, not a mode: the same check, the
// other platform's words.
func TestSecretFilesCheckReportsTheWindowsTrusteeList(t *testing.T) {
	dir := t.TempDir()
	writeSecret(t, filepath.Join(dir, "run", "api.token"), 0o600)
	// The mode says 0600 here; the platform under test would say 0666, and the
	// evidence comes from the ACL, not the mode.
	defer secretfile.InjectPlatform(secretfile.Platform{
		Name:  "windows",
		Apply: func(string, os.FileMode) error { return nil },
		Check: func(string) (string, error) {
			return "owner, SYSTEM and Administrators only (3 entries grant write access)", nil
		},
	})()

	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, dir)
	c := secretFilesCheck(t, rep)
	if c.Status != Pass {
		t.Fatalf("an ACL granting only owner, SYSTEM and Administrators was not a pass: %+v", c)
	}
	if !strings.Contains(c.Detail, "owner, SYSTEM and Administrators only") {
		t.Fatalf("the pass does not carry the trustee list: %s", c.Detail)
	}
}

// An ACL that cannot be read is a failure, and the row names the file: a node
// that cannot answer this question does not start.
func TestSecretFilesCheckFailsWhenTheACLCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	writeSecret(t, filepath.Join(dir, "keys", "node.ed25519"), 0o600)
	defer secretfile.InjectPlatform(secretfile.Platform{
		Name:  "windows",
		Apply: func(string, os.FileMode) error { return nil },
		Check: func(string) (string, error) {
			return "", fmt.Errorf("%w: Access is denied.", secretfile.ErrNoAnswer)
		},
	})()

	rep := &Report{Checks: []Check{}}
	checkSecretFiles(rep, dir)
	c := secretFilesCheck(t, rep)
	if c.Status != Fail {
		t.Fatalf("an unreadable ACL was not a failure: %+v", c)
	}
	if !strings.Contains(c.Detail, "keys/node.ed25519") {
		t.Fatalf("the failure does not name the file: %s", c.Detail)
	}
	if !strings.Contains(c.Detail, "could not be read (Windows)") {
		t.Fatalf("the failure does not say the platform could not answer: %s", c.Detail)
	}
}
