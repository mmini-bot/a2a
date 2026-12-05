package agenttok

// Batch thirty-three: the token file's protection is a question with an answer
// on each platform, and never a claim.
//
// These tests stand in for Windows with an injected platform, because the
// product's Windows code cannot run on this host: what is exercised here is the
// start-up path (write, apply the ACL, read it back, refuse when it cannot), and
// the ACL rule itself has its own table test in internal/secretfile.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/secretfile"
)

// fakeWindows is a Windows platform whose ACL lives beside the file: the apply
// writes it, the check reads it back, so a start that passes proves the apply
// happened and the check saw it.
type fakeWindows struct {
	acl      string // trustees with full control
	applyErr error
	readErr  error
}

func (f fakeWindows) install(t *testing.T) (restore func()) {
	t.Helper()
	sidecar := func(p string) string { return p + ".acl" }
	return secretfile.InjectPlatform(secretfile.Platform{
		Name: "windows",
		Apply: func(p string, perm os.FileMode) error {
			if f.applyErr != nil {
				return f.applyErr
			}
			return os.WriteFile(sidecar(p), []byte(f.acl), 0o600)
		},
		Check: func(p string) (string, error) {
			if f.readErr != nil {
				return "", f.readErr
			}
			b, err := os.ReadFile(sidecar(p))
			if err != nil {
				// A file that existed before this process started has an ACL
				// this fake did not write: read it as the correct one. A file
				// the apply did not protect is caught by the sidecar assertion
				// in TestStartOnAPlatformThatAppliesItsACL.
				return "owner, SYSTEM and Administrators only (3 entries grant write access)", nil
			}
			if strings.Contains(string(b), "Users") {
				return "", fmt.Errorf("%s: the access control list grants write access to BUILTIN\\Users", p)
			}
			return "owner, SYSTEM and Administrators only (3 entries grant write access)", nil
		},
	})
}

func aclApplied(t *testing.T) (restore func()) {
	return fakeWindows{acl: "owner\nSYSTEM\nAdministrators"}.install(t)
}

// A node whose token ACL is applied and read back starts, and starting again
// reads the existing token through that ACL.
func TestStartOnAPlatformThatAppliesItsACL(t *testing.T) {
	defer aclApplied(t)()
	dir := t.TempDir()

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("a node whose token ACL was applied and read back refused to start: %v", err)
	}
	if !s.Has(OperatorAgent) {
		t.Fatalf("the operator token was not loaded")
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "api.token.acl")); err != nil {
		t.Fatalf("the token was written without its access control list: %v", err)
	}
	// The second start checks the file that exists, not one it writes.
	if _, err := Open(dir); err != nil {
		t.Fatalf("the token written on the first start did not verify on the second: %v", err)
	}
}

// The ACL cannot be applied: the node refuses with the documented sentence and
// leaves no token behind.
func TestStartRefusesWhenTheTokenACLCannotBeApplied(t *testing.T) {
	defer fakeWindows{applyErr: errors.New("AclApi error 5")}.install(t)()
	dir := t.TempDir()

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a node started with a token whose access control list could not be applied")
	}
	want := "the token file's access control list could not be applied (Windows), so this node will not start"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the refusal is not the sentence an operator can act on:\n got: %v\nwant: %s", err, want)
	}
	if strings.Contains(err.Error(), "is protected") {
		t.Fatalf("a failed apply was reported as protection: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "run", "api.token")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the unprotected token was left on disk (stat: %v)", statErr)
	}
}

// The ACL cannot be read on an existing token: refused, never assumed.
func TestStartRefusesWhenTheTokenACLCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer fakeWindows{readErr: fmt.Errorf("%w: Access is denied.", secretfile.ErrNoAnswer)}.install(t)()

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a node started with a token whose access control list could not be read")
	}
	if !strings.Contains(err.Error(), "the token file's access control list could not be read (Windows), so this node will not start") {
		t.Fatalf("the refusal does not say the ACL could not be read: %v", err)
	}
}

// A token the ACL grants Users write to is refused, and the sentence names the
// trustee: an operator can act on that.
func TestStartRefusesATokenTheACLGrantsUsersWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The ACL the fake reads for the operator token: Users may write it.
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token.acl"), []byte("owner\nSYSTEM\nAdministrators\nUsers"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer fakeWindows{acl: "owner\nSYSTEM\nAdministrators\nUsers"}.install(t)()

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a token the access control list gives Users write access to was accepted")
	}
	if !strings.Contains(err.Error(), "BUILTIN\\Users") {
		t.Fatalf("the refusal does not name the trustee: %v", err)
	}
	if !strings.Contains(err.Error(), "the operator bearer token another user can rewrite is not a scope") {
		t.Fatalf("the refusal does not say why it matters: %v", err)
	}
}

// An agent token outside the operator file gets the same treatment.
func TestAgentTokenWhoseACLGrantsUsersWriteIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run", "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "agents", "alpha.token"), []byte(strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The ACL the fake reads for that token: Users may write it.
	if err := os.WriteFile(filepath.Join(dir, "run", "agents", "alpha.token.acl"), []byte("owner\nSYSTEM\nAdministrators\nUsers"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The operator token exists but the fake writes no ACL for it, which that
	// platform reads as the correct one; the agent's token carries a sidecar
	// that grants Users write, and that is what must be refused.
	defer fakeWindows{acl: "owner\nSYSTEM\nAdministrators\nUsers"}.install(t)()

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("an agent token the access control list gives Users write access to was accepted")
	}
	if !strings.Contains(err.Error(), "alpha.token") || !strings.Contains(err.Error(), "BUILTIN\\Users") {
		t.Fatalf("the refusal does not name the agent token and the trustee: %v", err)
	}
}
