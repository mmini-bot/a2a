package secretfile

// Batch thirty-three: "this file is protected" is a question with a real answer
// on each platform, never a claim.
//
// The platform value is injected here, so a host of one operating system can
// exercise the other's answer: an ACL that is applied and read back, one that
// cannot be applied, and one that cannot be read.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// aclPlatform is the Windows pair as a test can drive it: the apply records
// what it protected beside the file, and the check reads that back - so the
// read-back proves the apply happened instead of assuming it.
func aclPlatform(t *testing.T, acl string, applyErr, readErr error) (restore func()) {
	t.Helper()
	sidecar := func(p string) string { return p + ".acl" }
	return InjectPlatform(Platform{
		Name: "windows",
		Apply: func(p string, perm os.FileMode) error {
			if applyErr != nil {
				return applyErr
			}
			// The mode on this platform is 0666 for an ordinary file, which
			// is the defect: apply it anyway, to prove the check ignores it.
			if err := os.Chmod(p, 0o666); err != nil {
				return err
			}
			return os.WriteFile(sidecar(p), []byte(acl), 0o600)
		},
		Check: func(p string) (string, error) {
			if readErr != nil {
				return "", readErr
			}
			b, err := os.ReadFile(sidecar(p))
			if err != nil {
				return "", fmt.Errorf("%s: no access control list was applied", p)
			}
			if strings.Contains(string(b), "Users") {
				return "", fmt.Errorf("%s: the access control list grants write access to BUILTIN\\Users, which is neither the owner, SYSTEM nor Administrators", p)
			}
			return "owner, SYSTEM and Administrators only (3 entries grant write access)", nil
		},
	})
}

// A token written on a platform whose ACL is applied and read back is accepted,
// even though the mode it reports is 0666.
func TestATokenWhoseACLWasAppliedAndReadBackIsProtected(t *testing.T) {
	defer aclPlatform(t, "owner\nSYSTEM\nAdministrators", nil, nil)()
	path := filepath.Join(t.TempDir(), "api.token")

	if _, err := Write(path, []byte("0123456789abcdef0123456789abcdef\n"), 0o640, Token); err != nil {
		t.Fatalf("a file whose access control list was applied and read back was refused: %v", err)
	}
	evidence, err := Check(path, Token)
	if err != nil {
		t.Fatalf("the applied access control list did not verify: %v", err)
	}
	if !strings.Contains(evidence, "owner, SYSTEM and Administrators only") {
		t.Fatalf("the evidence is not the trustee list: %q", evidence)
	}
}

// The apply fails: the write is refused with the sentence an operator can act
// on, and a file this call created does not survive.
func TestATokenWhoseACLCannotBeAppliedIsNotWritten(t *testing.T) {
	defer aclPlatform(t, "", errors.New("AclApi error 5"), nil)()
	path := filepath.Join(t.TempDir(), "api.token")

	_, err := Write(path, []byte("tok"), 0o640, Token)
	if err == nil {
		t.Fatalf("a token whose access control list could not be applied was written")
	}
	want := "the token file's access control list could not be applied (Windows), so this node will not start"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the refusal does not say what happened:\n got: %v\nwant: %s", err, want)
	}
	if strings.Contains(err.Error(), "is protected") {
		t.Fatalf("a failed apply claimed the file was protected: %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the unprotected token file was left on disk (stat: %v)", statErr)
	}
}

// The apply returns success but the file is not protected when read back: the
// read-back is what makes the protection a fact, so this is a refusal.
func TestAnApplyThatDidNotTakeEffectIsRefusedOnReadBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.token")
	if err := os.WriteFile(path, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer InjectPlatform(Platform{
		Name:  "windows",
		Apply: func(string, os.FileMode) error { return nil }, // "succeeded"
		Check: func(p string) (string, error) {
			return "", fmt.Errorf("%s: the access control list grants write access to BUILTIN\\Users", p)
		},
	})()

	_, err := Write(path, []byte("tok2"), 0o640, Token)
	if err == nil {
		t.Fatalf("an apply that changed nothing was taken as protection")
	}
	if !strings.Contains(err.Error(), "BUILTIN\\Users") {
		t.Fatalf("the refusal does not name the trustee the read-back saw: %v", err)
	}
}

// An ACL that cannot be read is the platform saying it does not know: refuse,
// and never fall back to the mode (which on that platform says 0666 for a file
// nobody else can touch, and would pass a lie if it were inverted).
func TestAnACLThatCannotBeReadIsUnavailableNotUnprotected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.token")
	if err := os.WriteFile(path, []byte("tok"), 0o666); err != nil {
		t.Fatal(err)
	}
	defer aclPlatform(t, "", nil, fmt.Errorf("%w: Access is denied.", ErrNoAnswer))()

	_, err := Check(path, Token)
	var un *Unavailable
	if !errors.As(err, &un) {
		t.Fatalf("an unreadable ACL was not reported as unavailable: %v", err)
	}
	if un.Op != "read" || un.Kind != Token {
		t.Fatalf("the unavailable error = %+v; want op read, kind token", un)
	}
	if !strings.Contains(err.Error(), "the token file's access control list could not be read (Windows), so this node will not start") {
		t.Fatalf("the sentence an operator reads is not the documented one: %v", err)
	}
}

// A key file whose ACL cannot be applied is a key that was not written.
func TestAKeyWhoseACLCannotBeAppliedIsNotWritten(t *testing.T) {
	defer aclPlatform(t, "", errors.New("AclApi error 5"), nil)()
	path := filepath.Join(t.TempDir(), "node.ed25519")

	if _, err := Write(path, []byte("pem"), 0o600, Key); err == nil {
		t.Fatalf("a key whose access control list could not be applied was written")
	} else if !strings.Contains(err.Error(), "the key file's access control list could not be applied (Windows), so it was not written") {
		t.Fatalf("the key refusal borrows the token's consequence: %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the unprotected key file was left on disk")
	}
}

// CreateExclusive takes the same rule: the winner of the name is protected, or
// the name is not taken.
func TestCreateExclusiveRefusesWhenTheACLCannotBeApplied(t *testing.T) {
	defer aclPlatform(t, "", errors.New("AclApi error 5"), nil)()
	path := filepath.Join(t.TempDir(), "agent-x.ed25519")

	if _, err := CreateExclusive(path, []byte("pem"), 0o600, Key); err == nil {
		t.Fatalf("an exclusively created key was left unprotected")
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the unprotected key file was left on disk")
	}
}

// The rule itself, on every platform: the owner, SYSTEM and Administrators may
// hold write access; anyone else with it is the failure.
func TestACLVerdictNamesEveryoneOutsideTheAllowedTrustees(t *testing.T) {
	const owner = "S-1-5-21-1004336348-1177238915-682003330-1001"
	cases := []struct {
		name   string
		grants []aclGrant
		ok     bool
		says   string
	}{
		{
			name: "owner, SYSTEM and Administrators",
			grants: []aclGrant{
				{owner, true}, {systemTrustee, true}, {adminsTrustee, true},
			},
			ok:   true,
			says: "owner, SYSTEM and Administrators only",
		},
		{
			name: "the owner alone",
			grants: []aclGrant{
				{owner, true}, {systemTrustee, false}, {adminsTrustee, false},
			},
			ok:   true,
			says: "owner, SYSTEM and Administrators only",
		},
		{
			name: "Users granted write",
			grants: []aclGrant{
				{owner, true}, {systemTrustee, true}, {adminsTrustee, true}, {"S-1-5-32-545", true},
			},
			says: "BUILTIN\\Users",
		},
		{
			name: "Everyone granted write",
			grants: []aclGrant{
				{owner, true}, {"S-1-1-0", true},
			},
			says: "Everyone",
		},
		{
			name: "Authenticated Users granted write",
			grants: []aclGrant{
				{owner, true}, {"S-1-5-11", true},
			},
			says: "NT AUTHORITY\\Authenticated Users",
		},
		{
			name: "Users with read and execute only",
			grants: []aclGrant{
				{owner, true}, {systemTrustee, true}, {adminsTrustee, true}, {"S-1-5-32-545", false},
			},
			ok:   true,
			says: "owner, SYSTEM and Administrators only",
		},
		{
			name:   "no entry grants write at all",
			grants: []aclGrant{{"S-1-5-32-545", false}},
			ok:     true,
			says:   "owner, SYSTEM and Administrators only",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evidence, err := aclVerdict(owner, c.grants)
			switch {
			case c.ok && err != nil:
				t.Fatalf("a protected ACL was refused: %v", err)
			case !c.ok && err == nil:
				t.Fatalf("an ACL writable by another trustee passed: %s", evidence)
			}
			got := evidence
			if err != nil {
				got = err.Error()
			}
			if !strings.Contains(got, c.says) {
				t.Fatalf("the verdict does not say %q: %s", c.says, got)
			}
		})
	}
}
