//go:build !windows

package secretfile

// The Unix answer is unchanged: the file's mode is the protection, and a file
// group or other can write is refused with the sentence the node has used
// since batch thirteen. These tests are not hidden from the Windows build to
// keep them quiet - they are the Unix rule, and the Windows rule has its own
// table test that runs everywhere (aclpolicy.go).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnixCheckRefusesAGroupOrOtherWritableFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o666, 0o660, 0o606, 0o602} {
		path := filepath.Join(t.TempDir(), "api.token")
		if err := os.WriteFile(path, []byte("tok"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil { // umask
			t.Fatal(err)
		}
		_, err := Check(path, Token)
		if err == nil {
			t.Fatalf("a file written %04o was called protected", mode)
		}
		want := "is writable by group or other (mode " + modeString(mode) + ")"
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the %04o refusal does not read %q: %v", mode, want, err)
		}
	}
}

func TestUnixCheckAcceptsAFileGroupOrOtherCannotWrite(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o640, 0o400} {
		path := filepath.Join(t.TempDir(), "api.token")
		if err := os.WriteFile(path, []byte("tok"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		evidence, err := Check(path, Token)
		if err != nil {
			t.Fatalf("a file written %04o was refused: %v", mode, err)
		}
		if !strings.Contains(evidence, "group and other cannot write") {
			t.Fatalf("the evidence for %04o is not the mode: %q", mode, evidence)
		}
	}
}

// Writing applies the mode, and the check reads back exactly what was applied:
// the operator token's 0640 is group-readable by design, and that is not a
// write.
func TestUnixWriteAppliesTheModeAndTheCheckSeesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "api.token")
	if _, err := Write(path, []byte("0123456789abcdef0123456789abcdef\n"), 0o640, Token); err != nil {
		t.Fatalf("writing the operator token failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Fatalf("the token was written %04o; want 0640", got)
	}
	if _, err := Check(path, Token); err != nil {
		t.Fatalf("the mode just applied did not verify: %v", err)
	}
}

func modeString(m os.FileMode) string {
	const digits = "01234567"
	return "0" + string([]byte{
		digits[(m>>6)&7],
		digits[(m>>3)&7],
		digits[m&7],
	})
}
