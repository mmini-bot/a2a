//go:build !windows

package agenttok

// The Unix rule is unchanged by batch thirty-three: a token file group or other
// can write is refused with the same sentence as before, because on this
// platform the mode is the protection and it is a correct answer.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorldWritableTokenIsStillRefusedWithTheSameSentence(t *testing.T) {
	dir := t.TempDir()
	opPath := filepath.Join(dir, "run", "api.token")
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opPath, []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(opPath, 0o666); err != nil {
		t.Fatal(err)
	}

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a world-writable operator token file was accepted")
	}
	want := opPath + " is writable by group or other (mode 0666); the operator bearer token another user can rewrite is not a scope"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the Unix refusal changed:\n got: %v\nwant: %s", err, want)
	}
}

func TestAgentTokenWorldWritableIsStillRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run", "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "api.token"), []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "run", "agents", "alpha.token")
	if err := os.WriteFile(p, []byte(strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o660); err != nil {
		t.Fatal(err)
	}

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a group-writable agent token file was accepted")
	}
	want := p + " is writable by group or other (mode 0660); a bearer token another user can rewrite is not a scope"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the Unix refusal changed:\n got: %v\nwant: %s", err, want)
	}
}
