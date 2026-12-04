package agenttok

// Batch thirteen, item 7 of the review's token section: the operator token file
// gets the same permission check as the agent token files. A lesser local
// principal who can write run/api.token must not be able to reload the node as
// operator.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile writes content at path with the given mode.
func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile is subject to umask; set the mode explicitly.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

const goodToken = "0123456789abcdef0123456789abcdef"

// A world-writable operator token file is refused at open, and the error names
// the file and says why.
func TestOperatorTokenWorldWritableIsRefused(t *testing.T) {
	dir := t.TempDir()
	opPath := filepath.Join(dir, "run", "api.token")
	writeFile(t, opPath, goodToken+"\n", 0o666)

	_, err := Open(dir)
	if err == nil {
		t.Fatalf("a world-writable operator token file was accepted")
	}
	if !strings.Contains(err.Error(), opPath) {
		t.Fatalf("the error does not name the file: %v", err)
	}
	if !strings.Contains(err.Error(), "writable") {
		t.Fatalf("the error does not say why: %v", err)
	}
}

// A group-writable operator token is refused too: the check is group or other.
func TestOperatorTokenGroupWritableIsRefused(t *testing.T) {
	dir := t.TempDir()
	opPath := filepath.Join(dir, "run", "api.token")
	writeFile(t, opPath, goodToken+"\n", 0o660)

	if _, err := Open(dir); err == nil {
		t.Fatalf("a group-writable operator token file was accepted")
	}
}

// A properly private operator token loads, and the operator identity resolves.
func TestOperatorTokenPrivateLoads(t *testing.T) {
	dir := t.TempDir()
	opPath := filepath.Join(dir, "run", "api.token")
	writeFile(t, opPath, goodToken+"\n", 0o640)

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("a private operator token was refused: %v", err)
	}
	if agent, ok := s.Agent(goodToken); !ok || agent != OperatorAgent {
		t.Fatalf("the operator token resolved to %q, %v; want %q", agent, ok, OperatorAgent)
	}
}
