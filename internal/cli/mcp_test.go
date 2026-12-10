package cli

// The command-level half of the start-up contract (design 2.2): a missing
// flag is one line on stderr and exit 1, not a usage dump and not a server
// that starts and then refuses every frame.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPCommandRequiresIdentity(t *testing.T) {
	// Pin the data directory: the instance-resolution note is a separate,
	// deliberate stderr line, and this test is about the identity refusal
	// being exactly one line.
	t.Setenv("A2A_DATA_DIR", t.TempDir())
	token := filepath.Join(t.TempDir(), "agent.token")
	if err := os.WriteFile(token, []byte("agent:scratch/mcp:"+strings.Repeat("k", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"neither flag", []string{"mcp"}, "--token-file"},
		{"no principal", []string{"mcp", "--token-file", token}, "--principal"},
		{"empty principal", []string{"mcp", "--token-file", token, "--principal", "  "}, "--principal"},
		{"empty token file flag", []string{"mcp", "--token-file", "", "--principal", "agent:scratch/mcp"}, "--token-file"},
	}
	// A path with a newline in it is not a second failure: the refusal is one
	// line whatever the operator typed.
	odd := filepath.Join(t.TempDir(), "line\nbreak.token")
	cases = append(cases, struct {
		name string
		args []string
		want string
	}{"path with a newline", []string{"mcp", "--token-file", odd, "--principal", "agent:scratch/mcp"}, "does not exist"})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(c.args, &stdout, &stderr)
			if code != ExitError {
				t.Fatalf("exit %d, want %d (a start-up failure is not a usage error)", code, ExitError)
			}
			if stdout.Len() != 0 {
				t.Fatalf("a refused start-up wrote %q to stdout", stdout.String())
			}
			// Instance resolution may add its own note before the refusal
			// (a node with an installed instance always says so). The
			// refusal itself is one line, and it is the last one.
			lines := strings.Split(strings.TrimSuffix(stderr.String(), "\n"), "\n")
			last := lines[len(lines)-1]
			if !strings.HasPrefix(last, "a2a mcp: ") || !strings.Contains(last, c.want) {
				t.Fatalf("the last stderr line %q is not the refusal naming %s (all: %q)", last, c.want, stderr.String())
			}
			// One refusal line, not a sentence wrapped over several. The
			// instance-resolution notes come before it and are a separate,
			// deliberate contract ("run record at ...", "note: ..."), so
			// they are counted out by prefix rather than tolerated blindly.
			n := 0
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "run record at ") || strings.HasPrefix(line, "note: ") {
					continue
				}
				n++
			}
			if n != 1 {
				t.Fatalf("%d non-note stderr lines, want exactly one (all: %q)", n, stderr.String())
			}
		})
	}
}

// TestOneLineKeepsTheCause: folding a message must not break errors.Is, or
// the CLI would choose an exit code from text instead of from the error.
func TestOneLineKeepsTheCause(t *testing.T) {
	sentinel := errors.New("the cause")
	err := oneLine(fmt.Errorf("token file /tmp/a\nb: %w", sentinel))
	if !errors.Is(err, sentinel) {
		t.Fatalf("oneLine lost the cause: %v", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("oneLine left a newline in %q", err.Error())
	}
	if err := oneLine(nil); err != nil {
		t.Fatalf("oneLine(nil) = %v", err)
	}
}
