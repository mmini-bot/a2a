package cli

// The command-level half of the start-up contract (design 2.2): a missing
// flag is one line on stderr and exit 1, not a usage dump and not a server
// that starts and then refuses every frame.

import (
	"bytes"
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
			// The refusal is one line, not a sentence wrapped over several:
			// the operator reads one sentence and the client sees none.
			n := 0
			for _, line := range lines {
				if strings.HasPrefix(line, "a2a mcp: ") {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d refusal lines, want exactly one (all: %q)", n, stderr.String())
			}
		})
	}
}
