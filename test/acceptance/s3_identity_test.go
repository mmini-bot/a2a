// S3: the MCP identity boundary on a real start-up (design 2.11, test 36).
//
// The unit test proves the check function; this one proves the process. The
// daemon loads its operator bearer at start-up, and then the bench makes the
// file unreadable - the design's own bench procedure - so the MCP process
// genuinely cannot open it. 0400 is the readable case and must exit 1 with no
// stdout; 000 is the deployed shape and must start and answer whoami.

package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBenchOperatorTokenGate(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the operator-token gate is a non-root check: root can open the file whatever its mode")
	}
	bench := NewLocalBench(t, PairOptions{MCPAgent: true})
	h := bench.A
	op := filepath.Join(h.Dir, "run", "api.token")

	// Readable operator bearer: the server must refuse before reading a frame.
	if err := os.Chmod(op, 0o400); err != nil {
		t.Fatalf("chmod operator bearer 0400: %v", err)
	}
	stdout, stderr, code := runMCPToExit(t, h)
	if code != 1 {
		t.Fatalf("a readable operator bearer exited %d, want 1 (stderr: %s)", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "operator bearer") || !strings.Contains(stderr, "mode 000") {
		t.Fatalf("the refusal %q does not name the operator bearer and the state it needs", stderr)
	}

	// Unreadable operator bearer: the server starts and reports the bearer's
	// scope. startMCP seals the file itself, exactly as the design describes.
	if err := os.Chmod(op, 0o000); err != nil {
		t.Fatalf("chmod operator bearer 000: %v", err)
	}
	s := startMCP(t, "gate", h)
	resp := s.request("initialize", map[string]any{"protocolVersion": "2024-11-05"})
	if _, ok := resp["result"].(map[string]any); !ok {
		t.Fatalf("initialize has no result: %v", resp)
	}
	text, isErr := s.call("a2a_whoami", map[string]any{})
	if isErr {
		t.Fatalf("a2a_whoami failed: %s", text)
	}
	var who struct {
		Scope string `json:"scope"`
		Kind  string `json:"kind"`
	}
	if err := json.Unmarshal([]byte(text), &who); err != nil {
		t.Fatalf("a2a_whoami returned unreadable JSON: %q: %v", text, err)
	}
	if who.Scope != h.MCPPrincipal || who.Kind != "agent" {
		t.Fatalf("a2a_whoami = %+v, want the agent bearer %s", who, h.MCPPrincipal)
	}
}

// runMCPToExit starts the server with no frames and returns what it wrote.
func runMCPToExit(t *testing.T, h *Host) (stdout, stderr string, code int) {
	t.Helper()
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	cmd := exec.Command(binPath, "mcp", "--data-dir", h.Dir, "--token-file", h.MCPToken, "--principal", h.MCPPrincipal)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
			se.WriteString(err.Error())
		}
	}
	return so.String(), se.String(), code
}
