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
		if os.Getenv("A2A_REQUIRE_MCP_ACCEPTANCE") != "" {
			t.Fatal("the operator-token gate is a non-root check, and A2A_REQUIRE_MCP_ACCEPTANCE is set")
		}
		t.Skip("the operator-token gate is a non-root check: root can open the file whatever its mode")
	}
	bench := NewLocalBench(t, PairOptions{MCPAgent: true})
	h := bench.A
	op := filepath.Join(h.Dir, "run", "api.token")

	// Readable operator bearer: the server must refuse before reading a frame.
	// (The MCP bearer itself stays 0600 throughout; test 17 is the bearer's
	// own permission check, this one is the operator gate.)
	if err := os.Chmod(op, 0o400); err != nil {
		t.Fatalf("chmod operator bearer 0400: %v", err)
	}
	stdout, stderr, code := runMCPToExit(t, h.Dir, h.MCPToken, h.MCPPrincipal)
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

// TestBenchStartupRefusals is the process contract for every refusal: exit 1,
// nothing on stdout, and one diagnostic line. The unit tests call Serve; this
// one runs the binary, so the exit code and the stream split are observed
// rather than inferred.
func TestBenchStartupRefusals(t *testing.T) {
	if os.Geteuid() == 0 {
		if os.Getenv("A2A_REQUIRE_MCP_ACCEPTANCE") != "" {
			t.Fatal("the operator-token gate is a non-root check, and A2A_REQUIRE_MCP_ACCEPTANCE is set")
		}
		t.Skip("the operator-token gate is a non-root check: root can open the file whatever its mode")
	}
	bench := NewLocalBench(t, PairOptions{MCPAgent: true})
	h := bench.A

	// The daemon holds the operator bearer in memory, so copy it while it is
	// still readable and then seal the original - the bench's own procedure,
	// and the state the design's threat model describes. Everything below
	// runs with the operator token genuinely unreadable.
	op := filepath.Join(h.Dir, "run", "api.token")
	opCopy := filepath.Join(t.TempDir(), "operator.token")
	raw, err := os.ReadFile(op)
	if err != nil {
		t.Fatalf("read operator bearer: %v", err)
	}
	if err := os.WriteFile(opCopy, raw, 0o600); err != nil {
		t.Fatalf("copy operator bearer: %v", err)
	}
	if err := os.Chmod(op, 0o000); err != nil {
		t.Fatalf("seal operator bearer: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.token")
	if err := os.WriteFile(bad, []byte(h.MCPPrincipal+":"+strings.Repeat("z", 40)+"\n"), 0o600); err != nil {
		t.Fatalf("write bad bearer: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.token")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write empty bearer: %v", err)
	}

	cases := []struct {
		name      string
		token     string
		principal string
		want      string
	}{
		{"principal mismatch", h.MCPToken, "agent:scratch/other-mcp", "scoped to"},
		{"bearer the daemon rejects", bad, h.MCPPrincipal, "did not accept the bearer"},
		{"empty bearer file", empty, h.MCPPrincipal, "is empty"},
		{"missing bearer file", filepath.Join(t.TempDir(), "gone.token"), h.MCPPrincipal, "does not exist"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, code := runMCPToExit(t, h.Dir, c.token, c.principal)
			if code != 1 {
				t.Fatalf("exited %d, want 1 (stderr: %s)", code, stderr)
			}
			if stdout != "" {
				t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
			}
			if !strings.Contains(stderr, c.want) {
				t.Fatalf("the refusal %q does not name %q", stderr, c.want)
			}
			n := 0
			for _, line := range strings.Split(strings.TrimSuffix(stderr, "\n"), "\n") {
				if strings.HasPrefix(line, "a2a mcp: ") {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d refusal lines, want exactly one: %q", n, stderr)
			}
		})
	}

	t.Run("operator bearer", func(t *testing.T) {
		stdout, stderr, code := runMCPToExit(t, h.Dir, opCopy, h.MCPPrincipal)
		if code != 1 {
			t.Fatalf("an operator bearer exited %d, want 1 (stderr: %s)", code, stderr)
		}
		if stdout != "" {
			t.Fatalf("a refused start-up wrote to stdout: %q", stdout)
		}
		if !strings.Contains(stderr, "not an agent token") {
			t.Fatalf("the refusal %q does not say the bearer's kind is wrong", stderr)
		}
	})
}

// runMCPToExit starts the server with no frames and returns what it wrote.
func runMCPToExit(t *testing.T, dataDir, tokenFile, principal string) (stdout, stderr string, code int) {
	t.Helper()
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	cmd := exec.Command(binPath, "mcp", "--data-dir", dataDir, "--token-file", tokenFile, "--principal", principal)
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
