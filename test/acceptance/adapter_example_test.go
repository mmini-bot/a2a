package acceptance

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestReferencePythonAdapterCompletesExchange runs the committed reference
// worker against two real daemons. It proves the documented local API and
// agent-scoped bearer sequence completes a request/reply exchange.
func TestReferencePythonAdapterCompletesExchange(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, MCPAgent: true})
	b.WaitReady()

	so, se, code := b.A.Run("send", "--to", "b/b-mcp", "--kind", "msg.task",
		"--text", "hello from acceptance", "--from-agent", "a-mcp")
	if code != 0 {
		t.Fatalf("send: exit %d: %s", code, se)
	}
	msgID := strings.TrimSpace(so)
	if msgID == "" {
		t.Fatalf("send returned no msg_id: %q", so)
	}

	cmd := exec.Command(py, filepath.Join(modRoot, "examples", "reference_worker.py"),
		"--data-dir", b.B.Dir, "--api", b.B.API,
		"--token-file", b.B.MCPToken, "--once")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reference worker failed: %v\n%s", err, out)
	}

	so, se, code = b.B.Run("inbox", "--all", "--json", "--token-file", b.B.MCPToken)
	if code != 0 {
		t.Fatalf("inbox B: exit %d: %s", code, se)
	}
	var rows []struct {
		MsgID string `json:"msg_id"`
		Kind  string `json:"kind"`
		State string `json:"state"`
	}
	if err := json.Unmarshal([]byte(so), &rows); err != nil {
		t.Fatalf("decode B inbox: %v\n%s", err, so)
	}
	found := false
	for _, r := range rows {
		if r.MsgID == msgID {
			found = true
			if r.State != "COMPLETED" {
				t.Fatalf("B row state = %s, want COMPLETED", r.State)
			}
		}
	}
	if !found {
		t.Fatalf("B inbox does not contain %s: %+v", msgID, rows)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		so, se, code = b.A.Run("inbox", "--json", "--token-file", b.A.MCPToken)
		if code == 0 {
			var inbox []struct {
				Kind      string `json:"kind"`
				InReplyTo string `json:"in_reply_to"`
			}
			if json.Unmarshal([]byte(so), &inbox) == nil {
				for _, m := range inbox {
					if m.Kind == "msg.reply" && m.InReplyTo == msgID {
						return
					}
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("A never received the reply to %s (last stderr: %s)", msgID, se)
}
