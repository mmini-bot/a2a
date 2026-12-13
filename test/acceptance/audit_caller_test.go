package acceptance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSendIsAuditedWithItsCaller asserts that a local send leaves a record of who
// asked for it.
//
// Before this, audit.log carried the message and not the author: a node that
// emitted a dozen messages in thirty seconds could not answer "which process
// wrote these?" from its own logs, because the caller's principal was known (the
// bearer names it) and never written down. That gap cost an hour of forensics on
// a live incident.
func TestSendIsAuditedWithItsCaller(t *testing.T) {
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	defer b.A.KillDaemon()
	defer b.B.KillDaemon()
	b.WaitReady()

	so, se, code := b.A.Run("send", "--to", "b", "--text", "audited send")
	if code != 0 {
		t.Fatalf("send: exit %d\n%s\n%s", code, so, se)
	}

	logPath := filepath.Join(b.A.Dir, "log", "audit.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}

	var found map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		if ev["event"] == "local_api_send" {
			found = ev
		}
	}
	if found == nil {
		t.Fatalf("no local_api_send event in the audit log: a send is still unattributable")
	}

	// The principal is the part that answers "who": a bearer names exactly one.
	principal, _ := found["principal"].(string)
	if principal == "" {
		t.Errorf("the audit line has no principal: %v", found)
	}
	if principal != "operator" && !strings.Contains(principal, ":") {
		t.Errorf("principal %q is not one of operator / human:<id> / agent:<node>/<name>", principal)
	}

	// The user agent is what separates a CLI call from a script or a browser when
	// two of them share the same operator bearer.
	ua, _ := found["user_agent"].(string)
	if ua == "" {
		t.Errorf("the audit line has no user agent, so two callers sharing a bearer stay indistinguishable: %v", found)
	}

	if peer, _ := found["peer"].(string); peer != "b" {
		t.Errorf("audit line names peer %q, want b", peer)
	}
	if id, _ := found["msg_id"].(string); id == "" {
		t.Errorf("audit line has no msg_id: %v", found)
	}

	// The line must carry no payload text: the audit is for attribution, and the
	// body belongs nowhere near it.
	for _, k := range []string{"text", "payload", "body"} {
		if _, present := found[k]; present {
			t.Errorf("audit line carries %q; attribution does not need the message body", k)
		}
	}
}
