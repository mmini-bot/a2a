package cli

// a2a send --idem against a real daemon: the same flag the local API merges.

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/daemon"
)

func TestSendIdemFlagMergesRetries(t *testing.T) {
	f := buildDoctorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitForAPI(t, f.dd)

	code, out, errs := cliSend(t, f.dd, "--to", "b", "--text", "hello", "--idem", "k")
	if code != ExitOK {
		t.Fatalf("first send: exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	id := strings.TrimSpace(out)
	if id == "" {
		t.Fatal("first send printed no message id")
	}
	hash := outboxPayload(t, f.dd, id)
	if n := len(outboxFiles(t, f.dd)); n != 1 {
		t.Fatalf("first send left %d outbox files, want 1", n)
	}

	code, out, errs = cliSend(t, f.dd, "--to", "b", "--text", "hello", "--idem", "k")
	if code != ExitOK {
		t.Fatalf("retry: exit %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	if strings.TrimSpace(out) != id {
		t.Fatalf("retry printed %q, want %s", strings.TrimSpace(out), id)
	}
	if n := len(outboxFiles(t, f.dd)); n != 1 {
		t.Fatalf("retry left %d outbox files, want 1", n)
	}

	code, out, errs = cliSend(t, f.dd, "--to", "b", "--text", "hello", "--idem", "other")
	if code != ExitOK {
		t.Fatalf("different idem: exit %d\nstderr: %s", code, errs)
	}
	other := strings.TrimSpace(out)
	if other == "" || other == id {
		t.Fatalf("different idem printed %q, want a new id", other)
	}

	code, out, errs = cliSend(t, f.dd, "--to", "b", "--text", "hello")
	if code != ExitOK {
		t.Fatalf("empty idem: exit %d\nstderr: %s", code, errs)
	}
	blank1 := strings.TrimSpace(out)
	code, out, errs = cliSend(t, f.dd, "--to", "b", "--text", "hello")
	if code != ExitOK {
		t.Fatalf("second empty idem: exit %d\nstderr: %s", code, errs)
	}
	blank2 := strings.TrimSpace(out)
	if blank1 == "" || blank2 == "" || blank1 == blank2 || blank1 == id || blank2 == id || blank1 == other || blank2 == other {
		t.Fatalf("empty idem printed %q and %q, want two new ids", blank1, blank2)
	}
	if n := len(outboxFiles(t, f.dd)); n != 4 {
		t.Fatalf("outbox has %d files, want 4 (one merged key, one other key, two without a key)", n)
	}

	code, out, errs = cliSend(t, f.dd, "--to", "b", "--text", "goodbye", "--idem", "k")
	if code == ExitOK {
		t.Fatalf("different body exited 0\nstdout: %s\nstderr: %s", out, errs)
	}
	if strings.TrimSpace(out) != id {
		t.Fatalf("different body stdout = %q, want the original id %s\nstderr: %s", strings.TrimSpace(out), id, errs)
	}
	if !strings.Contains(errs, "CONFLICT") || !strings.Contains(errs, id) {
		t.Fatalf("different body stderr does not name the conflict and %s:\n%s", id, errs)
	}
	if n := len(outboxFiles(t, f.dd)); n != 4 {
		t.Fatalf("conflict left %d outbox files, want 4", n)
	}
	if got := outboxPayload(t, f.dd, id); got != hash {
		t.Fatalf("original payload hash changed from %s to %s", hash, got)
	}
}

func cliSend(t *testing.T, dd string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb strings.Builder
	all := append([]string{"send", "--data-dir", dd, "--from-agent", "cli"}, args...)
	code := Run(all, &out, &errb)
	return code, out.String(), errb.String()
}

// ARCH-383: a send names its sender. Without --from-agent or --token-file the
// CLI refuses with a usage error and names the flag; it must not fall back to
// the legacy operator bearer.
func TestSendRequiresFromAgent(t *testing.T) {
	f := buildDoctorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitForAPI(t, f.dd)

	var out, errb strings.Builder
	code := Run([]string{"send", "--data-dir", f.dd, "--to", "b", "--text", "hello"}, &out, &errb)
	if code != ExitUsage {
		t.Fatalf("send without --from-agent: exit %d, want %d (stdout %q stderr %q)", code, ExitUsage, out.String(), errb.String())
	}
	if !strings.Contains(errb.String(), "--from-agent") {
		t.Fatalf("refusal does not name --from-agent: %q", errb.String())
	}
	if n := len(outboxFiles(t, f.dd)); n != 0 {
		t.Fatalf("%d outbox files after a refused send, want 0", n)
	}
}

func waitForAPI(t *testing.T, dd string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		b, err := os.ReadFile(filepath.Join(dd, "run", "api.addr"))
		if err == nil && strings.TrimSpace(string(b)) != "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the daemon published no run/api.addr: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func outboxFiles(t *testing.T, dd string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dd, "state", "outbox"))
	if err != nil {
		t.Fatalf("outbox: %v", err)
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return names
}

func outboxPayload(t *testing.T, dd, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dd, "state", "outbox", id+".json"))
	if err != nil {
		t.Fatalf("reading outbox %s: %v", id, err)
	}
	var row struct {
		PayloadHash string `json:"payload_hash"`
		MsgID       string `json:"msg_id"`
	}
	if err := json.Unmarshal(b, &row); err != nil {
		t.Fatal(err)
	}
	if row.MsgID != id || row.PayloadHash == "" {
		t.Fatalf("outbox row %+v is not %s", row, id)
	}
	return row.PayloadHash
}
