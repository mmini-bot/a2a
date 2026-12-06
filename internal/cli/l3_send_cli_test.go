package cli

// The exit code an adapter branches on, asserted through a real daemon and the
// real CLI: `a2a send --data-class L3` with a body that is not a reference is
// exit 8 POLICY_REFUSED (SPEC 9), not a usage error and not exit 1.

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/daemon"
)

func TestSendL3PolicyRefusalExits8(t *testing.T) {
	f := buildDoctorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitForAPI(t, f.dd)

	code, out, errs := cliSend(t, f.dd, "--to", "b", "--data-class", "L3",
		"--text", "please read the vault item and summarise it")
	if code != ExitPolicyRefused {
		t.Fatalf("exit %d, want %d (exit 8 POLICY_REFUSED)\nstdout: %s\nstderr: %s",
			code, ExitPolicyRefused, out, errs)
	}
	if !strings.Contains(errs, "L3_PAYLOAD_FORBIDDEN") {
		t.Fatalf("stderr does not name the code:\n%s", errs)
	}
	if strings.Contains(errs, "please read the vault item") {
		t.Fatalf("stderr echoes the refused body:\n%s", errs)
	}
	// Nothing was queued: the first refusal is the only answer this node gave.
	if n := len(outboxFiles(t, f.dd)); n != 0 {
		t.Fatalf("%d outbox files after a policy refusal, want 0", n)
	}
}
