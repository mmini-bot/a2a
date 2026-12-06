package cli

// The second L3 refusal code, also through a real daemon and the real CLI: a
// valid reference to a peer that is not on the receiver allow-list is exit 8,
// and the process says which code refused it.

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/daemon"
)

const validRef = `{"schema":"a2a.l3-ref/1","request_id":"REQ-1","operation":"read",` +
	`"purpose":"retention_check","ref":"vault://keeper/items/01J8Z3K4T9",` +
	`"approval":{"id":"APR-1","status":"pending"}}`

func TestSendL3ReceiverUnverifiedExits8(t *testing.T) {
	// The purposes allow-list is satisfied, so the refusal is the receiver
	// list and not the purpose check.
	t.Setenv("A2A_L3_PURPOSES", "retention_check")
	t.Setenv("A2A_L3_RECEIVERS", "")
	f := buildDoctorFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- daemon.Run(ctx, f.dd, Version, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitForAPI(t, f.dd)

	code, out, errs := cliSend(t, f.dd, "--to", "b", "--data-class", "L3", "--text", validRef)
	if code != ExitPolicyRefused {
		t.Fatalf("exit %d, want %d (exit 8 POLICY_REFUSED)\nstdout: %s\nstderr: %s",
			code, ExitPolicyRefused, out, errs)
	}
	if !strings.Contains(errs, "L3_RECEIVER_UNVERIFIED") {
		t.Fatalf("stderr does not name L3_RECEIVER_UNVERIFIED:\n%s", errs)
	}
	if strings.Contains(errs, "vault://") {
		t.Fatalf("stderr echoes the handle:\n%s", errs)
	}
	if n := len(outboxFiles(t, f.dd)); n != 0 {
		t.Fatalf("%d outbox files after a receiver refusal, want 0", n)
	}
}
