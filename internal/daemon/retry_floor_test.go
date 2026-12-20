package daemon

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/roster"
)

// A peer can advertise Retry-After up to the SPEC ceiling, but an excessive or
// hostile value must not park the peer forever.
func TestPeerRetryAfterFloorIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"quota-429", http.StatusTooManyRequests},
		{"busy-503", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := newRosterSigner(t)
			a := newReachNode(t, "a", rs.pub)
			b := newReachNode(t, "b", rs.pub)
			ep := newFakeEndpoint(t, b, tc.status, "999999")
			rs.publish([]roster.Node{
				withListen(a.pub, "https://"+a.listen),
				withListen(b.pub, ep.URL),
			}, a, b)
			sendText(t, a, "b", "bounded retry-after")
			pb, ok := a.peer("b")
			if !ok {
				t.Fatal("A has no peer record for B")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := a.syncOnce(ctx, pb); err == nil {
				t.Fatal("sync against a refusing endpoint succeeded")
			}
			a.mu.Lock()
			wait := time.Until(pb.notBefore)
			a.mu.Unlock()
			if wait > 301*time.Second {
				t.Fatalf("peer wait %s exceeds the 300 s ceiling", wait)
			}
			if wait < 0 {
				t.Fatalf("peer wait is negative: %s", wait)
			}
		})
	}
}

func TestConfiguredBackoffCapCapsRetryAfter(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	a.cfg.BackoffCapSec = 2
	ep := newFakeEndpoint(t, b, http.StatusServiceUnavailable, "999999")
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, ep.URL),
	}, a, b)
	sendText(t, a, "b", "configured backoff cap")
	pb, _ := a.peer("b")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.syncOnce(ctx, pb); err == nil {
		t.Fatal("sync against a busy endpoint succeeded")
	}
	a.mu.Lock()
	wait := time.Until(pb.notBefore)
	a.mu.Unlock()
	if wait > 3*time.Second {
		t.Fatalf("configured 2 s cap left a peer wait of %s", wait)
	}
}
