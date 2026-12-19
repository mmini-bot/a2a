package daemon

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayAckFailureRedeliversOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runAckFailureRedelivery(t)
	})
}

func runAckFailureRedelivery(t *testing.T) {
	a, b, h := relayPeers(t, false)
	id := sendText(t, a, "b", "ack drop")
	a.hubDepositWaiting(context.Background())
	if stored, err := h.hub.List("b", time.Now()); err != nil || len(stored) != 1 {
		t.Fatalf("deposit: %d %v", len(stored), err)
	}
	p, _ := b.peer("h")
	real := p.client.Transport
	failed := false
	p.client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/hub/ack" && !failed {
			failed = true
			return nil, errors.New("ack response dropped")
		}
		return real.RoundTrip(r)
	})
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Fatalf("after ack failure inbox rows = %d", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 1 {
		t.Fatalf("ack failure removed custody: %d %v", len(left), err)
	}
	before := receiptRowsFor(b, id)
	time.Sleep(2 * time.Second) // let the failed endpoint's backoff pass
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Fatalf("redelivery created %d inbox rows", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
		t.Fatalf("redelivery did not ack: %d %v", len(left), err)
	}
	if after := receiptRowsFor(b, id); after != before {
		t.Fatalf("redelivery changed receipt rows: %d -> %d", before, after)
	}
}
