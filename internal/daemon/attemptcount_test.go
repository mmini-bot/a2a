package daemon

// Regression test for an attempt counted when nothing was sent.
//
// An attempt means an envelope went on the wire. The sync used to count it
// before calling the peer; when every endpoint of the peer was backing off, the
// call sent nothing, the record went back to QUEUED with its attempt counter
// one higher, and the real send came later: the sender then showed one attempt
// more than the receiver ever saw (the T6 acceptance test failed on it, "sender
// attempts = 3, want 2").

import (
	"errors"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/roster"
)

// syncExchanges counts the sync exchanges that reached the real node.
func syncExchanges(m *meteredEndpoint) int {
	n := 0
	for _, x := range m.exchanges() {
		if x.path == "/v1/sync" {
			n++
		}
	}
	return n
}

// With every endpoint of the peer backing off, a sync round returns without
// changing the record (state, attempts, history), without sending anything,
// and without counting a failure against the peer. Once the backoff has
// passed, the next round counts exactly one attempt and delivers the envelope
// once.
//
// Expected to fail on the code before the fix: syncOnce called markAttempt
// before the call, so the skipped round left Attempts at 1 (and a history entry
// "attempt 1") with nothing sent, and the real send then made it 2.
func TestSyncWithEveryEndpointBackingOffCountsNoAttempt(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	meter := newMeteredEndpoint(t, b) // sees every exchange that reaches b
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, meter.URL),
	}, a, b)
	pb, _ := a.peer("b")
	id := sendText(t, a, "b", "sent exactly once")

	// Every endpoint of b is inside its backoff, for a little under a second.
	const backoff = 700 * time.Millisecond
	until := time.Now().Add(backoff)
	a.mu.Lock()
	a.syncEndpointsLocked(pb, []string{meter.URL}) // as the first real call would, so it cannot reset the backoff below
	pb.epLocked(meter.URL).notBefore = until
	a.mu.Unlock()
	before, _ := a.st.GetOut(id)

	ctx, cancel := syncCtx()
	defer cancel()
	for round := 1; round <= 2; round++ {
		err := a.syncOnce(ctx, pb)
		var backedOff *backedOffError
		if !errors.As(err, &backedOff) {
			t.Fatalf("round %d while every endpoint backs off returned %v, want the backed-off error", round, err)
		}
		o, _ := a.st.GetOut(id)
		if o.Attempts != 0 || o.State != envelope.Queued || len(o.History) != len(before.History) {
			t.Errorf("round %d changed the record: attempts %d (want 0), state %s (want QUEUED), history %d entries (was %d)",
				round, o.Attempts, o.State, len(o.History), len(before.History))
		}
		if n := syncExchanges(meter); n != 0 {
			t.Errorf("round %d put %d exchange(s) on the wire although every endpoint was backing off", round, n)
		}
		a.mu.Lock()
		failures, lastErr, notBefore := pb.failures, pb.lastErr, pb.notBefore
		a.mu.Unlock()
		if failures != 0 || lastErr != "" {
			t.Errorf("round %d counted a failure against the peer: failures %d, last error %q", round, failures, lastErr)
		}
		if !notBefore.Equal(until) {
			t.Errorf("round %d should have waited for the endpoint to come due (%s), got not-before %s", round, until, notBefore)
		}
	}

	// The backoff passes; nobody does anything else.
	for time.Now().Before(until.Add(50 * time.Millisecond)) {
		time.Sleep(25 * time.Millisecond)
	}
	if err := a.syncOnce(ctx, pb); err != nil {
		t.Fatalf("the round after the backoff failed: %v", err)
	}
	o, _ := a.st.GetOut(id)
	if o.Attempts != 1 || o.State != envelope.Accepted {
		t.Errorf("after the backoff the record shows %d attempt(s) in state %s, want exactly 1 and ACCEPTED", o.Attempts, o.State)
	}
	if n := syncExchanges(meter); n != 1 {
		t.Errorf("%d sync exchange(s) reached the receiver, want exactly 1", n)
	}
	rows := runnableFrom(b, "a")
	if len(rows) != 1 || rows[0].AttemptsSeen != 1 {
		t.Errorf("the receiver should hold one record seen once, got %d row(s)", len(rows))
	}
}
