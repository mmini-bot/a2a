package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// A 401/403 or an unverifiable response is a trust/configuration denial: the
// same request cannot succeed until the roster or local trust changes. The
// sender must stop dialing on backoff timers and resume when the roster moves.
func TestDirectDenialPausesRetriesUntilRosterChanges(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNode(t, "b", rs.pub)
	refuse := newFakeEndpoint(t, b, http.StatusUnauthorized, "")
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, refuse.URL),
	}, a, b)

	msgID := sendText(t, a, "b", "denied until roster fixed")
	pb, ok := a.peer("b")
	if !ok {
		t.Fatal("A has no peer record for B")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := a.syncOnce(ctx, pb)
	if err == nil {
		t.Fatal("sync against a 401 peer succeeded")
	}
	var denied *deniedError
	if !errors.As(err, &denied) {
		t.Fatalf("sync error is %T %v, want a deniedError", err, err)
	}
	if hits := refuse.hits.Load(); hits != 1 {
		t.Fatalf("refusing endpoint was hit %d times, want 1", hits)
	}
	if !a.peerDenied(pb) {
		t.Fatal("peer is not marked denied after HTTP 401")
	}
	if a.syncDue(pb, time.Now().Add(10*time.Minute)) {
		t.Fatal("denied peer is still dialed after its backoff would have expired")
	}

	// Operator remediation: publish a corrected endpoint. The roster seq moves,
	// which clears the denial and lets one probe/sync resume delivery.
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)
	if a.peerDenied(pb) {
		t.Fatal("denial did not expire after the roster changed")
	}
	probeRound(t, a, b)
	if !a.syncDue(pb, time.Now()) {
		t.Fatal("remediated peer is not due to sync")
	}
	if err := a.syncOnce(ctx, pb); err != nil {
		t.Fatalf("sync after roster remediation failed: %v", err)
	}
	got := b.st.ListIn(func(r *store.InRecord) bool { return r.From == "a" })
	if len(got) != 1 || string(got[0].Plaintext) != "denied until roster fixed" {
		t.Fatalf("B has %d matching inbox row(s), want one with the text", len(got))
	}
	out, ok := a.st.GetOut(msgID)
	if !ok || out.State != envelope.Accepted {
		t.Fatalf("A's outbox row is %+v, want ACCEPTED", out)
	}
}

// A 200 response whose A2A-Auth signature cannot be verified is also a
// persistent trust failure, not a retryable network blip.
func TestDirectBadResponseSignaturePausesRetries(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	_ = b
	sendText(t, a, "b", "bad signature")
	pb := pr.pb
	rn, ok := a.rosterNode("b")
	if !ok {
		t.Fatal("A has no roster entry for B")
	}
	a.mu.Lock()
	pb.pin = rn.TLSSPKI
	pb.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
	})}
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := a.syncOnce(ctx, pb)
	var denied *deniedError
	if !errors.As(err, &denied) {
		t.Fatalf("sync error is %T %v, want deniedError", err, err)
	}
	if !a.peerDenied(pb) {
		t.Fatal("peer is not marked denied after bad response signature")
	}
	if a.syncDue(pb, time.Now().Add(10*time.Minute)) {
		t.Fatal("denied peer is still dialed after its backoff would have expired")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
