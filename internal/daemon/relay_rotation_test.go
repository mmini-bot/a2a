package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/enckeys"
	"github.com/mmini-bot/a2a/internal/roster"
)

func TestRelayCustodyOpensAfterRecipientRotatesEncKey(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	h := newReachNodeWith(t, "h", rs.pub, false)
	hubNode := withListen(h.pub, "https://hub.example")
	rs.publish([]roster.Node{a.pub, b.pub, hubNode}, a, b, h)
	localMailbox(t, h)
	for _, n := range []*reachNode{a, b} {
		n.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
		p, _ := n.peer("h")
		p.pin = h.pub.TLSSPKI
		p.client = &http.Client{Transport: relayTransport(relayHubMux(h, h.handleHubFetch).ServeHTTP)}
	}
	sendText(t, a, "b", "rotate while in custody")
	a.hubDepositWaiting(context.Background())
	if stored, err := h.hub.List("b", time.Now()); err != nil || len(stored) != 1 {
		t.Fatalf("deposit before rotation: %d %v", len(stored), err)
	}
	old := b.keys.Enc
	fresh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hist, err := enckeys.Open(b.dataDir, fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err := hist.Retain(old, time.Now()); err != nil {
		t.Fatal(err)
	}
	b.enc = hist
	b.keys.Enc = fresh
	rs.publish([]roster.Node{a.pub, a2aPub(b), hubNode}, a, b, h)
	b.hubPull(context.Background())
	rows := inboxFrom(b, "a", false)
	if len(rows) != 1 {
		t.Fatalf("rotated recipient inbox rows = %d", len(rows))
	}
	if string(rows[0].Plaintext) != "rotate while in custody" {
		t.Fatalf("plaintext after rotation = %q", rows[0].Plaintext)
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
		t.Fatalf("custody after rotation delivery: %d %v", len(left), err)
	}
}
