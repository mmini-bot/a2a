package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/roster"
)

func relayHubMux(h *reachNode, fetch authedHandler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/hub/deposit", h.admit(h.handleHubDeposit))
	mux.HandleFunc("POST /v1/hub/fetch", h.admit(fetch))
	mux.HandleFunc("POST /v1/hub/ack", h.admit(h.handleHubAck))
	return mux
}

func signedEnvelopePage(h *reachNode, raws ...[]byte) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
		list := make([]string, 0, len(raws))
		for _, raw := range raws {
			list = append(list, base64.StdEncoding.EncodeToString(raw))
		}
		h.writeSigned(w, r, peerID, f.Nonce, map[string]any{"envelopes_b64": list})
	}
}

func TestRelayHubTamperedEnvelopeRejectedAndRetained(t *testing.T) {
	a, b, h := relayPeers(t, false)
	id := sendText(t, a, "b", "tamper check")
	if gate, _ := a.st.GetOut(id); gate == nil {
		t.Fatal("send did not queue the message")
	}
	a.hubDepositWaiting(context.Background())
	stored, err := h.hub.List("b", time.Now())
	if err != nil || len(stored) != 1 {
		t.Fatalf("deposit: %d %v", len(stored), err)
	}
	e, err := envelope.Parse(stored[0])
	if err != nil || e.Payload == nil || e.Payload.CT == "" {
		t.Fatalf("parse deposited envelope: %v", err)
	}
	mutated := []byte(e.Payload.CT)
	if mutated[0] == 'A' {
		mutated[0] = 'B'
	} else {
		mutated[0] = 'A'
	}
	tampered := bytes.Replace(stored[0], []byte(e.Payload.CT), mutated, 1)
	if bytes.Equal(tampered, stored[0]) {
		t.Fatal("fixture did not change the ciphertext")
	}
	p, _ := b.peer("h")
	p.client.Transport = relayTransport(relayHubMux(h, signedEnvelopePage(h, tampered)).ServeHTTP)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 0 {
		t.Fatalf("tampered envelope entered the inbox: %d", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 1 {
		t.Fatalf("tampered envelope caused the hub copy to be removed: %d %v", len(left), err)
	}
	p.client.Transport = relayTransport(relayHubMux(h, h.handleHubFetch).ServeHTTP)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Fatalf("genuine envelope was not accepted after restoring the hub: %d", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
		t.Fatalf("genuine envelope was not acked: %d %v", len(left), err)
	}
}

func TestRelayHubReplayCreatesOneInboxRow(t *testing.T) {
	a, b, h := relayPeers(t, false)
	sendText(t, a, "b", "replay check")
	a.hubDepositWaiting(context.Background())
	stored, err := h.hub.List("b", time.Now())
	if err != nil || len(stored) != 1 {
		t.Fatalf("deposit: %d %v", len(stored), err)
	}
	p, _ := b.peer("h")
	p.client.Transport = relayTransport(relayHubMux(h, signedEnvelopePage(h, stored[0], stored[0])).ServeHTTP)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Fatalf("replayed envelope created %d inbox rows", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
		t.Fatalf("replayed envelope was not acked: %d %v", len(left), err)
	}
}

func TestRelayHubSilentDiscardRecoversOnNextPoll(t *testing.T) {
	a, b, h := relayPeers(t, false)
	sendText(t, a, "b", "silent discard")
	a.hubDepositWaiting(context.Background())
	if stored, err := h.hub.List("b", time.Now()); err != nil || len(stored) != 1 {
		t.Fatalf("deposit: %d %v", len(stored), err)
	}
	p, _ := b.peer("h")
	p.client.Transport = relayTransport(relayHubMux(h, signedEnvelopePage(h)).ServeHTTP)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 0 {
		t.Fatalf("empty hub page created an inbox row: %d", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 1 {
		t.Fatalf("silent discard unexpectedly removed custody: %d %v", len(left), err)
	}
	p.client.Transport = relayTransport(relayHubMux(h, h.handleHubFetch).ServeHTTP)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 1 {
		t.Fatalf("message not recovered on the next poll: %d", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
		t.Fatalf("recovered message was not acked: %d %v", len(left), err)
	}
}

func TestRelayHubRemovedMemberCannotFetchCustody(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	h := newReachNodeWith(t, "h", rs.pub, false)
	rs.publish([]roster.Node{a.pub, b.pub, withListen(h.pub, "https://hub.example")}, a, b, h)
	localMailbox(t, h)
	for _, n := range []*reachNode{a, b} {
		n.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
		p, _ := n.peer("h")
		p.pin = h.pub.TLSSPKI
		p.client = &http.Client{Transport: relayTransport(relayHubMux(h, h.handleHubFetch).ServeHTTP)}
	}
	sendText(t, a, "b", "member check")
	a.hubDepositWaiting(context.Background())
	if stored, err := h.hub.List("b", time.Now()); err != nil || len(stored) != 1 {
		t.Fatalf("deposit: %d %v", len(stored), err)
	}
	// Remove b from the roster seen by the hub and sender. The old client
	// keeps its keys and configuration, so the hub must reject its fetch.
	rs.publish([]roster.Node{a.pub, withListen(h.pub, "https://hub.example")}, a, h)
	b.hubPull(context.Background())
	if rows := inboxFrom(b, "a", false); len(rows) != 0 {
		t.Fatalf("removed member fetched %d rows", len(rows))
	}
	if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 1 {
		t.Fatalf("removed member fetch dropped hub custody: %d %v", len(left), err)
	}
}
