package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestStatusReportsHubCustodyAndRetry(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	id := sendText(t, a, "b", "status custody")
	a.hubDepositWaiting(t.Context())
	row, ok := a.st.GetOut(id)
	if !ok || row.HubDeposited.IsZero() {
		t.Fatalf("deposit before status: %v %+v", ok, row)
	}
	st := a.statusOf(row)
	if !st.HubCustody || st.HubDepositedAt == "" || st.HubNext != "" {
		t.Fatalf("custody status = %+v", st)
	}
	if err := a.st.UpdateOut(id, func(r *store.OutRecord) error {
		r.HubNext = time.Now().Add(time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	row, _ = a.st.GetOut(id)
	st = a.statusOf(row)
	if st.HubNext == "" || !strings.Contains(st.HubNext, "T") {
		t.Fatalf("hub retry status = %+v", st)
	}
}

func TestRelayWaitingReasonMentionsHub(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	why := a.waitingForPeer("b", time.Now().Add(time.Hour))
	if !strings.Contains(why, "deposited at hub h") || !strings.Contains(why, "already deposited can still be fetched") {
		t.Fatalf("relay waiting reason = %q", why)
	}
	if strings.Contains(why, "nobody delivers it") {
		t.Fatalf("relay waiting reason still claims nobody delivers: %q", why)
	}
	a.cfg.Relay = config.RelayConfig{}
	why = a.waitingForPeer("b", time.Now().Add(time.Hour))
	if !strings.Contains(why, "nobody delivers it") || !strings.Contains(why, "relay is not configured") {
		t.Fatalf("direct waiting reason = %q", why)
	}
}
