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

func TestHealthReportsRelayBacklog(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	health, err := a.apiHealth(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := health.(map[string]any)
	if h["relay_enabled"] != true || h["relay_hub"] != "h" || h["relay_is_hub"] != false {
		t.Fatalf("relay health identity = %+v", h)
	}
	sendText(t, a, "b", "pending relay health")
	health, _ = a.apiHealth(nil)
	hm := health.(map[string]any)
	if hm["relay_pending_deposits"] != 1 || hm["relay_in_custody"] != 0 || hm["relay_oldest_pending_age_s"].(int64) < 0 {
		t.Fatalf("pending relay health = %+v", hm)
	}
	a.hubDepositWaiting(t.Context())
	health, _ = a.apiHealth(nil)
	hm = health.(map[string]any)
	if hm["relay_pending_deposits"] != 0 || hm["relay_in_custody"] != 1 {
		t.Fatalf("custody relay health = %+v", hm)
	}
	_, id := queueText(t, a, "b", "retry relay health")
	if err := a.st.UpdateOut(id, func(r *store.OutRecord) error {
		r.HubNext = time.Now().Add(-time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	health, _ = a.apiHealth(nil)
	hm = health.(map[string]any)
	if hm["relay_pending_deposits"] != 1 || hm["relay_retry_due"] != 1 || hm["relay_next_deposit_at"] == "" {
		t.Fatalf("retry relay health = %+v", hm)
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
