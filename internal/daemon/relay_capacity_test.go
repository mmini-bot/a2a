package daemon

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestRelayHubCapacityRetryAfterAndDrain(t *testing.T) {
	a, _, h := relayPeers(t, false)
	now := time.Now()
	for i := 0; i < hub.MaxEnvelopesPerRecipient; i++ {
		_, raw, err := a.makeEnvelope("b", envelope.KindText, []byte(fmt.Sprintf("fill-%d", i)), "text/plain",
			envOpts{Deadline: now.Add(2 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.hub.Put(raw, now); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	id := sendText(t, a, "b", "after-full")
	before := time.Now()
	a.hubDepositWaiting(context.Background())
	row, ok := a.st.GetOut(id)
	if !ok {
		t.Fatal("missing outbox row")
	}
	if !row.HubDeposited.IsZero() || row.State.Final() {
		t.Fatalf("quota refusal was recorded as custody or terminal: %v %s", row.HubDeposited, row.State)
	}
	if row.HubNext.Before(before.Add(50 * time.Second)) {
		t.Fatalf("retry scheduled too early: %v", row.HubNext.Sub(before))
	}
	got, err := h.hub.List("b", time.Now())
	if err != nil || len(got) != hub.MaxEnvelopesPerRecipient {
		t.Fatalf("full mailbox changed on refusal: %d, %v", len(got), err)
	}
	meta, err := hub.Inspect(got[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := h.hub.Ack("b", []hub.Ref{{From: meta.From, MsgID: meta.MsgID}}); err != nil {
		t.Fatal(err)
	}
	if err := a.st.UpdateOut(id, func(o *store.OutRecord) error { o.HubNext = time.Time{}; return nil }); err != nil {
		t.Fatal(err)
	}
	a.hubDepositWaiting(context.Background())
	row, _ = a.st.GetOut(id)
	if row.HubDeposited.IsZero() {
		t.Fatal("freed capacity did not allow the retained row to deposit")
	}
	got, err = h.hub.List("b", time.Now())
	if err != nil || len(got) != hub.MaxEnvelopesPerRecipient {
		t.Fatalf("after drain: %d, %v", len(got), err)
	}
	found := false
	for _, raw := range got {
		if bytes.Equal(raw, row.Envelope) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("drained mailbox does not hold the retained envelope")
	}
}

func TestRelayDisabledExpiresUndeliveredAndKeepsCustody(t *testing.T) {
	a, _, h := relayPeers(t, false)
	id := sendText(t, a, "b", "outstanding")
	a.hubDepositWaiting(context.Background())
	row, ok := a.st.GetOut(id)
	if !ok || row.HubDeposited.IsZero() {
		t.Fatalf("deposit before retirement: %v %+v", ok, row)
	}
	a.cfg.Relay = config.RelayConfig{}
	if err := a.st.UpdateOut(id, func(r *store.OutRecord) error {
		r.Deadline = time.Now().Add(-time.Second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sweeper(ctx)
	limit := time.Now().Add(3 * time.Second)
	for {
		row, _ = a.st.GetOut(id)
		if row.State == envelope.FailedUndelivered {
			break
		}
		if time.Now().After(limit) {
			t.Fatalf("retired relay left row in state %s", row.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	if row.HubDeposited.IsZero() {
		t.Fatal("retaining custody marker was lost after expiry")
	}
	got, err := h.hub.List("b", time.Now())
	if err != nil || len(got) != 1 {
		t.Fatalf("retiring sender dropped hub custody: %d, %v", len(got), err)
	}
}

func TestRelayDisabledPendingMailStaysDirectEligible(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, true)
	rs.publish([]roster.Node{a.pub, withListen(b.pub, "https://b.example")}, a, b)
	a.cfg.Relay = config.RelayConfig{}
	_, id := queueText(t, a, "b", "direct")
	pending := a.pendingFor("b", true)
	if len(pending) != 1 || pending[0].MsgID != id {
		t.Fatalf("pending direct candidate missing: %+v", pending)
	}
}
