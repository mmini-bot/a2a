package daemon

import (
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/doctor"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestHealthQueueObservability(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	e, _ := queueText(t, a, "b", "health observability")
	if err := a.st.UpdateOut(e.MsgID, func(r *store.OutRecord) error {
		r.RetryCount = 2
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	created := ids.Format(time.Now().Add(-2 * time.Minute))
	deadline := time.Now().Add(time.Hour)
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		rows := []*store.InRecord{
			{From: "b", MsgID: "m1", Kind: envelope.KindText, State: envelope.RxAccepted, CreatedAt: created, Deadline: deadline, PayloadHash: "p1", Envelope: fixtureEnvelope("b", "a", "m1", envelope.KindText)},
			{From: "b", MsgID: "m2", Kind: envelope.KindText, Rejected: true, CreatedAt: created, Deadline: deadline, PayloadHash: "p2", Envelope: fixtureEnvelope("b", "a", "m2", envelope.KindText)},
			{From: "b", MsgID: "m3", Kind: envelope.KindText, State: envelope.RxExpired, CreatedAt: created, Deadline: deadline, PayloadHash: "p3", Envelope: fixtureEnvelope("b", "a", "m3", envelope.KindText)},
			{From: "b", MsgID: "m4", Kind: envelope.KindText, State: envelope.RxAvailable, DuplicateOf: "m1", CreatedAt: created, Deadline: deadline, PayloadHash: "p4", Envelope: fixtureEnvelope("b", "a", "m4", envelope.KindText)},
		}
		for _, r := range rows {
			if err := tx.Put(r); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p, ok := a.peer("b")
	if !ok {
		t.Fatal("peer b missing")
	}
	a.mu.Lock()
	p.quotaRefused = 4
	a.mu.Unlock()
	a.outSem <- struct{}{}
	defer func() { <-a.outSem }()

	raw, err := a.apiHealth(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := raw.(map[string]any)
	outState := h["outbox_by_state"].(map[string]int)
	if outState[string(envelope.Queued)] != 1 {
		t.Fatalf("outbox_by_state = %+v, want one QUEUED", outState)
	}
	if h["outbox_retries_total"] != 2 {
		t.Fatalf("outbox_retries_total = %v, want 2", h["outbox_retries_total"])
	}
	if h["oldest_outbox_pending_age_s"].(int64) < 0 {
		t.Fatalf("oldest_outbox_pending_age_s = %v", h["oldest_outbox_pending_age_s"])
	}
	inState := h["inbox_by_state"].(map[string]int)
	if inState[string(envelope.RxAccepted)] != 1 || inState["REJECTED"] != 1 ||
		inState[string(envelope.RxExpired)] != 1 || inState[string(envelope.RxAvailable)] != 1 {
		t.Fatalf("inbox_by_state = %+v", inState)
	}
	if h["inbox_rejected_total"] != 1 || h["inbox_expired_total"] != 1 || h["inbox_duplicates_total"] != 1 {
		t.Fatalf("inbox counters = rejected:%v expired:%v duplicates:%v",
			h["inbox_rejected_total"], h["inbox_expired_total"], h["inbox_duplicates_total"])
	}
	if h["oldest_inbox_pending_age_s"].(int64) < 60 {
		t.Fatalf("oldest_inbox_pending_age_s = %v, want at least 60", h["oldest_inbox_pending_age_s"])
	}
	if h["quota_refused_total"] != int64(4) {
		t.Fatalf("quota_refused_total = %v, want 4", h["quota_refused_total"])
	}
	if h["outbound_sessions_in_use"] != 1 || h["inbound_sessions_in_use"] != 0 {
		t.Fatalf("sessions in use: out=%v in=%v", h["outbound_sessions_in_use"], h["inbound_sessions_in_use"])
	}
	if h["connections_open"] != 0 || h["store_problems"] != 0 {
		t.Fatalf("connections_open=%v store_problems=%v", h["connections_open"], h["store_problems"])
	}
	if _, ok := h["outbox_bytes_by_state"].(map[string]int64); !ok {
		t.Fatal("outbox_bytes_by_state missing or wrong type")
	}
	if _, ok := h["inbox_bytes_by_state"].(map[string]int64); !ok {
		t.Fatal("inbox_bytes_by_state missing or wrong type")
	}
	free, ok := h["disk_free_bytes"].(int64)
	if !ok || free <= 0 {
		t.Fatalf("disk_free_bytes = %v, want a positive byte count", h["disk_free_bytes"])
	}
	low, ok := h["disk_low"].(bool)
	if !ok || low != (free < doctor.DiskReserve) {
		t.Fatalf("disk_low = %v for %d bytes, want %v", h["disk_low"], free, free < doctor.DiskReserve)
	}
	for _, key := range []string{"storage_blob_files", "storage_partial_files", "storage_tmp_files"} {
		if _, ok := h[key].(int); !ok {
			t.Fatalf("%s missing or wrong type: %v", key, h[key])
		}
	}
	for _, key := range []string{"storage_blob_bytes", "storage_partial_bytes", "storage_tmp_bytes",
		"storage_audit_bytes", "storage_audit_archive_bytes"} {
		if v, ok := h[key].(int64); !ok || v < 0 {
			t.Fatalf("%s missing or negative: %v", key, h[key])
		}
	}
	if h["storage_audit_bytes"].(int64) <= 0 {
		t.Fatal("storage_audit_bytes should include the enqueue audit lines")
	}
}

func TestDiskLowThreshold(t *testing.T) {
	if diskLow(doctor.DiskReserve-1) != true {
		t.Fatal("one byte below DiskReserve should be low")
	}
	if diskLow(doctor.DiskReserve) != false {
		t.Fatal("exactly DiskReserve should not be low")
	}
	if diskLow(-1) != false {
		t.Fatal("unknown free space should not report low")
	}
}
