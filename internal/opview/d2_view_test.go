package opview

// D2 case 23: the inbox projection drops receipt-kind rows and never publishes
// a claim. Recovery needs no claim field, and a projected claim would be a
// capability: any local reader could finish a row the responder holds with its
// own outcome and detail (ARCH-341 sections 2.3, 3.6.3).

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestReceiptKindIsNeverAnInboxRow(t *testing.T) {
	now := time.Now()
	row := &store.InRecord{From: "b", MsgID: "r1", Kind: envelope.KindReceipt,
		State: envelope.RxAvailable, Deadline: now.Add(time.Hour)}
	if InboxFilter("a", true, now)(row) {
		t.Fatal("a receipt envelope was admitted to the inbox, even with all states")
	}
	rejected := &store.InRecord{From: "b", MsgID: "r2", Kind: envelope.KindText,
		State: envelope.RxAvailable, Rejected: true, Deadline: now.Add(time.Hour)}
	if InboxFilter("a", true, now)(rejected) {
		t.Fatal("a rejected row was admitted to the inbox, even with all states")
	}
}

func TestInboxProjectionPublishesNoClaim(t *testing.T) {
	row := &store.InRecord{
		From: "b", MsgID: "m1", Kind: envelope.KindText, FromAgent: "peer",
		State: envelope.RxTaken, ContentType: "msg.text", Plaintext: []byte("hi"),
		Claim:      &store.Claim{Key: "IDEM-SECRET"},
		TakenBy:    "AGENT-A",
		TakenClaim: "CLAIM-SECRET",
		Deadline:   time.Now().Add(time.Hour),
	}
	raw, err := json.Marshal(InboxItem(row))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secret := range []string{"CLAIM-SECRET", "IDEM-SECRET"} {
		if strings.Contains(text, secret) {
			t.Fatalf("the projection leaked %q: %s", secret, text)
		}
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"taken_claim", "claim", "taken_by"} {
		if _, ok := fields[key]; ok {
			t.Fatalf("the projection has a claim field %q: %s", key, text)
		}
	}
}
