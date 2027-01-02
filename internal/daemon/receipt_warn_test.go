package daemon

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestTerminalLegacyReceiptScanDoesNotWarn(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	n := &Node{
		dataDir: dir, st: st, cfg: &config.Config{NodeID: "b"},
		log: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	_, e := signedStoredReceipt(t, n)
	e.CorrelationID = ""
	legacy, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	row := &store.OutRecord{
		MsgID: e.MsgID, Peer: "a", Kind: envelope.KindReceipt, IsReceipt: true,
		ReceiptFor: e.InReplyTo, CreatedAt: e.CreatedAt,
		Deadline: time.Now().Add(time.Hour), State: envelope.Accepted,
		Envelope: legacy, PayloadHash: e.PayloadHash,
		ContentType: e.Payload.ContentType, ContentTypeKnown: true,
	}
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got := n.pendingCount("a", true); got != 0 {
		t.Fatalf("terminal receipt counted as pending: %d", got)
	}
	if got := n.dueCount("a", now); got != 0 {
		t.Fatalf("terminal receipt counted as due: %d", got)
	}
	if got := len(n.pendingFor("a", true)); got != 0 {
		t.Fatalf("terminal receipt offered for exchange: %d", got)
	}
	if strings.Contains(logs.String(), "receipt withheld") {
		t.Fatalf("terminal receipt scan logged a warning: %s", logs.String())
	}

	if n.canSendStored(row) {
		t.Fatal("legacy receipt without a stage was accepted for sending")
	}
	first := strings.Count(logs.String(), "receipt withheld")
	if first != 1 {
		t.Fatalf("want one warning for the first validation, got %d: %s", first, logs.String())
	}
	n.canSendStored(row)
	if got := strings.Count(logs.String(), "receipt withheld"); got != first {
		t.Fatalf("repeated validation logged again: %d -> %d", first, got)
	}
}
