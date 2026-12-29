package daemon

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// TestSlice11FinalEvidenceCapacity verifies that a final protected row keeps
// its original result while storing up to eight additional distinct receipts
// and logs the ninth as evidence_limit.
func TestSlice11FinalEvidenceCapacity(t *testing.T) {
	a, b, prepared := protectedSyncPair(t)
	peer, _ := a.peer(b.cfg.NodeID)
	if err := a.syncOnce(t.Context(), peer); err != nil {
		t.Fatal(err)
	}
	row, ok := a.st.GetOut(prepared.MsgID)
	if !ok || row.State != envelope.Accepted || len(row.Receipts) != 1 {
		t.Fatalf("accepted row missing: %+v", row)
	}
	var logs bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	deadline := row.Deadline
	created, _ := timeParse(row.CreatedAt)
	base := time.Now().UTC()
	for i := 0; i < 8; i++ {
		at := base.Add(-time.Duration(i) * 100 * time.Millisecond)
		if !at.Before(deadline) || at.Sub(created) > 30*time.Second || at.Before(created.Add(-4*time.Second)) {
			t.Fatal("fixture receipt time outside proof window")
		}
		raw, err := b.makeProtectedReceipt(a.cfg.NodeID, row.MsgID, row.Protected.EnvelopeDigest, at)
		if err != nil {
			t.Fatal(err)
		}
		ans := store.Answer{MsgID: row.MsgID, Status: store.AnswerAccepted, Receipt: raw}
		if err := a.applyDirectAnswer(b.cfg.NodeID, ans); err != nil {
			t.Fatalf("additional receipt %d: %v", i, err)
		}
	}
	row, _ = a.st.GetOut(row.MsgID)
	if row.State != envelope.Accepted || len(row.Receipts) != 1 || len(row.Evidence) != 8 {
		t.Fatalf("after 8 additional: state=%s receipts=%d evidence=%d", row.State, len(row.Receipts), len(row.Evidence))
	}
	// Duplicate of an existing receipt changes nothing.
	dup := row.Evidence[0]
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: row.MsgID, Status: store.AnswerAccepted, Receipt: dup}); err != nil {
		t.Fatal(err)
	}
	row, _ = a.st.GetOut(row.MsgID)
	if len(row.Evidence) != 8 {
		t.Fatalf("duplicate changed evidence count: %d", len(row.Evidence))
	}
	// Ninth distinct receipt is only logged evidence_limit.
	ninth, err := b.makeProtectedReceipt(a.cfg.NodeID, row.MsgID, row.Protected.EnvelopeDigest, base.Add(-900*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: row.MsgID, Status: store.AnswerAccepted, Receipt: ninth}); err != nil {
		t.Fatal(err)
	}
	row, _ = a.st.GetOut(row.MsgID)
	if row.State != envelope.Accepted || len(row.Receipts) != 1 || len(row.Evidence) != 8 {
		t.Fatalf("ninth changed row: state=%s evidence=%d", row.State, len(row.Evidence))
	}
	if !strings.Contains(logs.String(), "evidence_limit") {
		t.Fatalf("ninth receipt was not logged evidence_limit: %s", logs.String())
	}
	// Late-signed receipt on a final row is logged only and not stored.
	late, err := b.makeProtectedReceipt(a.cfg.NodeID, row.MsgID, row.Protected.EnvelopeDigest, deadline.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.applyDirectAnswer(b.cfg.NodeID, store.Answer{MsgID: row.MsgID, Status: store.AnswerAccepted, Receipt: late}); err != nil {
		t.Fatal(err)
	}
	row, _ = a.st.GetOut(row.MsgID)
	if len(row.Evidence) != 8 {
		t.Fatalf("late-signed receipt stored: evidence=%d", len(row.Evidence))
	}
}

func timeParse(s string) (time.Time, error) {
	return time.Parse("2006-01-02T15:04:05.000Z", s)
}

var _ = io.Discard
