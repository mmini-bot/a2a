package daemon

// ARCH-341 gap 3: the pre-change TAKEN row.
//
// Rows taken before claims existed are TAKEN with no owner and no claim. They
// must still be completable by the agent that now holds them, or every one of
// them is stranded forever; and the owner and claim checks must still refuse a
// caller that is not entitled to finish the row. The migration branch is what
// makes the first half true, so it is pinned here rather than left to a
// refactor that "tightens" the owner check.

import (
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func claimGapNode(t *testing.T) (a, b *reachNode, tok string) {
	t.Helper()
	a, b = batch5Cluster(t)
	tokensFor(t, b.dataDir, "responder")
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	return a, b, readTokenFile(t, b.dataDir+"/run/agents/responder.token")
}

func putTakenRow(t *testing.T, b *reachNode, id, takenBy, takenClaim string) {
	t.Helper()
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText,
			ToAgent: "responder", State: envelope.RxTaken, TakenAt: "2026-01-01T00:00:00Z",
			TakenBy: takenBy, TakenClaim: takenClaim, Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
}

// putCompletedRow writes a row that is already finished, with the owner and
// claim it recorded, so the second-complete rules can be checked against rows
// the API did not just complete in the same test.
func putCompletedRow(t *testing.T, b *reachNode, id, takenBy, takenClaim string) {
	t.Helper()
	if err := b.st.WithInbox(func(tx *store.InboxTx) error {
		return tx.Put(&store.InRecord{From: "a", MsgID: id, Kind: envelope.KindText,
			ToAgent: "responder", State: envelope.RxCompleted, TakenAt: "2026-01-01T00:00:00Z",
			TakenBy: takenBy, TakenClaim: takenClaim, Outcome: "done",
			OutcomeDetail: "the first answer", OutcomeAt: "2026-01-01T00:05:00Z",
			Deadline: time.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
}

// totalReceipts counts every queued receipt, whichever message it names.
func totalReceipts(n *reachNode) int {
	count := 0
	for range n.st.ListOut(func(o *store.OutRecord) bool { return o.IsReceipt }) {
		count++
	}
	return count
}

func receiptRowsFor(n *reachNode, msgID string) int {
	count := 0
	for range n.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.ReceiptFor == msgID
	}) {
		count++
	}
	return count
}

func TestCompletePreClaimTakenRow(t *testing.T) {
	a, b, tok := claimGapNode(t)
	const id = "m-preclaim-taken"
	const claim = "00000000-0000-4000-a000-000000000301"
	putTakenRow(t, b, id, "", "")
	beforeReceipts := totalReceipts(b)

	rec := claimTestPost(t, b, tok, "/local/v1/complete",
		`{"msg_id":"`+id+`","outcome":"done","text":"answered","claim_id":"`+claim+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-claim TAKEN row: HTTP %d (%s), want 200", rec.Code, rec.Body.String())
	}
	row, _ := b.st.FindIn(id)
	if row == nil || row.State != envelope.RxCompleted || row.Outcome != "done" {
		t.Fatalf("pre-claim TAKEN row after complete: %+v", row)
	}
	// Exactly one receipt in the whole queue, not one under this id: an extra
	// receipt under another id is still a receipt the sender would receive.
	if got := totalReceipts(b); got != beforeReceipts+1 {
		t.Fatalf("outcome receipts = %d, want exactly 1", got-beforeReceipts)
	}
	var raw string
	for _, o := range b.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.ReceiptFor == id
	}) {
		raw = string(o.Envelope)
	}
	_, rc, err := envelope.VerifyReceipt([]byte(raw),
		b.keys.Sign.Public().(ed25519.PublicKey), b.cfg.NodeID, a.cfg.NodeID, a.keys.Enc)
	if err != nil {
		t.Fatalf("outcome receipt does not verify: %v", err)
	}
	if rc.Stage != envelope.StageOutcome || rc.Outcome != "done" || rc.For != id {
		t.Fatalf("receipt = stage %q outcome %q for %q, want outcome done for %q",
			rc.Stage, rc.Outcome, rc.For, id)
	}

	t.Run("foreign-owner-is-refused", func(t *testing.T) {
		putTakenRow(t, b, "m-preclaim-foreign", "other-agent", "")
		beforeReceipts := totalReceipts(b)
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"m-preclaim-foreign","outcome":"done","claim_id":"`+claim+`"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "CONFLICT" {
			t.Fatalf("foreign TAKEN row: HTTP %d code %q (%s), want 409 CONFLICT",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != beforeReceipts {
			t.Fatalf("foreign TAKEN row queued %d receipts, want 0", got-beforeReceipts)
		}
		row, _ := b.st.FindIn("m-preclaim-foreign")
		if row == nil || row.State != envelope.RxTaken || row.TakenBy != "other-agent" ||
			row.TakenClaim != "" || row.Outcome != "" {
			t.Fatalf("a refused complete changed the foreign row: %+v", row)
		}
	})

	t.Run("wrong-claim-is-refused", func(t *testing.T) {
		// Both claims are well-formed ids: a claim the daemon rejects as
		// malformed would answer 409 for the wrong reason.
		const held = "00000000-0000-4000-a000-000000000401"
		const presented = "00000000-0000-4000-a000-000000000402"
		putTakenRow(t, b, "m-preclaim-wrong-claim", "responder", held)
		beforeReceipts := totalReceipts(b)
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"m-preclaim-wrong-claim","outcome":"done","claim_id":"`+presented+`"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "CONFLICT" {
			t.Fatalf("wrong claim: HTTP %d code %q (%s), want 409 CONFLICT",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != beforeReceipts {
			t.Fatalf("wrong claim queued %d receipts, want 0", got-beforeReceipts)
		}
		row, _ := b.st.FindIn("m-preclaim-wrong-claim")
		if row == nil || row.State != envelope.RxTaken || row.TakenBy != "responder" ||
			row.TakenClaim != held || row.Outcome != "" {
			t.Fatalf("a refused complete changed the wrong-claim row: %+v", row)
		}
	})

	t.Run("second-complete-is-idempotent", func(t *testing.T) {
		before := totalReceipts(b)
		first, _ := b.st.FindIn(id)
		if first == nil {
			t.Fatal("the first complete left no row")
		}
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"`+id+`","outcome":"failed","text":"a different answer","claim_id":"`+claim+`"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "ALREADY_COMPLETED" {
			t.Fatalf("second complete: HTTP %d code %q (%s), want 409 ALREADY_COMPLETED",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != before {
			t.Fatalf("second complete queued another receipt (%d -> %d)", before, got)
		}
		// Not just the state: a retry that rewrote the answer would also have
		// changed what the sender was told.
		row, _ := b.st.FindIn(id)
		if row == nil || row.State != envelope.RxCompleted || row.Outcome != first.Outcome ||
			row.OutcomeDetail != first.OutcomeDetail || row.OutcomeAt != first.OutcomeAt {
			t.Fatalf("second complete changed the row:\n first %+v\n then  %+v", first, row)
		}
	})

	// Idempotent does not mean permissive: a completed row still belongs to the
	// caller that finished it. A foreign owner or a wrong claim gets the old
	// CONFLICT, not ALREADY_COMPLETED, and nothing is written.
	held := "00000000-0000-4000-a000-000000000501"
	other := "00000000-0000-4000-a000-000000000502"

	t.Run("foreign-completed-row-is-refused", func(t *testing.T) {
		putCompletedRow(t, b, "m-done-foreign", "other-agent", held)
		beforeReceipts := totalReceipts(b)
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"m-done-foreign","outcome":"failed","claim_id":"`+held+`"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "CONFLICT" {
			t.Fatalf("foreign completed row: HTTP %d code %q (%s), want 409 CONFLICT",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != beforeReceipts {
			t.Fatalf("foreign completed row queued %d receipts, want 0", got-beforeReceipts)
		}
		row, _ := b.st.FindIn("m-done-foreign")
		if row == nil || row.State != envelope.RxCompleted || row.Outcome != "done" ||
			row.TakenBy != "other-agent" || row.TakenClaim != held {
			t.Fatalf("a refused complete changed the foreign completed row: %+v", row)
		}
	})

	t.Run("wrong-claim-on-own-completed-row-is-refused", func(t *testing.T) {
		putCompletedRow(t, b, "m-done-own", "responder", held)
		beforeReceipts := totalReceipts(b)
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"m-done-own","outcome":"failed","claim_id":"`+other+`"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "CONFLICT" {
			t.Fatalf("wrong claim on own completed row: HTTP %d code %q (%s), want 409 CONFLICT",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != beforeReceipts {
			t.Fatalf("wrong claim queued %d receipts, want 0", got-beforeReceipts)
		}
		row, _ := b.st.FindIn("m-done-own")
		if row == nil || row.State != envelope.RxCompleted || row.Outcome != "done" || row.TakenClaim != held {
			t.Fatalf("a refused complete changed the own completed row: %+v", row)
		}
	})

	t.Run("owner-retry-without-claim-is-idempotent", func(t *testing.T) {
		putCompletedRow(t, b, "m-done-noclaim", "responder", "")
		beforeReceipts := totalReceipts(b)
		rec := claimTestPost(t, b, tok, "/local/v1/complete",
			`{"msg_id":"m-done-noclaim","outcome":"failed"}`)
		if rec.Code != http.StatusConflict || claimTestCode(t, rec) != "ALREADY_COMPLETED" {
			t.Fatalf("owner retry without claim: HTTP %d code %q (%s), want 409 ALREADY_COMPLETED",
				rec.Code, claimTestCode(t, rec), rec.Body.String())
		}
		if got := totalReceipts(b); got != beforeReceipts {
			t.Fatalf("owner retry queued %d receipts, want 0", got-beforeReceipts)
		}
		row, _ := b.st.FindIn("m-done-noclaim")
		if row == nil || row.State != envelope.RxCompleted || row.Outcome != "done" {
			t.Fatalf("the owner retry changed the row: %+v", row)
		}
	})
}
