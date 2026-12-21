package daemon

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

var errLegacyAnswer = errors.New("cannot reconstruct legacy receipt")

func answerStage(status string) string {
	switch status {
	case store.AnswerAccepted, store.AnswerRejected, store.AnswerUndeliverable:
		return status
	}
	return ""
}

// Only an authentic pre-stage receipt can trigger migration. A present
// message binding must still agree with the row.
func (n *Node) legacyReceipt(peer, id string, raw json.RawMessage) *envelope.Envelope {
	e, err := envelope.Parse(raw)
	if err != nil || e.Kind != envelope.KindReceipt || e.From != n.cfg.NodeID || e.To != peer || e.CorrelationID != "" || (e.InReplyTo != "" && e.InReplyTo != id) {
		return nil
	}
	if _, ok := n.checkEnvelopeSignature(e, raw); !ok {
		return nil
	}
	return e
}

func transitionStage(r *store.InRecord) string {
	switch r.State {
	case envelope.RxTaken, envelope.RxCompleted:
		return envelope.StageProcessed
	case envelope.RxExpired:
		return envelope.StageExpired
	}
	return answerStage(r.Answer.Status)
}

func (n *Node) rebuildReceipt(r *store.InRecord, stage string) (json.RawMessage, error) {
	e := envelope.ParseOrdinaryStored(r.Envelope, r.Kind)
	if e == nil || e.Kind == envelope.KindReceipt || e.From != r.From || e.To != n.cfg.NodeID || e.MsgID != r.MsgID {
		return nil, errOutMoved
	}

	switch stage {
	case envelope.StageOutcome:
		if r.State != envelope.RxCompleted {
			return nil, errOutMoved
		}
		outcome, detail := r.Outcome, r.OutcomeDetail
		if r.DuplicateOf != "" {
			if outcome == "" {
				outcome, detail = "in_progress", "see msg_id "+r.DuplicateOf
			}
			detail = "duplicate idempotency_key, original msg_id " + r.DuplicateOf + ": " + detail
		}
		switch outcome {
		case "done", "failed", "rejected", "in_progress":
			return n.makeReceiptFor(r, stage, outcome, detail)
		}
	case envelope.StageProcessed:
		return n.makeReceiptFor(r, stage, "", "")
	case envelope.StageExpired:
		return n.makeReceiptFor(r, stage, "unprocessed", "deadline passed before any agent took it")
	case envelope.StageAccepted, envelope.StageRejected, envelope.StageUndeliverable:
		return n.makeReceiptFor(r, stage, "", r.Answer.Reason)
	}
	return nil, errOutMoved
}

func (n *Node) promotePending(r *store.InRecord, outcome bool) bool {
	slot := func(x *store.InRecord) *json.RawMessage {
		if outcome {
			return &x.PendingOutcome
		}
		return &x.PendingReceipt
	}
	raw := *slot(r)
	if len(raw) == 0 {
		return false
	}
	// Before the two slots were separated an owed outcome lived in
	// PendingReceipt as well. A completed row with no PendingOutcome keeps
	// that meaning for a legacy receipt.
	legacy := n.legacyReceipt(r.From, r.MsgID, raw) != nil
	legacyOutcome := !outcome && legacy && r.State == envelope.RxCompleted && len(r.PendingOutcome) == 0
	stage := transitionStage(r)
	if outcome || legacyOutcome {
		stage = envelope.StageOutcome
	}
	if legacy {
		fresh, err := n.rebuildReceipt(r, stage)
		if err != nil {
			return false
		}
		// Save the new ID before promotion so retries confirm the same bytes.
		err = n.st.UpdateIn(r.From, r.MsgID, func(x *store.InRecord) error {
			if !ordinaryIn(x) || x.State != r.State || !bytes.Equal(*slot(x), raw) {
				return errOutMoved
			}
			*slot(x) = fresh
			return nil
		})
		if err != nil {
			return false
		}
		*slot(r) = fresh
		raw = fresh
	}
	e := n.storedReceipt(r.From, r.MsgID, raw)
	if e == nil {
		return false
	}
	if outcome {
		if e.CorrelationID != envelope.StageOutcome {
			return false
		}
	} else {
		// The receipt slot owes a non-outcome receipt, except for a legacy
		// outcome that this row keeps there when PendingOutcome is empty.
		if e.CorrelationID == envelope.StageOutcome && !(r.State == envelope.RxCompleted && len(r.PendingOutcome) == 0) {
			return false
		}
	}
	return n.queueReceiptDurable(r.From, r.MsgID, e.CorrelationID, raw)
}

// A pre-binding outbox row has no authenticated target. Use only a genuine
// local legacy envelope and reconstruct the evidence from the matching inbox.
func (n *Node) repairLegacyReceipts() {

	n.repairMu.Lock()
	defer n.repairMu.Unlock()
	type target struct{ peer, id string }
	groups := make(map[target][]*store.OutRecord)
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.Kind == envelope.KindReceipt && o.ReceiptFor != "" && o.State.Undelivered() && o.CorrelationID == ""
	}) {
		if e := n.legacyReceipt(o.Peer, o.ReceiptFor, o.Envelope); e != nil && e.MsgID == o.MsgID {
			k := target{o.Peer, o.ReceiptFor}
			groups[k] = append(groups[k], o)
		}
	}
	for k, rows := range groups {
		reason := "legacy receipt has no corresponding inbox row"
		if r, ok := n.st.GetIn(k.peer, k.id); ok {
			if !n.replaceLegacyGroup(r, rows) {
				continue
			}
			reason = "legacy receipt replaced by a durable bound receipt"
		}
		for _, o := range rows {
			err := n.st.UpdateOut(o.MsgID, func(x *store.OutRecord) error {
				if !x.IsReceipt || x.Kind != o.Kind || !x.State.Undelivered() || x.Peer != o.Peer || x.ReceiptFor != o.ReceiptFor || !bytes.Equal(x.Envelope, o.Envelope) {
					return errOutMoved
				}
				x.Reason = reason
				x.SetState(envelope.FailedUndelivered, reason)
				return nil
			})
			n.outboxWritten(o.MsgID, "retire legacy receipt", err)
		}
	}

}

// Prefer an outstanding slot's stable ID. Otherwise reuse a replacement
// already queued before a crash between promotion and retirement.
func (n *Node) replaceLegacyGroup(r *store.InRecord, rows []*store.OutRecord) bool {
	if !ordinaryIn(r) {
		return false
	}
	stage := transitionStage(r)
	if r.State == envelope.RxCompleted {
		stage = envelope.StageOutcome
	}
	if len(r.PendingOutcome) > 0 {
		return n.promotePending(r, true)
	}
	if len(r.PendingReceipt) > 0 {
		for _, o := range rows {
			if bytes.Equal(r.PendingReceipt, o.Envelope) || stage != envelope.StageOutcome {
				return n.promotePending(r, false)
			}
		}
	}
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.Peer == r.From && o.ReceiptFor == r.MsgID && o.CorrelationID == stage && o.State != envelope.FailedUndelivered
	}) {
		if n.canSendStored(o) {
			return n.queueReceiptDurable(r.From, r.MsgID, stage, o.Envelope)
		}
	}
	fresh, err := n.rebuildReceipt(r, stage)
	return err == nil && n.queueReceiptDurable(r.From, r.MsgID, stage, fresh)
}
