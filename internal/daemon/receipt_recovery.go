package daemon

import (
	"bytes"
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// Reconstruct only facts recorded by the receiver. An older PendingReceipt
// could itself be the outcome, before the two slots were separated.
func (n *Node) rebuildReceipt(r *store.InRecord, outcomeOnly, promoted bool) (json.RawMessage, error) {
	e := envelope.ParseOrdinaryStored(r.Envelope, r.Kind)
	if e == nil || e.Kind == envelope.KindReceipt || e.From != r.From || e.To != n.cfg.NodeID || e.MsgID != r.MsgID {
		return nil, errOutMoved
	}
	if r.State == envelope.RxCompleted && (outcomeOnly || promoted || len(r.PendingOutcome) == 0) {
		outcome, detail := r.Outcome, r.OutcomeDetail
		if r.DuplicateOf != "" {
			err := n.st.WithInbox(func(tx *store.InboxTx) error {
				owner, ok := tx.Idem(r.From, r.IdempotencyKey)
				if !ok || owner.MsgID != r.DuplicateOf {
					return errOutMoved
				}
				outcome, detail = owner.Outcome, owner.Detail
				if outcome == "" {
					outcome, detail = "in_progress", "see msg_id "+owner.MsgID
				}
				detail = "duplicate idempotency_key, original msg_id " + owner.MsgID + ": " + detail
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		switch outcome {
		case "done", "failed", "rejected", "in_progress":
			return n.makeReceiptFor(r, envelope.StageOutcome, outcome, detail)
		}
		return nil, errOutMoved
	}
	if outcomeOnly {
		return nil, errOutMoved
	}
	switch r.State {
	case envelope.RxTaken, envelope.RxCompleted:
		return n.makeReceiptFor(r, envelope.StageProcessed, "", "")
	case envelope.RxExpired:
		return n.makeReceiptFor(r, envelope.StageExpired, "unprocessed", "deadline passed before any agent took it")
	}
	if promoted {
		switch r.Answer.Status {
		case store.AnswerAccepted:
			return n.makeReceiptFor(r, envelope.StageAccepted, "", "")
		case store.AnswerRejected:
			return n.makeReceiptFor(r, envelope.StageRejected, "", r.Answer.Reason)
		case store.AnswerUndeliverable:
			return n.makeReceiptFor(r, envelope.StageUndeliverable, "", r.Answer.Reason)
		}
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
	if n.storedReceipt(r.From, r.MsgID, raw) == nil {
		fresh, err := n.rebuildReceipt(r, outcome, false)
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
	return n.queueReceipt(r.From, r.MsgID, raw)
}

// A pre-binding outbox row has no authenticated target. Use only a genuine
// local legacy envelope and reconstruct the evidence from the matching inbox.
func (n *Node) repairLegacyReceipts() {
	for _, o := range n.st.ListOut(func(o *store.OutRecord) bool {
		return o.IsReceipt && o.Kind == envelope.KindReceipt && o.ReceiptFor != "" && o.State.Undelivered() && !ordinaryOut(o)
	}) {
		e, err := envelope.Parse(o.Envelope)
		if err != nil || e.Kind != envelope.KindReceipt || e.InReplyTo != "" {
			continue
		}
		if _, ok := n.checkEnvelopeSignature(e, o.Envelope); !ok || e.From != n.cfg.NodeID || e.To != o.Peer || e.MsgID != o.MsgID {
			continue
		}
		reason := "legacy receipt has no corresponding inbox row"
		if r, ok := n.st.GetIn(o.Peer, o.ReceiptFor); ok {
			fresh, err := n.rebuildReceipt(r, false, true)
			if err != nil || !n.queueReceiptDurable(o.Peer, o.ReceiptFor, fresh) {
				continue
			}
			reason = "legacy receipt replaced by a durable bound receipt"
		}
		// A crash before retirement can repeat delivery but cannot lose it.
		err = n.st.UpdateOut(o.MsgID, func(x *store.OutRecord) error {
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
