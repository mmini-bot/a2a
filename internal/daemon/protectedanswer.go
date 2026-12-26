package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// verifyProtectedAnswer takes the trust context from the offered envelope.
// A roster segment accompanying a result can already have rotated the key.
func (n *Node) verifyProtectedAnswer(o *store.OutRecord, a store.Answer) (*envelope.Receipt, error) {
	e, err := envelope.Parse(o.Envelope)
	if err != nil || e.From != n.cfg.NodeID || e.Deadline != ids.Format(o.Deadline) || e.CreatedAt != o.CreatedAt {
		return nil, errReceiptNotApplicable
	}
	current, raw := n.rs.Current()
	if current == nil {
		return nil, errReceiptNotApplicable
	}
	if current.Seq != e.RosterSeq {
		raw, err = n.rs.Get(e.RosterSeq)
		if err != nil {
			return nil, err
		}
		current, err = roster.Parse(raw)
		if err != nil {
			return nil, err
		}
	}
	digest, err := roster.Hash(raw)
	peer, ok := current.Lookup(o.Peer)
	if err != nil || digest != o.Protected.RosterDigest || !ok {
		return nil, errReceiptNotApplicable
	}
	pub, err := identity.ParseSignKey(peer.SignKey)
	if err != nil {
		return nil, err
	}
	rc, err := n.verifyAnswerWithKey(o.Peer, a, pub)
	if err != nil {
		return nil, err
	}
	header, err := envelope.Parse(a.Receipt)
	if err != nil || header.InReplyTo != o.MsgID || header.CorrelationID != rc.Stage || header.RosterSeq != e.RosterSeq {
		return nil, errReceiptNotApplicable
	}
	now, err := n.admissionQueryTime()
	at, _ := ids.Parse(rc.At) // already validated by verifyAnswerWithKey
	created, parseErr := ids.Parse(e.CreatedAt)
	if err != nil || parseErr != nil || now.CheckIssuancePlausible(at) != nil || at.Before(created.Add(-delegationclock.FutureAllowance-delegationclock.MaxUncertainty)) {
		return nil, errors.New("implausible protected receipt time")
	}
	if o.State == envelope.Expired && !at.Before(o.Deadline) {
		return nil, errors.New("protected receipt signed after deadline")
	}
	if rc.Stage == envelope.StageAccepted {
		digest, err := protectedEnvelopeDigest(o.Envelope)
		if err != nil || digest != o.Protected.EnvelopeDigest || rc.Detail != "delegation.v1 "+digest ||
			!at.Before(o.Deadline) || at.Sub(created) > delegationclock.MaxProofAge {
			return nil, errors.New("protected admission binding mismatch")
		}
	}
	return rc, nil
}

// Only direct sync results and follow-up acknowledgements reach this path.
// Standalone receipts and ordinary answers cannot advance protected mail.
func (n *Node) applyDirectAnswer(peerID string, a store.Answer) error {
	o, ok := n.st.GetOut(a.MsgID)
	if !ok || o.Kind != envelope.KindProtected {
		return n.applyOrdinaryAnswer(o, peerID, a)
	}
	if o.Peer != peerID || o.Protected == nil || !validProtectedRow(o) || o.Attempts == 0 {
		return nil
	}
	terminal := a.Status == store.AnswerAccepted || a.Status == store.AnswerRejected || a.Status == store.AnswerUndeliverable
	if o.State == envelope.Expired {
		return n.applyExpiredProtectedAnswer(o, a, terminal)
	}
	if o.Final() {
		return nil
	}
	if !terminal {
		return n.retryProtected(o, "protected delivery unconfirmed")
	}
	rc, err := n.verifyProtectedAnswer(o, a)
	if err != nil {
		n.invalidReceipt(peerID, a.MsgID, err.Error())
		return n.retryProtected(o, "invalid protected receipt")
	}
	return n.commitProtectedReceipt(o, rc, a.Receipt)
}

// applyExpiredProtectedAnswer records a terminal receipt signed before the
// deadline that arrives after the sender marked the row expired. Unsigned,
// invalid or late-signed answers leave the retained expired row untouched.
func (n *Node) applyExpiredProtectedAnswer(o *store.OutRecord, a store.Answer, terminal bool) error {
	if !terminal || len(a.Receipt) == 0 {
		return nil
	}
	rc, err := n.verifyProtectedAnswer(o, a)
	if err != nil {
		n.invalidReceipt(o.Peer, a.MsgID, err.Error())
		return nil
	}
	return n.commitProtectedReceipt(o, rc, a.Receipt)
}

func (n *Node) commitProtectedReceipt(o *store.OutRecord, rc *envelope.Receipt, raw []byte) error {
	commit := func() error {
		return n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if !sameProtectedOffer(r, o) {
				return errOutMoved
			}
			if hasReceipt(r, raw) {
				return nil
			}
			if !r.State.Undelivered() {
				if r.State != envelope.Expired {
					return errOutMoved
				}
				// An expired row only accepts a receipt signed before the
				// deadline; a late-signed receipt cannot reopen it.
				if at, err := ids.Parse(rc.At); err != nil || !at.Before(r.Deadline) {
					return errOutMoved
				}
			}
			r.Receipts = append(r.Receipts, bytes.Clone(raw))
			r.ReceiptStages = append(r.ReceiptStages, rc.Stage)
			r.NextAttempt = time.Time{}
			switch rc.Stage {
			case envelope.StageAccepted:
				r.AcceptedAt, r.Reason = rc.At, ""
				r.SetState(envelope.Accepted, "verified protected admission")
			case envelope.StageRejected:
				r.Reason = rc.Detail
				r.SetState(envelope.Rejected, "protected operation rejected")
			case envelope.StageUndeliverable:
				r.Reason = rc.Detail
				r.SetState(envelope.FailedUndelivered, "protected envelope undeliverable")
			}
			return nil
		})
	}
	err := commit()
	if errors.Is(err, store.ErrNotDurable) {
		err = commit()
	}
	if err != nil && !errors.Is(err, errOutMoved) {
		return fmt.Errorf("protected receipt for %s: %w", o.MsgID, err)
	}
	return nil
}

func (n *Node) retryProtected(o *store.OutRecord, why string) error {
	state := n.initialState(o.Peer)
	err := n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
		if !sameProtectedOffer(r, o) || r.State != envelope.InFlight || r.Attempts != o.Attempts {
			return errOutMoved
		}
		r.RetryCount++
		r.NextAttempt = n.nextRetryAt(r.RetryCount-1, time.Now(), r.Deadline)
		r.Reason = why
		r.SetState(state, why)
		return nil
	})
	if errors.Is(err, errOutMoved) || n.outboxWritten(o.MsgID, "protected retry", err) {
		return nil
	}
	return err
}

func (n *Node) requeueProtected(rows []*store.OutRecord, answered map[string]bool, why string) {
	for _, o := range rows {
		if !answered[o.MsgID] {
			attempted := *o
			attempted.Attempts++
			if err := n.retryProtected(&attempted, why); err != nil {
				n.log.Error("protected retry not stored", "msg_id", o.MsgID, "err", err)
			}
		}
	}
}
