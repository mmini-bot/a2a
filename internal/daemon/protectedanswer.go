package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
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
	if (o.State == envelope.Expired || o.State == envelope.Accepted || o.State == envelope.Rejected ||
		o.State == envelope.FailedUndelivered) && !at.Before(o.Deadline) {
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
// The receipt path is selected from a fresh row read; if the row moves while
// writing (errOutMoved), the answer is re-read and reclassified so a
// contradictory second receipt is never silently dropped.
func (n *Node) applyDirectAnswer(peerID string, a store.Answer) error {
	for pass := 0; pass < 8; pass++ {
		o, ok := n.st.GetOut(a.MsgID)
		if n.delegationMode == delegationprovisioning.ModeRetired && ok && o != nil && o.Kind == envelope.KindProtected {
			n.log.Warn("protected answer ignored on retired node", "msg_id", a.MsgID, "peer", peerID)
			return nil
		}
		if !ok || o.Kind != envelope.KindProtected {
			if !ok {
				n.log.Warn("answer for unknown or purged message only logged", "msg_id", a.MsgID, "peer", peerID)
			}
			return n.applyOrdinaryAnswer(o, peerID, a)
		}
		if o.Peer != peerID || o.Protected == nil || !validProtectedRow(o) || o.Attempts == 0 {
			return nil
		}
		terminal := a.Status == store.AnswerAccepted || a.Status == store.AnswerRejected || a.Status == store.AnswerUndeliverable
		if o.State == envelope.Accepted || o.State == envelope.Rejected || o.State == envelope.FailedUndelivered {
			err := n.applyFinalProtectedEvidence(o, a, terminal)
			if errors.Is(err, errOutMoved) {
				continue
			}
			return err
		}
		if o.State == envelope.Expired {
			err := n.applyExpiredProtectedAnswer(o, a, terminal)
			if errors.Is(err, errOutMoved) {
				continue
			}
			return err
		}
		if o.Final() {
			return nil
		}
		if !terminal {
			err := n.retryProtected(o, "protected delivery unconfirmed")
			if errors.Is(err, errOutMoved) {
				continue
			}
			return err
		}
		rc, err := n.verifyProtectedAnswer(o, a)
		if err != nil {
			n.invalidReceipt(peerID, a.MsgID, err.Error())
			if rerr := n.retryProtected(o, "invalid protected receipt"); errors.Is(rerr, errOutMoved) {
				continue
			} else if rerr != nil {
				return rerr
			}
			return nil
		}
		err = n.commitProtectedReceipt(o, rc, a.Receipt)
		if errors.Is(err, errOutMoved) {
			continue
		}
		return err
	}
	return nil
}

// applyFinalProtectedEvidence records a second/contradictory verified receipt
// on an already final protected row without changing the original result.
func (n *Node) applyFinalProtectedEvidence(o *store.OutRecord, a store.Answer, terminal bool) error {
	if !terminal || len(a.Receipt) == 0 {
		return nil
	}
	if _, err := n.verifyProtectedAnswer(o, a); err != nil {
		n.invalidReceipt(o.Peer, a.MsgID, err.Error())
		return nil
	}
	raw := append([]byte(nil), a.Receipt...)
	digest := delegationintents.ReceiptDigest(raw)
	added, limited := false, false
	werr := n.updateProtectedRow(o.MsgID, func(r *store.OutRecord) error {
		if !sameProtectedOffer(r, o) {
			return errOutMoved
		}
		if hasReceipt(r, raw) || rowHasReceiptDigest(r, raw, digest) {
			return delegationintents.ErrNoChange
		}
		if len(r.Evidence) >= delegationintents.MaxEvidence {
			limited = true
			return delegationintents.ErrNoChange
		}
		r.Evidence = append(r.Evidence, append([]byte(nil), raw...))
		added = true
		return nil
	})
	if limited {
		n.log.Warn("evidence_limit", "msg_id", o.MsgID, "digest", digest)
		return nil
	}
	if errors.Is(werr, errOutMoved) {
		return errOutMoved
	}
	if werr != nil {
		return fmt.Errorf("protected evidence for %s: %w", o.MsgID, werr)
	}
	if added {
		n.reconcileEvidence(o.MsgID)
	}
	return nil
}

func rowHasReceiptDigest(r *store.OutRecord, raw []byte, digest string) bool {
	if delegationintents.ReceiptDigest(raw) != digest {
		return true
	}
	for _, have := range r.Receipts {
		if delegationintents.ReceiptDigest(have) == digest {
			return true
		}
	}
	for _, have := range r.Evidence {
		if delegationintents.ReceiptDigest(have) == digest {
			return true
		}
	}
	return false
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
	commitFn := func(r *store.OutRecord) error {
		if !sameProtectedOffer(r, o) {
			return errOutMoved
		}
		if hasReceipt(r, raw) {
			return delegationintents.ErrNoChange
		}
		if !r.State.Undelivered() {
			if r.State != envelope.Expired {
				return errOutMoved
			}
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
	}
	err := n.updateProtectedRow(o.MsgID, commitFn)
	if errors.Is(err, errOutMoved) {
		return errOutMoved
	}
	if err != nil {
		return fmt.Errorf("protected receipt for %s: %w", o.MsgID, err)
	}
	n.reconcileEvidence(o.MsgID)
	return nil
}

func (n *Node) updateProtectedRow(msgID string, fn func(*store.OutRecord) error) error {
	if n.delegationIntents != nil {
		_, err := n.delegationIntents.UpdateProtectedRow(msgID, fn)
		return err
	}
	err := n.st.UpdateOut(msgID, fn)
	if errors.Is(err, delegationintents.ErrNoChange) {
		return nil
	}
	return err
}

func (n *Node) reconcileEvidence(msgID string) {
	if n == nil || n.delegationIntents == nil {
		return
	}
	if _, err := n.delegationIntents.ReconcileRow(msgID); err != nil {
		n.log.Error("protected evidence reconciliation failed", "msg_id", msgID, "err", err.Error())
	}
}

func (n *Node) retryProtected(o *store.OutRecord, why string) error {
	state := n.initialState(o.Peer)
	err := n.updateProtectedRow(o.MsgID, func(r *store.OutRecord) error {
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
