package daemon

import (
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// validProtectedRow reports whether an outbox row is well-formed protected
// state: the label says protected, the document is a complete protected outer
// envelope, and the stored identifiers agree with the signed bytes.
//
// This intentionally mirrors the store's unexported storedProtected rule
// (internal/store/store.go). The store keeps that check private, and this
// slice adds no store API, so the daemon-side selection repeats the same
// conditions.
func validProtectedRow(o *store.OutRecord) bool {
	if o == nil || o.Kind != envelope.KindProtected || o.IsReceipt || o.IdempotencyKey == "" {
		return false
	}
	if envelope.ValidateProtectedOuter(o.Envelope) != nil {
		return false
	}
	e, err := envelope.Parse(o.Envelope)
	return err == nil && e.Kind == envelope.KindProtected && e.MsgID == o.MsgID &&
		e.To == o.Peer && e.FromAgent == o.FromAgent && e.ToAgent == o.ToAgent &&
		e.IdempotencyKey == o.IdempotencyKey
}

// protectedPendingFor returns protected envelopes to hand to peer in one
// direct-synchronization exchange, within the same batch limits as pendingFor
// (64 envelopes / 1 MiB on the first exchange after a restart). Ordinary rows
// and receipts are never selected. It is inert: no existing delivery path
// calls it.
func (n *Node) protectedPendingFor(peerID string, first bool) []*store.OutRecord {
	if n == nil || n.st == nil || n.cfg == nil || peerID == "" || peerID == n.cfg.NodeID {
		return nil
	}
	maxN, maxB := exchange.BatchMaxEnvelopes, exchange.BatchMaxBytes
	if first {
		maxN, maxB = exchange.FirstSyncMaxEnvelopes, exchange.FirstSyncMaxBytes
	}
	now := time.Now()
	all := n.st.ListOutPrefix(func(o *store.OutRecord) bool {
		return o.Peer == peerID && validProtectedRow(o) && o.State.Undelivered() &&
			now.Before(o.Deadline) && !now.Before(o.NextAttempt)
	}, maxN)
	var res []*store.OutRecord
	size := 0
	for _, o := range all {
		if size+len(o.Envelope) > maxB {
			break
		}
		size += len(o.Envelope)
		res = append(res, o)
	}
	return res
}

// protectedWrapForSend wraps protected outbox rows for one exchange without
// counting an attempt and without writing to the store. It mirrors wrapForSend:
// an empty (non-nil) slice is returned for empty input, and rows that are not
// valid undelivered protected rows are skipped. It is inert: no existing
// delivery path calls it.
func (n *Node) protectedWrapForSend(recs []*store.OutRecord) []envelope.Wrapper {
	if n == nil {
		return nil
	}
	now := ids.Now()
	wraps := make([]envelope.Wrapper, 0, len(recs))
	for _, o := range recs {
		if !validProtectedRow(o) || !o.State.Undelivered() {
			continue
		}
		wraps = append(wraps, envelope.Wrapper{Attempt: o.Attempts + 1, SentAt: now, Envelope: o.Envelope})
	}
	return wraps
}
