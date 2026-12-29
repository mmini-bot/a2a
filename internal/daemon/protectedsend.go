package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	capcheck "github.com/mmini-bot/a2a/internal/delegationcapability"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func validProtectedRow(o *store.OutRecord) bool { return o.StoredProtected() }

// protectedPendingFor returns protected envelopes to hand to peer in one
// direct-synchronization exchange, within the same batch limits as pendingFor
// (64 envelopes / 1 MiB on the first exchange after a restart). Ordinary rows
// and receipts are never selected.
func (n *Node) protectedPendingFor(peerID string, first bool) []*store.OutRecord {
	if n == nil || n.st == nil || n.cfg == nil || !identity.ValidNodeID(peerID) || peerID == n.cfg.NodeID {
		return nil
	}
	maxN, maxB := syncLimits(first)
	now := time.Now()
	all := n.st.ListOutPrefix(func(o *store.OutRecord) bool {
		return o.Peer == peerID && o.State.Undelivered() && now.Before(o.Deadline) &&
			!now.Before(o.NextAttempt) && validProtectedRow(o)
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
// valid undelivered protected rows are skipped.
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

// A qualification is short lived even within one exchange. Recheck its
// cutoff after waiting for a session slot and before each endpoint attempt.
type protectedCandidate struct {
	row   *store.OutRecord
	until time.Time
}

func (n *Node) qualifyProtected(ctx context.Context, o *store.OutRecord, heads capcheck.Heads, policyEnd time.Time, queried map[capcheck.CacheKey]bool) time.Time {
	b := o.Protected
	if b == nil || !o.RequirePath || b.PolicySeq != uint64(heads.PolicySeq) ||
		b.PolicyDigest != heads.PolicyDigest || b.RosterDigest != heads.RosterDigest ||
		o.Deadline.After(b.CredentialExpiry) || b.CredentialExpiry.After(policyEnd) {
		return time.Time{}
	}
	e, err := envelope.Parse(o.Envelope)
	if err != nil || e.From != n.cfg.NodeID || e.RosterSeq != uint64(heads.RosterSeq) ||
		e.CreatedAt != o.CreatedAt || e.Deadline != ids.Format(o.Deadline) || e.PayloadHash != o.PayloadHash ||
		e.CorrelationID != o.CorrelationID || n.verifyProtectedEnvelopeSignature(e, o.Envelope) != nil {
		return time.Time{}
	}
	digest, err := protectedEnvelopeDigest(o.Envelope)
	if err != nil || digest != b.EnvelopeDigest {
		return time.Time{}
	}
	recipient, ok := n.rosterNode(e.To)
	if !ok {
		return time.Time{}
	}
	key, err := identity.ParseEncKey(recipient.EncKey)
	if err != nil || e.Payload.RcptKey != identity.Fingerprint(key.Bytes()) {
		return time.Time{}
	}
	rule, err := n.issuerRule(b.Issuer, b.Domain, b.Issuer, b.RuleID)
	if err != nil || rule.SubjectNode != e.From || rule.SubjectAgent != b.SubjectAgent ||
		rule.AudienceNode != e.To || rule.DestinationAgent != e.ToAgent || rule.RepresentedAgent != e.FromAgent ||
		rule.Operation != b.Operation || rule.MessageKind != b.MessageKind {
		return time.Time{}
	}
	want := capcheck.Requirement{Protection: dx.ProtectionRequiredFresh, Freshness: rule.Freshness, ProtocolVersion: 1, CredentialVersion: 2}
	if rule.Freshness == "bounded" {
		want.Protection = dx.ProtectionRequiredBounded
	}
	now, err := n.admissionQueryTime()
	if err != nil || now.CheckDelivery(o.Deadline) != nil {
		return time.Time{}
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return time.Time{}
	}
	q := &dx.CapabilityQuery{V: dx.Version, Type: dx.CapabilityQueryType, Domain: b.Domain, From: e.From, To: e.To,
		Challenge: hex.EncodeToString(nonce[:]), CreatedAt: ids.Format(now.Now), SubjectAgent: b.SubjectAgent,
		RepresentedAgent: e.FromAgent, DestinationAgent: e.ToAgent, Operation: b.Operation, MessageKind: b.MessageKind}
	a, ok := n.capabilities.Get(q, e.To, e.From, want, heads, now)
	if !ok {
		// A failed negotiation for one tuple must not cause a request per row.
		tuple := capcheck.CacheKey{Domain: q.Domain, RequesterNode: q.From, ReceiverNode: q.To, SubjectAgent: q.SubjectAgent,
			RepresentedAgent: q.RepresentedAgent, Operation: q.Operation, MessageKind: q.MessageKind, DestinationAgent: q.DestinationAgent, Heads: heads}
		if queried[tuple] || ctx.Err() != nil {
			return time.Time{}
		}
		queried[tuple] = true
		raw, _, err := n.fetchDelegationCapability(ctx, e.To, q)
		if err != nil {
			return time.Time{}
		}
		pub, err := n.signKey(e.To)
		if err != nil {
			return time.Time{}
		}
		now, err = n.admissionQueryTime()
		if err != nil {
			return time.Time{}
		}
		a, err = capcheck.Qualify(capcheck.QualifyRequest{Trusted: now, Query: q, ResponseRaw: raw, ReceiverKey: pub,
			ExpectedReceiver: e.To, ExpectedRequester: e.From, Requirement: want, Heads: heads})
		if err != nil || n.capabilities.Put(a, now) != nil {
			return time.Time{}
		}
	}
	end := o.Deadline
	if a.ExpiresAt.Before(end) {
		end = a.ExpiresAt
	}
	return end.Add(-now.Uncertainty)
}

// protectedCandidates spends only the remaining direct sync budget. No network
// call is made with a store lock held.
func (n *Node) protectedCandidates(ctx context.Context, peerID string, first bool, ordinary []*store.OutRecord) []protectedCandidate {
	p := n.delegationPolicy
	maxN, maxB := syncLimits(first)
	if p == nil || len(ordinary) >= maxN {
		return nil
	}
	rows := n.protectedPendingFor(peerID, first)
	if len(rows) == 0 || !n.policyRosterCurrent() || n.rs.Fork() != nil {
		return nil
	}
	for _, o := range ordinary {
		maxB -= len(o.Envelope)
	}
	pd, err := p.Digest()
	if err != nil {
		return nil
	}
	issued, err1 := ids.Parse(p.IssuedAt)
	end, err2 := ids.Parse(p.NotAfter)
	now, err := n.admissionQueryTime()
	if err != nil || err1 != nil || err2 != nil || now.CheckIssuancePlausible(issued) != nil || now.CheckPolicy(end) != nil {
		return nil
	}
	heads := capcheck.Heads{RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: pd}
	// Bound the whole negotiation pass, including callbacks while answering
	// a pull. A slow capability service must leave time for ordinary sync.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	queried := make(map[capcheck.CacheKey]bool)
	var offers []protectedCandidate
	for _, o := range rows {
		if len(ordinary)+len(offers) >= maxN || len(o.Envelope) > maxB {
			break
		}
		until := n.qualifyProtected(ctx, o, heads, end, queried)
		if !time.Now().Before(until) {
			continue
		}
		offers = append(offers, protectedCandidate{o, until})
		maxB -= len(o.Envelope)
	}
	return offers
}

func sameProtectedBinding(a, b *store.ProtectedBinding) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Domain == b.Domain && a.RuleID == b.RuleID && a.Issuer == b.Issuer &&
		a.SubjectAgent == b.SubjectAgent && a.Operation == b.Operation && a.MessageKind == b.MessageKind &&
		a.RosterDigest == b.RosterDigest && a.PolicySeq == b.PolicySeq && a.PolicyDigest == b.PolicyDigest &&
		a.EnvelopeDigest == b.EnvelopeDigest && a.ActionDigest == b.ActionDigest &&
		a.CredentialDigest == b.CredentialDigest && a.CredentialID == b.CredentialID &&
		a.ProofID == b.ProofID && a.CredentialExpiry.Equal(b.CredentialExpiry) &&
		bytes.Equal(a.CredentialRaw, b.CredentialRaw)
}

func sameProtectedOffer(r, o *store.OutRecord) bool {
	return r.Kind == envelope.KindProtected && !r.IsReceipt && r.Peer == o.Peer && r.MsgID == o.MsgID &&
		r.Protected != nil && o.Protected != nil && sameProtectedBinding(r.Protected, o.Protected) &&
		r.FromAgent == o.FromAgent && r.ToAgent == o.ToAgent && r.RequirePath == o.RequirePath &&
		r.CreatedAt == o.CreatedAt && r.Deadline.Equal(o.Deadline) && r.IdempotencyKey == o.IdempotencyKey &&
		r.PayloadHash == o.PayloadHash && r.CorrelationID == o.CorrelationID && bytes.Equal(r.Envelope, o.Envelope)
}

func (n *Node) activeProtected(offers []protectedCandidate) []*store.OutRecord {
	if len(offers) == 0 || !n.policyRosterCurrent() || n.rs.Fork() != nil {
		return nil
	}
	trusted, err := n.admissionQueryTime()
	if err != nil {
		return nil
	}
	var rows []*store.OutRecord
	for _, offer := range offers {
		r, ok := n.st.GetOut(offer.row.MsgID)
		if ok && r.State.Undelivered() && r.Attempts == offer.row.Attempts && sameProtectedOffer(r, offer.row) &&
			!trusted.Now.Before(r.NextAttempt) && time.Now().Before(offer.until) {
			rows = append(rows, r)
		}
	}
	return rows
}

func (n *Node) expireProtected(now time.Time) {
	for _, id := range n.st.OutIDs(func(o *store.OutRecord) bool {
		return o.Kind == envelope.KindProtected && o.State.Undelivered() && !now.Before(o.Deadline)
	}) {
		err := n.updateProtectedRow(id, func(r *store.OutRecord) error {
			if !r.State.Undelivered() || now.Before(r.Deadline) || !validProtectedRow(r) {
				return errOutMoved
			}
			r.NextAttempt = time.Time{}
			r.Reason = "delivery deadline passed without an admission receipt"
			r.SetState(envelope.Expired, r.Reason)
			return nil
		})
		if errors.Is(err, errOutMoved) {
			continue
		}
		if n.outboxWritten(id, "protected deadline", err) {
			n.reconcileEvidence(id)
		}
	}
}
