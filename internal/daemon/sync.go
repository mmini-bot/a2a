package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"time"

	"a2a/internal/blob"
	"a2a/internal/envelope"
	"a2a/internal/exchange"
	"a2a/internal/identity"
	"a2a/internal/ids"
	"a2a/internal/pairmode"
	"a2a/internal/store"
)

const (
	pathPush         = "push"
	pathPulledByPeer = "pulled-by-peer"
	pathPushedByPeer = "pushed-by-peer"
	pathPull         = "pull"
)

// pendingFor returns envelopes to hand to peer in one exchange, within the
// batch limits (64 envelopes / 1 MiB on the first exchange after a restart).
func (n *Node) pendingFor(peerID string, first bool) []*store.OutRecord {
	maxN, maxB := exchange.BatchMaxEnvelopes, exchange.BatchMaxBytes
	if first {
		maxN, maxB = exchange.FirstSyncMaxEnvelopes, exchange.FirstSyncMaxBytes
	}
	now := time.Now()
	all := n.st.ListOut(func(o *store.OutRecord) bool {
		return o.Peer == peerID && o.State.Undelivered() && now.Before(o.Deadline) && !now.Before(o.NextAttempt)
	})
	var res []*store.OutRecord
	size := 0
	for _, o := range all {
		if len(res) >= maxN || size+len(o.Envelope) > maxB {
			break
		}
		size += len(o.Envelope)
		res = append(res, o)
	}
	return res
}

// wrapForSend wraps records for one exchange without counting an attempt.
// The attempt number it carries is the one markAttempt will record.
func wrapForSend(recs []*store.OutRecord) []envelope.Wrapper {
	now := ids.Now()
	wraps := make([]envelope.Wrapper, 0, len(recs))
	for _, o := range recs {
		wraps = append(wraps, envelope.Wrapper{Attempt: o.Attempts + 1, SentAt: now, Envelope: o.Envelope})
	}
	return wraps
}

// markAttempt records one more attempt on each record and wraps it. The
// initiator calls it after the exchange went out (see syncOnce); the responder
// calls it as it builds a response that is written straight away.
func (n *Node) markAttempt(recs []*store.OutRecord, path string) []envelope.Wrapper {
	wraps := make([]envelope.Wrapper, 0, len(recs))
	for _, o := range recs {
		var w envelope.Wrapper
		err := n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			now := ids.Now()
			r.Attempts++
			if r.FirstAttemptAt == "" {
				r.FirstAttemptAt = now
			}
			r.LastAttemptAt, r.Path = now, path
			r.SetState(envelope.InFlight, fmt.Sprintf("attempt %d (%s)", r.Attempts, path))
			w = envelope.Wrapper{Attempt: r.Attempts, SentAt: now, Envelope: r.Envelope}
			return nil
		})
		if err == nil {
			n.st.Audit(map[string]any{"side": "sender", "event": "attempt", "msg_id": o.MsgID, "peer": o.Peer,
				"attempt": w.Attempt, "path": path})
			wraps = append(wraps, w)
		}
	}
	return wraps
}

// requeue returns in-flight records whose exchange failed.
func (n *Node) requeue(recs []*store.OutRecord, why string) {
	for _, o := range recs {
		_ = n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if r.State == envelope.InFlight {
				r.SetState(n.initialState(r.Peer), why)
			}
			return nil
		})
	}
}

func (n *Node) initialState(peerID string) envelope.SenderState {
	if n.Mode(peerID) == pairmode.NoPathMeasured {
		return envelope.WaitingPath
	}
	return envelope.Queued
}

// syncOnce is the initiator side of POST /v1/sync.
func (n *Node) syncOnce(ctx context.Context, p *peer) error {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	n.mu.Lock()
	first := !p.firstSyncDone
	acks := append([]store.Answer(nil), p.pendingAcks...)
	peerSeq := p.peerRosterSeq
	n.mu.Unlock()

	recs := n.pendingFor(p.id, first)
	req := exchange.Request{From: n.cfg.NodeID, To: p.id, RosterSeq: n.rs.Seq(),
		Envelopes: wrapForSend(recs), Acks: acks,
		// If we know the peer is behind on the roster, carry the next window
		// of versions so it never has to dial us for them.
		RosterSegment: n.rosterSegmentFor(peerSeq)}
	if req.Acks == nil {
		req.Acks = []store.Answer{}
	}
	body, _ := json.Marshal(req)
	rb, err := n.call(ctx, p, http.MethodPost, "/v1/sync", body)

	// An attempt means the envelopes were handed to the transport. When no
	// endpoint was available to send to (every one is backing off, or the peer
	// has no address, or the caller gave up while waiting for a session slot)
	// nothing went out, so nothing is counted, no record changes state, and the
	// round is not a failure of the peer. The attempt is recorded here, after
	// the call, and not before it: only then is it certain what went out.
	var backedOff *backedOffError
	if errors.As(err, &backedOff) {
		// Wait for the earliest endpoint to come due.
		n.mu.Lock()
		if backedOff.until.After(p.notBefore) {
			p.notBefore = backedOff.until
		}
		n.mu.Unlock()
		return err
	}
	var notSent *notSentError
	if !errors.As(err, &notSent) {
		n.markAttempt(recs, pathPush)
	}
	if err != nil {
		n.requeue(recs, "transport error: "+err.Error())
		if ctx.Err() != nil {
			return err
		}
		var busy *busyError
		var floor time.Duration
		if errors.As(err, &busy) {
			floor = busy.after
		}
		n.syncFailed(p, err, floor)
		return err
	}
	var resp exchange.Response
	if err := json.Unmarshal(rb, &resp); err != nil || resp.From != p.id || resp.To != n.cfg.NodeID {
		n.requeue(recs, "bad sync response")
		n.syncFailed(p, &serviceError{err: errors.New("bad sync response")}, 0)
		return errors.New("bad sync response")
	}
	n.mu.Lock()
	p.pendingAcks = p.pendingAcks[len(acks):]
	n.mu.Unlock()
	n.syncSucceeded(p, resp.RosterSeq)
	n.applyRosterSegment(p.id, resp.RosterSegment) // carriage, verified by the roster store

	answered := map[string]bool{}
	for _, a := range resp.Results {
		answered[a.MsgID] = true
		n.applyAnswer(p.id, a)
	}
	var missing []*store.OutRecord
	for _, o := range recs {
		if !answered[o.MsgID] {
			missing = append(missing, o)
		}
	}
	n.requeue(missing, "no answer in sync response")

	var newAcks []store.Answer
	for _, w := range resp.Envelopes {
		newAcks = append(newAcks, n.acceptInbound(p.id, w, pathPull))
	}
	if len(newAcks) > 0 {
		n.mu.Lock()
		p.pendingAcks = append(p.pendingAcks, newAcks...)
		n.mu.Unlock()
		n.wakePeer(p.id) // immediate follow-up exchange carries the acks
	}
	if len(req.Envelopes)+len(acks)+len(resp.Envelopes) > 0 {
		n.log.Info("sync", "peer", p.id, "role", "initiator", "sent", len(req.Envelopes), "acks_sent", len(acks),
			"received", len(resp.Envelopes))
	}
	n.maybeFetchRoster(p.id, resp.RosterSeq)
	return nil
}

// handleSync is the responder side of POST /v1/sync. Every envelope is
// committed before the response is written.
func (n *Node) handleSync(w http.ResponseWriter, r *http.Request) {
	peerID, body, f, ok := n.readAuthed(w, r)
	if !ok {
		return
	}
	var req exchange.Request
	if err := json.Unmarshal(body, &req); err != nil || req.From != peerID || req.To != n.cfg.NodeID {
		http.Error(w, "bad sync request", http.StatusBadRequest)
		return
	}
	p, ok := n.peer(peerID)
	if !ok {
		http.Error(w, "unknown peer", http.StatusForbidden)
		return
	}
	// A segment the initiator carried is applied first, so the roster seq in
	// our response already reflects it and the initiator can send the next
	// window in its next request.
	n.applyRosterSegment(peerID, req.RosterSegment)
	for _, a := range req.Acks {
		n.applyAnswer(peerID, a)
	}
	results := make([]store.Answer, 0, len(req.Envelopes))
	for _, wr := range req.Envelopes {
		results = append(results, n.acceptInbound(peerID, wr, pathPushedByPeer))
	}
	if len(req.Envelopes) > 0 && n.faultDrop.Load() > 0 {
		n.faultDrop.Add(-1)
		n.log.Warn("FAULT: dropping sync response after commit", "peer", peerID, "committed", len(results))
		panic(http.ErrAbortHandler) // closes the connection without a response
	}
	n.mu.Lock()
	first := !p.firstSyncDone
	p.firstSyncDone = true
	n.mu.Unlock()
	hand := n.pendingFor(peerID, first)
	resp := exchange.Response{From: n.cfg.NodeID, To: peerID, RosterSeq: n.rs.Seq(), RosterFork: n.rs.Fork() != nil,
		Results: results, Envelopes: n.markAttempt(hand, pathPulledByPeer),
		RosterSegment: n.rosterSegmentFor(req.RosterSeq)}
	if resp.Envelopes == nil {
		resp.Envelopes = []envelope.Wrapper{}
	}
	if len(req.Envelopes)+len(req.Acks)+len(resp.Envelopes) > 0 {
		n.log.Info("sync", "peer", peerID, "role", "responder", "received", len(req.Envelopes), "acks_received", len(req.Acks),
			"handed_out", len(resp.Envelopes))
	}
	n.writeSigned(w, r, peerID, f.Nonce, resp)
	n.maybeFetchRoster(peerID, req.RosterSeq)
}

// validateInbound returns a rejection reason ("" if acceptable) and the plaintext.
func (n *Node) validateInbound(peerID string, e *envelope.Envelope, raw []byte) (string, []byte) {
	if e.From != peerID {
		return "from_does_not_match_authenticated_peer", nil
	}
	if e.To != n.cfg.NodeID {
		return "not_addressed_to_this_node", nil // never forwarded (no relay)
	}
	if e.V != envelope.Version {
		return "unsupported_version", nil
	}
	if !envelope.ValidKind(e.Kind) {
		return "unknown_kind", nil
	}
	pub, err := n.signKey(e.From)
	if err != nil {
		return "unknown_sender", nil
	}
	if e.KeyID != identity.Fingerprint(pub) {
		return "unknown_key_id", nil
	}
	if _, err := envelope.VerifyRaw(raw, pub); err != nil {
		return "bad_signature", nil
	}
	dl, err := ids.Parse(e.Deadline)
	if err != nil {
		return "bad_deadline", nil
	}
	if time.Now().After(dl.Add(120 * time.Second)) {
		return "expired", nil
	}
	for _, ref := range e.PayloadRefs {
		if !blob.ValidHash(ref.Hash) || ref.Size <= 0 || ref.Size > blob.MaxSize {
			return "bad_blob_ref", nil
		}
	}
	// Everything acceptInbound reads from the payload is checked here, before
	// it is read and before any write. Open treats a missing payload as empty
	// plaintext, whose hash a sender can sign, so the check cannot be left to
	// the hash comparison below.
	if e.Payload == nil {
		return "missing_payload", nil
	}
	if e.Payload.ContentType == "" || len(e.Payload.ContentType) > 255 {
		return "bad_content_type", nil
	}
	plain, err := envelope.Open(e.Payload, n.keys.Enc)
	if err != nil {
		return "payload_decrypt_failed", nil
	}
	if envelope.PayloadHash(plain) != e.PayloadHash {
		return "payload_hash_mismatch", nil
	}
	return "", plain
}

// acceptInbound commits one envelope (or recognises a redelivery) and returns
// the answer. Redeliveries get their first answer again (SPEC 3).
func (n *Node) acceptInbound(peerID string, w envelope.Wrapper, path string) (ans store.Answer) {
	var msgID string
	var kind envelope.Kind
	if e, err := envelope.Parse(w.Envelope); err == nil {
		msgID, kind = e.MsgID, e.Kind
	}
	// An unexpected panic while handling one envelope becomes a rejection of
	// that envelope, not the end of the exchange: the sender is told, and the
	// envelopes behind it are still handled. validateInbound is what is meant
	// to stop bad input; this is the net under it. The store lock and the
	// accept lock are released by their own defers as the panic unwinds, and
	// nothing was acknowledged, so the answer below is the only trace.
	defer func() {
		if rec := recover(); rec != nil {
			n.log.Error("panic while accepting an envelope; rejecting it", "msg_id", msgID, "peer", peerID,
				"panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
			ans = store.Answer{MsgID: msgID, Status: store.AnswerRejected, Reason: "receiver_internal_error"}
			if msgID != "" && kind != envelope.KindReceipt {
				func() {
					defer func() { _ = recover() }()
					ans.Receipt, _ = n.makeReceipt(peerID, msgID, envelope.StageRejected, "", ans.Reason)
				}()
			}
		}
	}()
	return n.acceptInboundChecked(peerID, w, path)
}

// acceptInboundChecked is acceptInbound without the panic net.
func (n *Node) acceptInboundChecked(peerID string, w envelope.Wrapper, path string) store.Answer {
	e, err := envelope.Parse(w.Envelope)
	if err != nil {
		return store.Answer{Status: "rejected", Reason: "malformed_envelope"}
	}
	n.acceptMu.Lock()
	defer n.acceptMu.Unlock()
	var prev *store.InRecord
	_ = n.st.WithInbox(func(tx *store.InboxTx) error {
		if r, ok := tx.Get(peerID, e.MsgID); ok {
			r.AttemptsSeen++
			r.LastSeen = ids.Now()
			prev = r
			return tx.Put(r)
		}
		return nil
	})
	if prev != nil {
		n.st.Audit(map[string]any{"side": "receiver", "event": "redelivery", "msg_id": e.MsgID, "peer": peerID,
			"attempts_seen": prev.AttemptsSeen, "sender_attempt": w.Attempt, "answer": prev.Answer.Status})
		n.log.Info("redelivery answered from dedupe", "msg_id", e.MsgID, "peer", peerID, "attempts_seen", prev.AttemptsSeen)
		return prev.Answer
	}

	now := time.Now()
	rec := &store.InRecord{From: peerID, MsgID: e.MsgID, Kind: e.Kind, FromAgent: e.FromAgent, ToAgent: e.ToAgent,
		CorrelationID: e.CorrelationID, InReplyTo: e.InReplyTo, IdempotencyKey: e.IdempotencyKey,
		CreatedAt: e.CreatedAt, AttemptsSeen: 1, FirstSeen: ids.Format(now), LastSeen: ids.Format(now),
		Path: path, PayloadHash: e.PayloadHash, Envelope: w.Envelope}
	if dl, err := ids.Parse(e.Deadline); err == nil {
		rec.Deadline = dl
	} else {
		rec.Deadline = now.Add(24 * time.Hour)
	}
	reason, plain := n.validateInbound(peerID, e, w.Envelope)
	if reason != "" {
		rec.Rejected = true
		rec.Answer = store.Answer{MsgID: e.MsgID, Status: "rejected", Reason: reason}
		if e.Kind != envelope.KindReceipt && reason != "from_does_not_match_authenticated_peer" {
			rec.Answer.Receipt, _ = n.makeReceipt(peerID, e.MsgID, envelope.StageRejected, "", reason)
		}
		n.commitIn(rec)
		n.st.Audit(map[string]any{"side": "receiver", "event": "rejected", "msg_id": e.MsgID, "peer": peerID, "reason": reason})
		n.log.Warn("envelope rejected", "msg_id", e.MsgID, "peer", peerID, "reason", reason)
		return rec.Answer
	}

	if e.Kind == envelope.KindReceipt {
		var rc envelope.Receipt
		if err := json.Unmarshal(plain, &rc); err != nil {
			rec.Rejected = true
			rec.Answer = store.Answer{MsgID: e.MsgID, Status: "rejected", Reason: "bad_receipt"}
		} else {
			// Commit before ack: the receipt's effect on our outbox and its
			// dedupe row must both be durable before we answer accepted. If
			// either write fails nothing is acknowledged and the sender
			// offers the receipt again; applying it again is harmless.
			if err := n.applyReceipt(peerID, &rc, w.Envelope); err != nil {
				return n.retryAnswer(e.MsgID, peerID, "receipt effect not stored: "+err.Error())
			}
			rec.Answer = store.Answer{MsgID: e.MsgID, Status: store.AnswerAccepted} // a receipt is never receipted
			if err := n.commitIn(rec); err != nil {
				return n.retryAnswer(e.MsgID, peerID, "receipt record not stored: "+err.Error())
			}
			return rec.Answer
		}
		n.commitIn(rec)
		return rec.Answer
	}

	// Everything that can fail for a reason of the envelope is done before the
	// commit, so the commit is the only step left.
	rc, err := n.makeReceipt(peerID, e.MsgID, envelope.StageAccepted, "", "")
	if err != nil {
		return store.Answer{MsgID: e.MsgID, Status: store.AnswerRejected, Reason: "internal: " + err.Error()}
	}
	blobsMissing := 0
	for _, ref := range e.PayloadRefs {
		if !blob.Has(n.dataDir, ref.Hash) {
			blobsMissing++
		}
	}

	// One transaction decides and commits. The duplicate check, the idempotency
	// claim and the inbox row happen under one hold of the store lock, and the
	// claim is written before the row, so a row (which agents can see and take)
	// can only exist if its claim is already durable. If the row write fails,
	// the claim stays (see below). Nothing is exposed and nothing is
	// acknowledged until this returns nil.
	var dupOf *store.IdemRecord
	err = n.st.WithInbox(func(tx *store.InboxTx) error {
		if e.IdempotencyKey != "" {
			// A claim whose row never landed (crash between the two writes)
			// is an orphan and claims nothing.
			if ir, ok := tx.Idem(peerID, e.IdempotencyKey); ok && ir.MsgID != e.MsgID && !tx.IdemOrphan(ir, now) {
				dupOf = ir
			}
		}
		fillAccepted(rec, e, plain, dupOf, blobsMissing, rc)
		if e.IdempotencyKey == "" || dupOf != nil {
			return tx.Put(rec) // no claim to write
		}
		claim := &store.IdemRecord{From: peerID, Key: e.IdempotencyKey, MsgID: e.MsgID, At: now, Deadline: rec.Deadline}
		if err := tx.PutIdem(claim); err != nil {
			return err
		}
		if err := tx.Put(rec); err != nil {
			// The claim is not taken back. A failed row write may still have
			// put the row's file in place (the rename landed but its
			// directory sync failed), and a restart would load that row:
			// without its claim it would be a task a retry under a new
			// message ID could duplicate. Either way the claim is safe: with
			// no row behind it, it is an orphan (ignored at use, removed at
			// the next start); with its row, it is the claim the row needs.
			return err
		}
		return nil
	})
	if err != nil {
		// Not committed, so not accepted; the row is not in the running store,
		// so no agent sees it. The sender is told to offer the envelope again;
		// this is not a rejection.
		return n.retryAnswer(e.MsgID, peerID, err.Error())
	}
	n.st.Audit(map[string]any{"side": "receiver", "event": "accepted", "msg_id": e.MsgID, "peer": peerID,
		"kind": e.Kind, "path": path, "attempt": w.Attempt, "state": rec.State})
	n.log.Info("envelope accepted", "msg_id", e.MsgID, "peer", peerID, "kind", string(e.Kind), "path", path,
		"state", string(rec.State), "blobs", len(rec.BlobRefs))
	if rec.State == envelope.RxAccepted && len(rec.BlobRefs) > 0 {
		n.wakeBlobs()
	}
	if dupOf != nil {
		outcome, detail := dupOf.Outcome, dupOf.Detail
		if outcome == "" {
			outcome, detail = "in_progress", "see msg_id "+dupOf.MsgID
		}
		n.enqueueReceipt(peerID, e.MsgID, envelope.StageOutcome, outcome,
			"duplicate idempotency_key, original msg_id "+dupOf.MsgID+": "+detail)
	}
	return rec.Answer
}

// fillAccepted sets the content, state and answer of the row for an envelope
// that passed validation. A duplicate (dupOf set) is completed on arrival and
// never handed to agents; a message with unfetched blobs stays ACCEPTED until
// the blob mover has verified them (SPEC 6).
func fillAccepted(rec *store.InRecord, e *envelope.Envelope, plain []byte, dupOf *store.IdemRecord, blobsMissing int, rc json.RawMessage) {
	if e.Payload != nil { // validateInbound guarantees it; kept as a second guard
		rec.ContentType = e.Payload.ContentType
	}
	rec.Plaintext = plain
	rec.SetState(envelope.RxAccepted, "envelope committed")
	switch {
	case dupOf != nil:
		rec.DuplicateOf = dupOf.MsgID
		rec.SetState(envelope.RxCompleted, "idempotency_key already used by "+dupOf.MsgID+"; not handed to agents")
	case len(e.PayloadRefs) > 0:
		rec.BlobRefs = e.PayloadRefs
		if blobsMissing == 0 {
			rec.BlobVerifiedAt = ids.Now()
			rec.SetState(envelope.RxAvailable, "all referenced blobs already stored and verified")
		}
	default:
		rec.SetState(envelope.RxAvailable, "no blobs to verify")
	}
	rec.Answer = store.Answer{MsgID: e.MsgID, Status: store.AnswerAccepted, Receipt: rc}
}

func (n *Node) commitIn(rec *store.InRecord) error {
	return n.st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(rec) })
}

// verifyReceipt checks a receipt envelope signed by peerID and addressed to us.
func (n *Node) verifyReceipt(peerID string, raw []byte) (*envelope.Receipt, error) {
	pub, err := n.signKey(peerID)
	if err != nil {
		return nil, err
	}
	_, rc, err := envelope.VerifyReceipt(raw, pub, peerID, n.cfg.NodeID, n.keys.Enc)
	return rc, err
}

// applyAnswer records the receiver's answer for one of our envelopes.
func (n *Node) applyAnswer(peerID string, a store.Answer) {
	o, ok := n.st.GetOut(a.MsgID)
	if !ok || o.Peer != peerID {
		n.log.Warn("answer for unknown message", "msg_id", a.MsgID, "peer", peerID)
		return
	}
	var rc *envelope.Receipt
	var rcErr error
	if len(a.Receipt) > 0 {
		rc, rcErr = n.verifyReceipt(peerID, a.Receipt)
		if rcErr != nil || rc.For != a.MsgID {
			n.log.Error("receipt failed verification", "msg_id", a.MsgID, "peer", peerID, "err", fmt.Sprint(rcErr))
			rc = nil
		}
	}
	_ = n.st.UpdateOut(a.MsgID, func(r *store.OutRecord) error {
		if rc != nil {
			addReceipt(r, a.Receipt, rc)
		}
		switch a.Status {
		case store.AnswerAccepted:
			if r.State.Undelivered() {
				r.Reason = "" // clears an earlier retry reason
				r.AcceptedAt = ids.Now()
				if rc != nil {
					r.AcceptedAt = rc.At
				} else if !r.IsReceipt {
					r.Reason = "accepted without a verifiable receipt"
				}
				r.SetState(envelope.Accepted, "accepted by "+peerID)
			}
		case store.AnswerRejected:
			if !r.State.Final() {
				r.Reason = a.Reason
				r.SetState(envelope.Rejected, "rejected by "+peerID+": "+a.Reason)
			}
		default:
			// "retry", and any status this version does not know, is never
			// final: the envelope stays open and is offered again after a
			// backoff, until its deadline.
			if r.State.Undelivered() {
				r.RetryCount++
				r.NextAttempt = nextRetryAt(r.RetryCount-1, time.Now(), r.Deadline)
				r.Reason = a.Reason
				r.SetState(n.initialState(r.Peer), fmt.Sprintf("%s asked to retry (%s); next attempt %s",
					peerID, a.Reason, ids.Format(r.NextAttempt)))
			}
		}
		return nil
	})
}

// nextRetryAt is when to offer an envelope again after its failures-th retry
// answer (counting from 0): now plus exchange.Backoff, which is random up to
// 2 s x 2^n and at most 300 s (SPEC 3). It never lies beyond one second
// before the deadline, so the message keeps being tried until its deadline
// and the sweeper, not this function, ends it there.
func nextRetryAt(failures int, now, deadline time.Time) time.Time {
	next := now.Add(exchange.Backoff(failures))
	if last := deadline.Add(-time.Second); next.After(last) {
		next = last
	}
	if next.Before(now) {
		next = now
	}
	return next
}

// retryAnswer is the answer for an envelope the receiver could not commit.
func (n *Node) retryAnswer(msgID, peerID, why string) store.Answer {
	n.log.Warn("could not store; asking the sender to retry", "msg_id", msgID, "peer", peerID, "err", why)
	n.st.Audit(map[string]any{"side": "receiver", "event": "retry_requested", "msg_id": msgID, "peer": peerID, "reason": why})
	return store.Answer{MsgID: msgID, Status: store.AnswerRetry, Reason: "receiver_store_error"}
}

func addReceipt(r *store.OutRecord, raw []byte, rc *envelope.Receipt) {
	for _, have := range r.Receipts {
		if bytes.Equal(have, raw) {
			return
		}
	}
	r.Receipts = append(r.Receipts, append(json.RawMessage(nil), raw...))
	r.ReceiptStages = append(r.ReceiptStages, rc.Stage)
}

var (
	// errReceiptApplied: this exact receipt is already recorded on the row.
	errReceiptApplied = errors.New("receipt already applied")
	// errReceiptNotApplicable: the receipt can never be applied here (wrong
	// sender). Retrying cannot help, so it is dropped, as before.
	errReceiptNotApplicable = errors.New("receipt from a node that was not the receiver")
)

// hasReceipt reports whether the row already holds exactly this receipt.
func hasReceipt(r *store.OutRecord, raw []byte) bool {
	for _, have := range r.Receipts {
		if bytes.Equal(have, raw) {
			return true
		}
	}
	return false
}

// applyReceipt advances our outbox row from a receipt envelope. It is
// idempotent: a receipt already on the row changes nothing, so a redelivery
// adds no stage and moves no timestamp. It returns an error only when the
// effect could not be stored (a write failure), in which case the caller must
// not acknowledge the receipt. A receipt that can never apply (unknown
// message, wrong sender) returns nil: there is nothing to retry.
func (n *Node) applyReceipt(peerID string, rc *envelope.Receipt, raw []byte) error {
	err := n.st.UpdateOut(rc.For, func(r *store.OutRecord) error {
		if r.Peer != peerID {
			return errReceiptNotApplicable
		}
		if hasReceipt(r, raw) {
			return errReceiptApplied
		}
		addReceipt(r, raw, rc)
		switch rc.Stage {
		case envelope.StageAccepted:
			if r.State.Undelivered() {
				r.AcceptedAt = rc.At
				r.SetState(envelope.Accepted, "accepted receipt")
			}
		case envelope.StageProcessed:
			r.ProcessedAt = rc.At
			if !r.State.Final() && r.State != envelope.Processed {
				r.SetState(envelope.Processed, "processed receipt")
			}
		case envelope.StageOutcome:
			r.Outcome, r.OutcomeAt, r.OutcomeDetail = rc.Outcome, rc.At, rc.Detail
			if r.State.Final() {
				break
			}
			switch rc.Outcome {
			case "done":
				r.SetState(envelope.Done, "outcome receipt: done")
			case "failed", "rejected":
				r.SetState(envelope.FailedOutcome, "outcome receipt: "+rc.Outcome)
			default:
				if r.State.Undelivered() {
					r.SetState(envelope.Accepted, "outcome receipt: "+rc.Outcome)
				}
			}
		case envelope.StageRejected:
			if !r.State.Final() {
				r.Reason = rc.Detail
				r.SetState(envelope.Rejected, "rejected receipt: "+rc.Detail)
			}
		case envelope.StageExpired:
			if r.State.Undelivered() || r.State == envelope.Accepted || r.State == envelope.BlobWaiting {
				r.SetState(envelope.Unprocessed, "expired receipt: "+rc.Detail)
			}
		}
		return nil
	})
	switch {
	case err == nil:
		n.log.Info("receipt applied", "for", rc.For, "peer", peerID, "stage", rc.Stage, "outcome", rc.Outcome)
		return nil
	case errors.Is(err, errReceiptApplied):
		n.log.Info("receipt already applied", "for", rc.For, "peer", peerID, "stage", rc.Stage)
		return nil
	case errors.Is(err, errReceiptNotApplicable), errors.Is(err, store.ErrNotFound):
		n.log.Warn("receipt not applied", "for", rc.For, "peer", peerID, "stage", rc.Stage, "err", err.Error())
		return nil
	default:
		n.log.Error("receipt not stored", "for", rc.For, "peer", peerID, "stage", rc.Stage, "err", err.Error())
		return err
	}
}

// envOpts are the optional envelope header fields.
type envOpts struct {
	FromAgent, ToAgent, CorrelationID, InReplyTo, IdempotencyKey string
	Deadline                                                     time.Time
	Refs                                                         []envelope.BlobRef
}

// makeEnvelope builds, encrypts and signs an envelope to a roster peer.
func (n *Node) makeEnvelope(to string, kind envelope.Kind, plain []byte, contentType string, o envOpts) (*envelope.Envelope, json.RawMessage, error) {
	rn, ok := n.rosterNode(to)
	if !ok {
		return nil, nil, fmt.Errorf("node %q not in roster", to)
	}
	encPub, err := identity.ParseEncKey(rn.EncKey)
	if err != nil {
		return nil, nil, err
	}
	p, err := envelope.Seal(plain, contentType, encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		return nil, nil, err
	}
	e := &envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: n.cfg.NodeID, FromAgent: o.FromAgent,
		To: to, ToAgent: o.ToAgent, Kind: kind, CorrelationID: o.CorrelationID, InReplyTo: o.InReplyTo,
		IdempotencyKey: o.IdempotencyKey, CreatedAt: ids.Now(), Deadline: ids.Format(o.Deadline),
		RosterSeq: n.rs.Seq(), Payload: p, PayloadHash: envelope.PayloadHash(plain), PayloadRefs: o.Refs,
		KeyID: n.keys.KeyID()}
	raw, err := envelope.Sign(e, n.keys.Sign)
	return e, raw, err
}

// makeReceipt returns a signed receipt envelope for one of peerID's messages.
func (n *Node) makeReceipt(peerID, forID, stage, outcome, detail string) (json.RawMessage, error) {
	rc := envelope.Receipt{For: forID, Stage: stage, Outcome: outcome, Detail: detail, At: ids.Now()}
	plain, _ := json.Marshal(rc)
	_, raw, err := n.makeEnvelope(peerID, envelope.KindReceipt, plain, "application/json",
		envOpts{Deadline: time.Now().Add(24 * time.Hour)})
	return raw, err
}

// enqueueReceipt queues a receipt envelope in the outbox like any message.
func (n *Node) enqueueReceipt(peerID, forID, stage, outcome, detail string) {
	raw, err := n.makeReceipt(peerID, forID, stage, outcome, detail)
	if err != nil {
		n.log.Error("receipt not created", "for", forID, "err", err.Error())
		return
	}
	e, _ := envelope.Parse(raw)
	dl, _ := ids.Parse(e.Deadline)
	o := &store.OutRecord{MsgID: e.MsgID, Peer: peerID, Kind: envelope.KindReceipt, IsReceipt: true, ReceiptFor: forID,
		PayloadHash: e.PayloadHash, CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw}
	o.SetState(n.initialState(peerID), "receipt "+stage)
	if err := n.st.PutOut(o); err != nil {
		n.log.Error("receipt not queued", "for", forID, "err", err.Error())
		return
	}
	n.wakePeer(peerID)
}
