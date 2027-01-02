package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/delegationpath"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/pairmode"
	"github.com/mmini-bot/a2a/internal/peerview"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

var errConflictingEnvelope = errors.New("conflicting_envelope")

const (
	pathHub          = "hub"
	pathPush         = "push"
	pathPulledByPeer = "pulled-by-peer"
	pathPushedByPeer = "pushed-by-peer"
	pathPull         = peerview.PathPull
)

func ordinaryIn(r *store.InRecord) bool   { return envelope.OrdinaryStored(r.Envelope, r.Kind) }
func ordinaryOut(o *store.OutRecord) bool { return o.Ordinary() }

func (n *Node) canSendStored(o *store.OutRecord) bool {
	if !o.IsReceipt {
		return ordinaryOut(o)
	}
	if o.Kind != envelope.KindReceipt {
		return false
	}
	e := n.storedReceipt(o.Peer, o.ReceiptFor, o.Envelope)
	return e != nil && e.MsgID == o.MsgID && e.CorrelationID == o.CorrelationID
}

func syncLimits(first bool) (int, int) {
	if first {
		return exchange.FirstSyncMaxEnvelopes, exchange.FirstSyncMaxBytes
	}
	return exchange.BatchMaxEnvelopes, exchange.BatchMaxBytes
}

// pendingFor returns envelopes to hand to peer in one exchange, within the
// batch limits (64 envelopes / 1 MiB on the first exchange after a restart).
func (n *Node) pendingFor(peerID string, first bool) []*store.OutRecord {
	maxN, maxB := syncLimits(first)
	now := time.Now()
	all := n.st.ListOutPrefix(func(o *store.OutRecord) bool {
		if o.Peer != peerID || !o.State.Undelivered() || !now.Before(o.Deadline) || now.Before(o.NextAttempt) {
			return false
		}
		return n.canSendStored(o)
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

// wrapForSend wraps records for one exchange without counting an attempt.
// The attempt number it carries is the one markAttempt will record.
func (n *Node) wrapForSend(recs []*store.OutRecord) []envelope.Wrapper {
	now := ids.Now()
	wraps := make([]envelope.Wrapper, 0, len(recs))
	for _, o := range recs {
		if !n.canSendStored(o) {
			continue
		}
		wraps = append(wraps, envelope.Wrapper{Attempt: o.Attempts + 1, SentAt: now, Envelope: o.Envelope})
	}
	return wraps
}

// markAttempt records one more attempt on each record and wraps it. The
// initiator calls it after the exchange went out (see syncOnce); the responder
// calls it as it builds a response that is written straight away.
//
// The count is a fact about the wire, so it is always recorded. The state is
// not: the record handed in may be a snapshot taken before the call, and by
// now a receipt, an agent's ack or the sweeper may have advanced the row past
// IN_FLIGHT. Writing IN_FLIGHT after that would hide the advance and let the
// message be offered again.
func (n *Node) markAttempt(recs []*store.OutRecord, path string) []envelope.Wrapper {
	return n.recordAttempts(recs, path, false)
}

func (n *Node) recordAttempts(recs []*store.OutRecord, path string, protected bool) []envelope.Wrapper {
	wraps := make([]envelope.Wrapper, 0, len(recs))
	for _, o := range recs {
		var w envelope.Wrapper
		update := n.st.UpdateOut
		if protected && n.delegationIntents != nil {
			update = func(id string, fn func(*store.OutRecord) error) error {
				_, err := n.delegationIntents.UpdateProtectedRow(id, fn)
				return err
			}
		}
		werr := update(o.MsgID, func(r *store.OutRecord) error {
			// A responder hands out the current row, not the pendingFor snapshot.
			if protected {
				if !sameProtectedOffer(r, o) || !r.State.Undelivered() || r.Attempts != o.Attempts {
					return errOutMoved
				}
				if path == pathPulledByPeer {
					// No immediate result on a pull. Pace retransmission if the
					// next request carrying the acknowledgement never arrives.
					now := time.Now()
					if !now.Before(r.Deadline) || now.Before(r.NextAttempt) {
						return errOutMoved
					}
					r.NextAttempt = n.nextRetryAt(r.Attempts, now, r.Deadline)
				}
			} else if r.Peer != o.Peer || !n.canSendStored(r) {
				return envelope.ErrProtectedNotEnabled
			}
			now := ids.Now()
			r.Attempts++
			if r.FirstAttemptAt == "" {
				r.FirstAttemptAt = now
			}
			r.LastAttemptAt, r.Path = now, path
			if r.State == envelope.InFlight || r.State.Undelivered() {
				r.SetState(envelope.InFlight, fmt.Sprintf("attempt %d (%s)", r.Attempts, path))
			}
			w = envelope.Wrapper{Attempt: r.Attempts, SentAt: now, Envelope: r.Envelope}
			return nil
		})
		if n.outboxWritten(o.MsgID, "attempt", werr) {
			n.audit(map[string]any{"side": "sender", "event": "attempt", "msg_id": o.MsgID, "peer": o.Peer,
				"attempt": w.Attempt, "path": path})
			wraps = append(wraps, w)
		}
	}
	return wraps
}

// outboxWritten reads the answer of an outbox write (store.PutOut or
// UpdateOut) the way SPEC 5 requires: nil, or store.ErrNotDurable (the record
// is in place and a restart will load it, but it is not proven durable), means
// the write took effect; the second is logged once, at WARN, naming the
// message. Any other error means it did not take effect.
func (n *Node) outboxWritten(msgID, what string, err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, store.ErrNotDurable) {
		n.log.Warn("outbox record written, but not proven durable", "msg_id", msgID, "write", what, "err", err.Error())
		return true
	}
	return false
}

// requeue returns in-flight records whose exchange failed.
func (n *Node) requeue(recs []*store.OutRecord, why string) {
	for _, o := range recs {
		n.outboxWritten(o.MsgID, "requeue", n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if ordinaryOut(r) && r.State == envelope.InFlight {
				r.SetState(n.initialState(r.Peer), why)
			}
			return nil
		}))
	}
}

func (n *Node) initialState(peerID string) envelope.SenderState {
	m := n.Mode(peerID)
	if m == pairmode.NoPathMeasured || (n.relayOn() && m == pairmode.NoPathDeclared) {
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
		Envelopes: n.wrapForSend(recs), Acks: acks,
		// If we know the peer is behind on the roster, carry the next window
		// of versions so it never has to dial us for them.
		RosterSegment: n.rosterSegmentFor(peerSeq)}
	if req.Acks == nil {
		req.Acks = []store.Answer{}
	}
	candidates := n.protectedCandidates(ctx, p.id, first, recs)
	var offered []*store.OutRecord
	ordinary := req.Envelopes
	rb, err := n.callWithBody(ctx, p, http.MethodPost, "/v1/sync", func() []byte {
		// Track the final body built for the request actually sent. Endpoint
		// failover rebuilds it, and a qualification may expire in between.
		offered = n.activeProtected(candidates)
		req.Envelopes = append(ordinary, n.protectedWrapForSend(offered)...)
		body, _ := json.Marshal(req)
		return body
	}, nil)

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
		n.recordAttempts(offered, pathPush, true)
	}
	if err != nil {
		n.requeue(recs, "transport error: "+err.Error())
		n.requeueProtected(offered, nil, "transport error")
		if ctx.Err() != nil {
			return err
		}
		var qr *quotaRefusal
		var busy *busyError
		var floor time.Duration
		switch {
		case errors.As(err, &qr):
			// The peer is healthy and asked for less traffic. Back off for the
			// window it gave, and record no failure: this is not a broken path,
			// and counting it as one would slowly mark a working peer unreachable.
			floor = n.boundedBackoff(qr.after)
			if floor <= 0 {
				floor = time.Second
			}
			n.mu.Lock()
			if until := time.Now().Add(floor); until.After(p.notBefore) {
				p.notBefore = until
			}
			p.lastErr = qr.Error()
			n.mu.Unlock()
			n.log.Info("peer asked us to slow down (per-sender budget); backing off", "peer", p.id,
				"retry_in", floor.Round(time.Millisecond).String(), "reason", qr.reason)
			return err
		case errors.As(err, &busy):
			floor = busy.after
		}
		n.syncFailed(p, err, floor)
		return err
	}
	var resp exchange.Response
	if err := json.Unmarshal(rb, &resp); err != nil || resp.From != p.id || resp.To != n.cfg.NodeID {
		n.requeue(recs, "bad sync response")
		n.requeueProtected(offered, nil, "bad sync response")
		n.syncFailed(p, &serviceError{err: errors.New("bad sync response")}, 0)
		return errors.New("bad sync response")
	}
	n.mu.Lock()
	p.pendingAcks = p.pendingAcks[len(acks):]
	n.mu.Unlock()
	n.syncSucceeded(p, resp.RosterSeq)
	n.applyRosterSegment(p.id, resp.RosterSegment) // carriage, verified by the roster store

	answered := map[string]bool{}
	var answerErr error
	for _, a := range resp.Results {
		answered[a.MsgID] = true
		if err := n.applyDirectAnswer(p.id, a); err != nil && answerErr == nil {
			answerErr = err
		}
	}
	var missing []*store.OutRecord
	for _, o := range recs {
		if !answered[o.MsgID] {
			missing = append(missing, o)
		}
	}
	n.requeue(missing, "no answer in sync response")
	n.requeueProtected(offered, answered, "no answer in sync response")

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
	return answerErr
}

// handleSync is the responder side of POST /v1/sync. Every envelope is
// committed before the response is written.
func (n *Node) handleSync(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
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
		if err := n.applyDirectAnswer(peerID, a); err != nil {
			// The initiator retains its pending acks until a successful sync.
			http.Error(w, "receipt storage unavailable", http.StatusServiceUnavailable)
			return
		}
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
	// Never wait for a competing outbound sync while answering a peer.
	// A simultaneous push already has first choice of the protected rows.
	if n.delegationPolicy != nil && p.syncMu.TryLock() {
		defer p.syncMu.Unlock()
		candidates := n.protectedCandidates(r.Context(), peerID, first, hand)
		resp.Envelopes = append(resp.Envelopes, n.recordAttempts(n.activeProtected(candidates), pathPulledByPeer, true)...)
	}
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

// inboundVerdict is the result of validating one inbound envelope: a refusal
// reason ("" when it is acceptable), the plaintext, and - when the reason is
// that this node cannot open the ciphertext at all - the key id the payload
// names, so the answer and the audit can name it.
type inboundVerdict struct {
	reason string
	plain  []byte
	keyID  string
	// kind names the kind behind a kind-specific refusal.
	// A slice-2 node talking to a slice-1 node looks exactly like a typo
	// otherwise, so the one diagnostic an old build can give is worth carrying.
	kind string
	// detail carries a validator's own words when the reason is not specific
	// enough to act on (bad_access_payload). It goes to the audit, not to the
	// receipt: the receipt names a reason, and a peer that sent a malformed
	// document does not get to learn the receiver's internal wording.
	detail        string
	undeliverable bool
	noStore       bool // Policy refusals must not reserve a message ID.
}

// validateInbound returns a verdict on one inbound envelope.
func (n *Node) validateInbound(peerID string, e *envelope.Envelope, raw []byte) inboundVerdict {
	return n.beginInbound().validateInboundPath(peerID, e, raw, delegationpath.SyncRequest)
}

func (n inboundOperation) validateInboundPath(peerID string, e *envelope.Envelope, raw []byte, p delegationpath.Path) inboundVerdict {
	// B1 cannot select policy from the encrypted operation and message kind.
	// Refuse protected traffic until B2/B3 wire endpoints and admission.
	if envelope.IsProtectedKind(e.Kind) {
		return inboundVerdict{reason: envelope.ErrProtectedNotEnabled.Error(), kind: string(e.Kind), noStore: true}
	}
	return n.validateInboundEnvelope(peerID, e, raw, p)
}

// validateInboundEnvelope performs the ordinary inbound envelope checks. The
// caller chooses whether protected kinds may proceed to admission.
func (n inboundOperation) validateInboundEnvelope(peerID string, e *envelope.Envelope, raw []byte, p delegationpath.Path) inboundVerdict {
	if reason := n.protectionReason(e, p); reason != "" {
		return inboundVerdict{reason: reason, kind: string(e.Kind), noStore: true}
	}
	if e.From != peerID {
		return inboundVerdict{reason: "from_does_not_match_authenticated_peer"}
	}
	if e.To != n.cfg.NodeID {
		return inboundVerdict{reason: "not_addressed_to_this_node"} // never forwarded (no relay)
	}
	if e.V != envelope.Version {
		return inboundVerdict{reason: "unsupported_version"}
	}
	if !envelope.ValidKind(e.Kind) {
		return inboundVerdict{reason: "unknown_kind", kind: string(e.Kind)}
	}
	if reason, ok := n.checkEnvelopeSignature(e, raw); !ok {
		// An ambiguous principal is a refusal of the identity that signed,
		// not of the payload: the audit names the key it was signed with, so
		// an operator can see which key made the principal ambiguous. No other
		// signature refusal carries a key id (the undeliverable path names
		// the payload's encryption key instead).
		if reason == "ambiguous_principal" {
			return inboundVerdict{reason: reason, keyID: e.KeyID}
		}
		return inboundVerdict{reason: reason}
	}
	dl, err := ids.Parse(e.Deadline)
	if err != nil {
		return inboundVerdict{reason: "bad_deadline"}
	}
	if time.Now().After(dl.Add(120 * time.Second)) {
		return inboundVerdict{reason: "expired"}
	}
	for _, ref := range e.PayloadRefs {
		if !blob.ValidHash(ref.Hash) || ref.Size <= 0 || ref.Size > blob.MaxSize {
			return inboundVerdict{reason: "bad_blob_ref"}
		}
	}
	// Everything acceptInbound reads from the payload is checked here, before
	// it is read and before any write. Open treats a missing payload as empty
	// plaintext, whose hash a sender can sign, so the check cannot be left to
	// the hash comparison below.
	if e.Payload == nil {
		return inboundVerdict{reason: "missing_payload"}
	}
	if e.Payload.ContentType == "" || len(e.Payload.ContentType) > 255 {
		return inboundVerdict{reason: "bad_content_type"}
	}
	// The ciphertext names the key it was sealed to. Resolve it against this
	// node's retained key history: a message queued before a rotation is
	// sealed to the key of that moment and must still open (SPEC 5, review
	// finding 20). A key id that is neither the current key nor a retained one
	// means the message can never be opened here: it is handed back as
	// undeliverable and named in the audit, never dropped.
	kid := e.Payload.RcptKey
	if kid == "" {
		return inboundVerdict{reason: "payload_key_id_missing"}
	}
	key, retained, ok := n.encryptionKey(kid)
	if !ok {
		return inboundVerdict{reason: "key_unavailable:" + kid, keyID: kid, undeliverable: true}
	}
	if retained {
		n.log.Info("opened a payload sealed to a retained encryption key", "msg_id", e.MsgID, "peer", peerID, "key_id", kid)
	}
	plain, err := envelope.Open(e.Payload, key)
	if err != nil {
		return inboundVerdict{reason: "payload_decrypt_failed"}
	}
	if envelope.PayloadHash(plain) != e.PayloadHash {
		return inboundVerdict{reason: "payload_hash_mismatch"}
	}
	// The inline cap is a contract boundary, not an HTTP one: a body can be
	// small enough for the server and still carry a payload over the limit.
	// Checked after the hash so a sender cannot sign its way past the cap,
	// and before any commit. Exactly the limit is accepted.
	if len(plain) > envelope.MaxInlinePayload {
		return inboundVerdict{reason: "payload_too_large"}
	}
	// An access.* payload is a control document: the node acts on it, so a
	// malformed one must be refused here and not stored for something downstream
	// to trip over. This is the only check slice 2 adds to the receive path, and
	// it deliberately does not decide anything - whether a well-formed request is
	// granted is policy, and whether a grant was used is the ledger.
	if envelope.IsAccessKind(e.Kind) {
		if err := access.Validate(string(e.Kind), plain); err != nil {
			return inboundVerdict{reason: "bad_access_payload", kind: string(e.Kind), detail: err.Error()}
		}
	}
	return inboundVerdict{plain: plain}
}

// rosterHuman returns the signed human principal named by id, if any.
func (n *Node) rosterHuman(id string) (roster.Human, bool) {
	r, _ := n.rs.Current()
	if r == nil {
		return roster.Human{}, false
	}
	for _, h := range r.Humans {
		if h.ID == id {
			return h, true
		}
	}
	return roster.Human{}, false
}

// checkEnvelopeSignature answers who is allowed to have signed this envelope:
// the sender's host key, or - when the roster pins one for that agent - the
// agent's own key. The second half is batch nineteen, part B: the host key is
// no longer enough to speak for an agent whose key is enrolled, and no key at
// all is enough for an agent the roster does not give the sender.
func (n *Node) checkEnvelopeSignature(e *envelope.Envelope, raw []byte) (reason string, ok bool) {
	host, err := n.signKey(e.From)
	if err != nil {
		return "unknown_sender", false
	}
	if e.KeyID == identity.Fingerprint(host) {
		if h, human := n.rosterHuman(e.FromAgent); human {
			// A human with an enrolled key must sign with that key. Only an
			// unenrolled human may rely on the host key of the node they act
			// from (principal design, migration path).
			if h.SignKey != "" {
				return "host_key_not_sufficient_for_human", false
			}
			if rn, found := n.rosterNode(e.From); found && rn.HasAgent(h.ID) {
				if _, pinned := rn.AgentKey(h.ID); pinned {
					return "ambiguous_principal", false
				}
			}
			if _, err := envelope.VerifyRaw(raw, host); err != nil {
				return "bad_signature", false
			}
			return "", true
		}
		if !isHostIdentity(e.FromAgent) {
			rn, found := n.rosterNode(e.From)
			if !found {
				return "unknown_sender", false
			}
			if !rn.HasAgent(e.FromAgent) {
				return "unknown_agent", false
			}
			if _, pinned := rn.AgentKey(e.FromAgent); pinned {
				return "host_key_not_sufficient_for_agent", false
			}
		}
		if _, err := envelope.VerifyRaw(raw, host); err != nil {
			return "bad_signature", false
		}
		return "", true
	}
	// Delivery evidence belongs to the receiving node. Neither an enrolled
	// human nor an agent can attest to a delivery on its behalf.
	if e.Kind == envelope.KindReceipt {
		return "receipt_requires_node_key", false
	}
	// Not the host key. A human's enrolled key is valid only for that human;
	// an unenrolled human has no key identity on the wire.
	if h, human := n.rosterHuman(e.FromAgent); human {
		if h.SignKey == "" {
			return "human_key_not_enrolled", false
		}
		humanPub, err := roster.ParseHumanSignKey(h.SignKey)
		if err != nil {
			return "human_key_unreadable", false
		}
		if e.KeyID != identity.Fingerprint(humanPub) {
			return "unknown_key_id", false
		}
		if _, err := envelope.VerifyRaw(raw, humanPub); err != nil {
			return "bad_signature", false
		}
		return "", true
	}
	return n.checkAgentSignature(e, raw)
}

func (n *Node) checkAgentSignature(e *envelope.Envelope, raw []byte) (string, bool) {
	// The only other key that may sign for an agent is the one the signed
	// roster pins for it.
	if isHostIdentity(e.FromAgent) {
		return "unknown_key_id", false
	}
	rn, found := n.rosterNode(e.From)
	if !found {
		return "unknown_sender", false
	}
	if !rn.HasAgent(e.FromAgent) {
		return "unknown_agent", false
	}
	pinned, has := rn.AgentKey(e.FromAgent)
	if !has || pinned == "" {
		// The agent's key is not enrolled in the signed roster, so no peer can
		// know it: an envelope signed by it is not authenticated by anything.
		return "agent_key_not_in_roster", false
	}
	agentPub, err := identity.ParseSignKey(pinned)
	if err != nil {
		return "agent_key_unreadable", false
	}
	if e.KeyID != identity.Fingerprint(agentPub) {
		return "unknown_key_id", false
	}
	if _, err := envelope.VerifyRaw(raw, agentPub); err != nil {
		return "bad_signature", false
	}
	return "", true
}

// acceptInbound commits one envelope (or recognises a redelivery) and returns
// the answer. Redeliveries get their first answer again (SPEC 3).
func (n *Node) acceptInbound(peerID string, w envelope.Wrapper, path string) (ans store.Answer) {
	op := n.beginInbound()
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
			if kind == envelope.KindReceipt {
				ans.Status = store.AnswerRetry
			} else if msgID != "" {
				func() {
					defer func() { _ = recover() }()
					ans.Receipt, _ = n.makeReceiptFor(&store.InRecord{From: peerID, MsgID: msgID, Kind: kind},
						envelope.StageRejected, "", ans.Reason)
				}()
			}
		}
	}()
	var fresh peerview.Reception
	ans = op.acceptInboundChecked(peerID, w, path, &fresh)
	// Received mail, recorded once, here, for both paths (pathPull and
	// pathPushedByPeer): only a first acceptance counts - not a redelivery
	// answered from dedupe, not a rejection, not a retry.
	if !fresh.At.IsZero() {
		n.noteRx(peerID, fresh)
		// An access request is answered once, on first acceptance. `fresh` is what
		// makes that true: a redelivery answered from dedupe leaves it zero.
		n.answerAccessOnce(peerID, w)
	}
	return ans
}

// answerAccessOnce decrypts an access.request and hands it to the policy.
//
// It decrypts rather than calling validateInbound: validateInbound enforces the
// anti-replay floor, and this envelope's nonce has just been consumed by the
// acceptance that got us here, so asking it again would refuse every request as a
// replay. Everything validateInbound checks was already checked on the way in; this
// only needs the plaintext.
func (n *Node) answerAccessOnce(peerID string, w envelope.Wrapper) {
	e, err := envelope.Parse(w.Envelope)
	if err != nil {
		return
	}
	// Which kinds need a policy is decided here rather than by a single nil check:
	// a request is this node's own decision and needs a policy to make it, while an
	// approval is somebody else's decision arriving and a redemption spends a grant
	// this node already issued. Requiring a policy for those two would mean a node
	// that escalated could not be told the answer.
	switch e.Kind {
	case envelope.KindAccessRequest, envelope.KindAccessRedirect:
		if n.policy == nil {
			return
		}
	case envelope.KindAccessRedeem, envelope.KindAccessApproval:
	default:
		return
	}
	key, _, ok := n.encryptionKey(e.Payload.RcptKey)
	if !ok {
		n.log.Warn("access request stored but its key is gone; not answering",
			"msg_id", e.MsgID, "peer", peerID)
		return
	}
	plain, err := envelope.Open(e.Payload, key)
	if err != nil {
		n.log.Warn("access request stored but not decryptable now; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}
	n.answerAccessRequest(peerID, e, plain, w.Envelope)
}

// acceptProtectedInbound returns the admission receipt for a protected
// envelope. It does not store an inbox row or expose executable work.
func (n inboundOperation) acceptProtectedInbound(peerID string, e *envelope.Envelope, raw []byte, p delegationpath.Path) store.Answer {
	ans := store.Answer{MsgID: e.MsgID}
	reject := func(reason string) store.Answer {
		ans.Status, ans.Reason = store.AnswerRejected, reason
		if e.From == peerID {
			rec := &store.InRecord{From: peerID, MsgID: e.MsgID, Kind: e.Kind, FromAgent: e.FromAgent, ToAgent: e.ToAgent}
			if raw, err := n.makeReceiptFor(rec, envelope.StageRejected, "", reason); err == nil {
				ans.Receipt = raw
			}
		}
		n.audit(map[string]any{"side": "receiver", "event": "rejected", "msg_id": e.MsgID, "peer": peerID,
			"reason": reason, "kind": string(e.Kind)})
		return ans
	}
	if e.From != peerID {
		return reject("from_does_not_match_authenticated_peer")
	}
	if e.To != n.cfg.NodeID {
		return reject("not_addressed_to_this_node")
	}
	if n.delegationClock == nil {
		return reject("protected_unavailable")
	}
	trusted, err := n.trustedDelegationTime()
	if err != nil {
		return reject("protected_unavailable")
	}
	admitted, err := n.admitProtectedInbound(context.Background(), e, raw, p, trusted, true, false, nil, nil)
	if err != nil {
		if errors.Is(err, ErrDelegationReceiverUnavailable) {
			return reject("protected_unavailable")
		}
		return reject("protected_rejected")
	}
	if admitted == nil {
		return reject("protected_rejected")
	}
	ans.Status, ans.Receipt = store.AnswerAccepted, admitted.Receipt
	return ans
}

// acceptInboundChecked is acceptInbound without the panic net. When this call
// committed and accepted the envelope it sets *fresh from the committed row.
// A retry can keep an earlier attempt's first_seen and path.
func (n inboundOperation) acceptInboundChecked(peerID string, w envelope.Wrapper, path string, fresh *peerview.Reception) store.Answer {
	e, err := envelope.Parse(w.Envelope)
	if err != nil {
		return store.Answer{Status: "rejected", Reason: "malformed_envelope"}
	}
	n.acceptMu.Lock()
	defer n.acceptMu.Unlock()
	p := inboundPath(path)
	if envelope.IsProtectedKind(e.Kind) && n.cfg.DelegationReceiverEnabled {
		return n.acceptProtectedInbound(peerID, e, w.Envelope, p)
	}
	// Verify receipts before dedupe. An unverified copy must neither inherit
	// a cached acceptance nor reserve the id of a later genuine receipt.
	var receipt envelope.Receipt
	if e.Kind == envelope.KindReceipt {
		v := n.validateInboundPath(peerID, e, w.Envelope, p)
		if v.reason != "" {
			return n.invalidReceipt(peerID, e.MsgID, v.reason)
		}
		if err := jcs.Unmarshal(v.plain, &receipt); err != nil {
			return n.invalidReceipt(peerID, e.MsgID, "bad receipt payload")
		}
		if e.CorrelationID != "" && e.CorrelationID != receipt.Stage {
			return n.invalidReceipt(peerID, e.MsgID, "receipt stage mismatch")
		}
		if err := validateReceipt(&receipt); err != nil {
			return n.invalidReceipt(peerID, e.MsgID, err.Error())
		}
	}
	rebuilt := false
	var prev *store.InRecord
	err = n.st.WithInbox(func(tx *store.InboxTx) error {
		// A disabled kind cannot inherit a cached success for the same ID.
		// Fall through to the normal refusal, including its audit and receipt.
		if envelope.IsProtectedKind(e.Kind) {
			return nil
		}
		r, ok := tx.Get(peerID, e.MsgID)
		if !ok {
			return nil
		}
		// A message identifier identifies one immutable signed envelope.
		// Compare canonical signed bytes so store reloads that pretty-print the
		// stored JSON still recognise the same redelivery.
		storedCanonical, storedErr := envelope.CanonicalRaw(r.Envelope)
		incomingCanonical, incomingErr := envelope.CanonicalRaw(w.Envelope)
		if storedErr != nil || incomingErr != nil || !bytes.Equal(storedCanonical, incomingCanonical) ||
			r.Kind != e.Kind || r.FromAgent != e.FromAgent || r.ToAgent != e.ToAgent ||
			r.PayloadHash != e.PayloadHash || r.CorrelationID != e.CorrelationID ||
			r.InReplyTo != e.InReplyTo || r.IdempotencyKey != e.IdempotencyKey {
			return errConflictingEnvelope
		}
		// Evaluate the stored operation, not the caller's current claims,
		// against current policy before reusing any cached or retry row.
		stored, parseErr := envelope.Parse(r.Envelope)
		if parseErr != nil {
			return errConflictingEnvelope
		}
		if n.protectionReason(stored, p) != "" {
			return nil
		}
		if !ordinaryIn(r) {
			return envelope.ErrProtectedNotEnabled
		}
		if len(r.Answer.Receipt) != 0 {
			stage := answerStage(r.Answer.Status)
			if n.legacyReceipt(peerID, e.MsgID, r.Answer.Receipt) != nil {
				fresh, buildErr := n.rebuildReceipt(r, stage)
				if buildErr != nil {
					return errLegacyAnswer
				}
				r.Answer.Receipt = fresh
				rebuilt = true
			} else if cached := n.storedReceipt(peerID, e.MsgID, r.Answer.Receipt); cached == nil || cached.CorrelationID != stage {
				return envelope.ErrProtectedNotEnabled
			}
		}
		if e.Kind == envelope.KindReceipt && (r.Kind != e.Kind || r.PayloadHash != e.PayloadHash || r.Rejected) {
			return errors.New("receipt conflicts with stored envelope")
		}
		prev = r
		if r.Answer.Status == store.AnswerRetry {
			// The row is in place but its commit was never proven durable, so
			// the sender was told to offer it again and nothing was
			// acknowledged. Handle the envelope once more below instead of
			// serving the unacknowledged answer; the row (and whatever an
			// agent has done with it) is kept.
			return nil
		}
		r.AttemptsSeen++
		r.LastSeen = ids.Now()
		return tx.Put(r)
	})
	if errors.Is(err, errLegacyAnswer) {
		return store.Answer{MsgID: e.MsgID, Status: store.AnswerRejected, Reason: errLegacyAnswer.Error()}
	}
	if rebuilt && err != nil {
		return n.retryAnswer(e.MsgID, peerID, err.Error())
	}
	if errors.Is(err, envelope.ErrProtectedNotEnabled) {
		return store.Answer{MsgID: e.MsgID, Status: store.AnswerRejected, Reason: err.Error()}
	}
	if errors.Is(err, errConflictingEnvelope) {
		return store.Answer{MsgID: e.MsgID, Status: store.AnswerRejected, Reason: err.Error()}
	}
	if err != nil && e.Kind == envelope.KindReceipt {
		return n.retryAnswer(e.MsgID, peerID, err.Error())
	}
	if prev != nil && prev.Answer.Status != store.AnswerRetry {
		if path == pathHub && !n.flushOwed(prev) {
			return n.retryAnswer(e.MsgID, peerID, "pending receipt not queued")
		}
		n.audit(map[string]any{"side": "receiver", "event": "redelivery", "msg_id": e.MsgID, "peer": peerID,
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
	if e.Kind == envelope.KindReceipt {
		// Both the effect and the dedupe row must be durable before ack.
		if err := n.applyReceipt(peerID, &receipt, w.Envelope); err != nil {
			if errors.Is(err, errReceiptNotApplicable) || errors.Is(err, store.ErrNotFound) {
				return n.invalidReceipt(peerID, e.MsgID, err.Error())
			}
			return n.retryAnswer(e.MsgID, peerID, "receipt not applied: "+err.Error())
		}
		if prev != nil {
			rec = prev
		}
		rec.Answer = store.Answer{MsgID: e.MsgID, Status: store.AnswerAccepted} // never receipt a receipt
		if err := n.commitIn(rec); err != nil {
			return n.retryAnswer(e.MsgID, peerID, "receipt record not stored: "+err.Error())
		}
		*fresh = rowReception(rec)
		return rec.Answer
	}
	v := n.validateInboundPath(peerID, e, w.Envelope, p)
	if v.reason != "" {
		rec.Rejected = true
		status, stage, event := store.AnswerRejected, envelope.StageRejected, "rejected"
		if v.undeliverable {
			// Not a rejection of what the sender did: this node cannot open
			// the ciphertext, and says so with the key id, so the sender stops
			// retrying and the audit names the key.
			status, stage, event = store.AnswerUndeliverable, envelope.StageUndeliverable, "undeliverable"
		}
		rec.Answer = store.Answer{MsgID: e.MsgID, Status: status, Reason: v.reason}
		if e.From == peerID {
			rec.Answer.Receipt, err = n.makeReceiptFor(rec, stage, "", v.reason)
			if err != nil && path == pathHub {
				// Do not cache a refusal that can never be returned to the sender.
				return n.retryAnswer(e.MsgID, peerID, err.Error())
			}
		}
		// Do not reserve an ID or replace an ordinary row with protected bytes.
		if !v.noStore {
			n.commitIn(rec)
		}
		ev := map[string]any{"side": "receiver", "event": event, "msg_id": e.MsgID, "peer": peerID, "reason": v.reason}
		if v.kind != "" {
			ev["kind"] = v.kind
		}
		if v.detail != "" {
			ev["detail"] = v.detail
		}
		if v.keyID != "" {
			ev["key_id"] = v.keyID
		}
		n.audit(ev)
		if v.kind != "" {
			n.log.Warn("envelope not deliverable", "msg_id", e.MsgID, "peer", peerID, "reason", v.reason, "kind", v.kind)
		} else {
			n.log.Warn("envelope not deliverable", "msg_id", e.MsgID, "peer", peerID, "reason", v.reason, "key_id", v.keyID)
		}
		return rec.Answer
	}
	plain := v.plain

	// Everything that can fail for a reason of the envelope is done before the
	// commit, so the commit is the only step left.
	rc, err := n.makeReceiptFor(rec, envelope.StageAccepted, "", "")
	if err != nil {
		if path == pathHub {
			return n.retryAnswer(e.MsgID, peerID, err.Error())
		}
		return store.Answer{MsgID: e.MsgID, Status: store.AnswerRejected, Reason: "internal: " + err.Error()}
	}
	blobsMissing := 0
	for _, ref := range e.PayloadRefs {
		if !blob.Has(n.dataDir, ref.Hash) {
			blobsMissing++
		}
	}

	// One commit. The row, its idempotency claim and the state that makes it
	// runnable are one file and one atomic write (store.InboxTx.Put writes the
	// claim inside the row), so there is no window in which an agent can take
	// a task whose claim is missing, and a restart loads either both or
	// neither. Nothing is exposed and nothing is acknowledged until this
	// returns nil.
	//
	// A row an earlier attempt left unacknowledged (its write was not proven
	// durable) is not rebuilt from the envelope: it is kept as it is - an
	// agent may already hold it - and only its answer and receipt are
	// refreshed, so the retry costs no work and cannot duplicate any.
	var dupOf *store.IdemRecord
	err = n.st.WithInbox(func(tx *store.InboxTx) error {
		if prev != nil {
			prev.AttemptsSeen++
			prev.LastSeen = ids.Now()
			prev.Answer = store.Answer{MsgID: e.MsgID, Status: store.AnswerAccepted, Receipt: rc}
			if err := tx.Put(prev); err != nil {
				if errors.Is(err, store.ErrNotDurable) {
					tx.SetAnswer(prev.From, prev.MsgID, store.Answer{MsgID: e.MsgID, Status: store.AnswerRetry,
						Reason: "commit not proven durable"})
				}
				return err
			}
			rec = prev
			return nil
		}
		if e.IdempotencyKey != "" {
			// A claim whose row never landed (older two-file form) is an
			// orphan and claims nothing.
			if ir, ok := tx.Idem(peerID, e.IdempotencyKey); ok && ir.MsgID != e.MsgID && !tx.IdemOrphan(ir, now) {
				// A retained claim can outlive its row after purge.
				if owner, present := tx.Get(peerID, ir.MsgID); present && ordinaryIn(owner) || !present && ir.Retained {
					dupOf = ir
				}
			}
		}
		fillAccepted(rec, e, plain, dupOf, blobsMissing, rc)
		if dupOf != nil {
			outcome, detail := dupOf.Outcome, dupOf.Detail
			if outcome == "" {
				outcome, detail = "in_progress", "see msg_id "+dupOf.MsgID
			}
			rec.Outcome, rec.OutcomeDetail = outcome, detail
			rec.PendingOutcome, err = n.makeReceiptFor(rec, envelope.StageOutcome, outcome,
				"duplicate idempotency_key, original msg_id "+dupOf.MsgID+": "+detail)
			if err != nil {
				return err
			}
		}
		if e.IdempotencyKey != "" && dupOf == nil {
			// The claim travels with the row: one record, one write.
			rec.Claim = &store.Claim{Key: e.IdempotencyKey, At: now, Deadline: rec.Deadline}
		}
		if err := tx.Put(rec); err != nil {
			if errors.Is(err, store.ErrNotDurable) {
				// The file is in place and a restart would load it, but the
				// commit is not proven durable: it is not acknowledged. The row
				// stays in the store, with its claim, so a retry under either
				// message ID finds it instead of making a second task; the
				// answer it carries says so.
				tx.SetAnswer(rec.From, rec.MsgID, store.Answer{MsgID: e.MsgID, Status: store.AnswerRetry,
					Reason: "commit not proven durable"})
			}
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
	// After the commit, never before: a long poll woken ahead of it reads the
	// store it was already reading and goes back to sleep.
	n.inboxWake.notify()
	n.audit(map[string]any{"side": "receiver", "event": "accepted", "msg_id": e.MsgID, "peer": peerID,
		"kind": e.Kind, "path": path, "attempt": w.Attempt, "state": rec.State, "durability": n.st.Durability()})
	n.log.Info("envelope accepted", "msg_id", e.MsgID, "peer", peerID, "kind", string(e.Kind), "path", path,
		"state", string(rec.State), "blobs", len(rec.BlobRefs))
	if rec.State == envelope.RxAccepted && len(rec.BlobRefs) > 0 {
		n.wakeBlobs()
	}
	if len(rec.PendingOutcome) > 0 {
		if queued := n.flushOwed(rec); path == pathHub && !queued {
			return n.retryAnswer(e.MsgID, peerID, "duplicate outcome not queued")
		}
	}
	if rec.Answer.Status == store.AnswerAccepted {
		*fresh = rowReception(rec)
	}
	return rec.Answer
}

// rowReception uses the inbox time, falling back to now for a malformed time.
func rowReception(r *store.InRecord) peerview.Reception {
	at, err := ids.Parse(r.FirstSeen)
	if err != nil {
		at = time.Now()
	}
	return peerview.Reception{At: at, Pulled: r.Path == pathPull}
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

// validateReceipt checks the wire timestamp, stage and outcome before use.
// Duplicate idempotency keys can report work still in progress, and expiry
// can carry the receiver's "unprocessed" outcome.
func validateReceipt(rc *envelope.Receipt) error {
	if rc.For == "" {
		return errors.New("missing receipt message id")
	}
	if at, err := time.Parse(ids.TimeFormat, rc.At); err != nil || ids.Format(at) != rc.At {
		return errors.New("invalid receipt timestamp")
	}
	switch rc.Stage {
	case envelope.StageAccepted, envelope.StageProcessed, envelope.StageRejected, envelope.StageUndeliverable:
		if rc.Outcome == "" {
			return nil
		}
	case envelope.StageExpired:
		if rc.Outcome == "" || rc.Outcome == "unprocessed" {
			return nil
		}
	case envelope.StageOutcome:
		switch rc.Outcome {
		case "done", "failed", "rejected", "in_progress":
			return nil
		}
	default:
		return errors.New("unknown receipt stage")
	}
	return errors.New("outcome does not match receipt stage")
}

// verifyAnswerReceipt binds a terminal sync answer to the signed evidence.
// Only accepted, rejected and undeliverable answers have matching stages.
func (n *Node) verifyAnswerReceipt(peerID string, a store.Answer) (*envelope.Receipt, error) {
	if len(a.Receipt) == 0 {
		return nil, errors.New("missing receipt")
	}
	pub, err := n.signKey(peerID)
	if err != nil {
		return nil, err
	}
	return n.verifyAnswerWithKey(peerID, a, pub)
}

func (n *Node) verifyAnswerWithKey(peerID string, a store.Answer, pub ed25519.PublicKey) (*envelope.Receipt, error) {
	// A cached answer can predate a local encryption key rotation.
	header, err := envelope.Parse(a.Receipt)
	if err != nil || header.Payload == nil {
		return nil, errors.New("malformed receipt envelope")
	}
	if envelope.IsProtectedKind(header.Kind) {
		return nil, envelope.ErrProtectedNotEnabled
	}
	key, _, ok := n.encryptionKey(header.Payload.RcptKey)
	if !ok {
		return nil, errors.New("receipt decryption key unavailable")
	}
	e, rc, err := envelope.VerifyReceipt(a.Receipt, pub, peerID, n.cfg.NodeID, key)
	if err != nil {
		return nil, err
	}
	if e.V != envelope.Version || e.KeyID != identity.Fingerprint(pub) {
		return nil, errors.New("receipt version or signing key id mismatch")
	}
	if rc.For != a.MsgID {
		return nil, errors.New("receipt message id mismatch")
	}
	if rc.Stage != a.Status {
		return nil, errors.New("receipt stage does not match answer")
	}
	return rc, validateReceipt(rc)
}

func (n *Node) invalidReceipt(peerID, msgID, why string) store.Answer {
	n.log.Warn("invalid receipt", "msg_id", msgID, "peer", peerID, "reason", why)
	n.audit(map[string]any{"side": "sender", "event": "invalid_receipt", "msg_id": msgID, "peer": peerID, "reason": why})
	return store.Answer{MsgID: msgID, Status: store.AnswerRetry, Reason: "invalid receipt: " + why}
}

// applyAnswer records the receiver's answer for one of our envelopes.
// An error means a verified receipt took effect but remains unproven on
// disk after a retry. The exchange must surface that storage failure.
func (n *Node) applyAnswer(peerID string, a store.Answer) error {
	o, _ := n.st.GetOut(a.MsgID)
	return n.applyOrdinaryAnswer(o, peerID, a)
}

func (n *Node) applyOrdinaryAnswer(o *store.OutRecord, peerID string, a store.Answer) error {
	if o == nil || !ordinaryOut(o) || o.Peer != peerID {
		n.invalidReceipt(peerID, a.MsgID, "answer for unknown or withheld message or wrong peer")
		return nil
	}
	// Ordinary mail needs the signed stage corresponding to the answer.
	// Receipt envelopes themselves get only the authenticated sync answer.
	terminal := a.Status == store.AnswerAccepted || a.Status == store.AnswerRejected || a.Status == store.AnswerUndeliverable
	if terminal && !o.IsReceipt {
		rc, err := n.verifyAnswerReceipt(peerID, a)
		if err == nil {
			err = n.applyReceipt(peerID, rc, a.Receipt)
			if errors.Is(err, store.ErrNotDurable) {
				// The state already advanced. Retry the idempotent write, never
				// requeue the message or discard the signed evidence.
				if retryErr := n.applyReceipt(peerID, rc, a.Receipt); retryErr != nil {
					n.audit(map[string]any{"side": "sender", "event": "receipt_not_durable", "msg_id": a.MsgID, "peer": peerID, "stage": rc.Stage})
					return fmt.Errorf("receipt for %s: %w", a.MsgID, errors.Join(err, retryErr))
				}
				return nil
			}
			if err == nil {
				return nil
			}
			a = store.Answer{MsgID: a.MsgID, Status: store.AnswerRetry, Reason: "receipt not stored: " + err.Error()}
		} else {
			a = n.invalidReceipt(peerID, a.MsgID, err.Error())
		}
	} else if len(a.Receipt) != 0 {
		a = n.invalidReceipt(peerID, a.MsgID, "unexpected receipt on sync answer")
	}

	n.outboxWritten(a.MsgID, "answer", n.st.UpdateOut(a.MsgID, func(r *store.OutRecord) error {
		if !ordinaryOut(r) {
			return errOutMoved
		}
		if r.MsgID != a.MsgID || r.Peer != peerID || r.IsReceipt != o.IsReceipt {
			return errReceiptNotApplicable
		}
		switch a.Status {
		case store.AnswerAccepted:
			if r.State.Undelivered() {
				r.Reason = "" // clears an earlier retry reason
				r.AcceptedAt = ids.Now()
				r.SetState(envelope.Accepted, "accepted by "+peerID)
			}
		case store.AnswerRejected:
			if !r.State.Final() {
				r.Reason = a.Reason
				r.SetState(envelope.Rejected, "rejected by "+peerID+": "+a.Reason)
			}
		case store.AnswerUndeliverable:
			// Final: the receiver cannot open the ciphertext, so offering it
			// again would be noise. The reason names the key that is gone.
			if !r.State.Final() {
				r.Reason = a.Reason
				r.SetState(envelope.FailedUndelivered, "undeliverable at "+peerID+": "+a.Reason)
			}
		default:
			// "retry", and any status this version does not know, is never
			// final: the envelope stays open and is offered again after a
			// backoff, until its deadline.
			if r.State.Undelivered() {
				r.RetryCount++
				r.NextAttempt = n.nextRetryAt(r.RetryCount-1, time.Now(), r.Deadline)
				r.Reason = a.Reason
				r.SetState(n.initialState(r.Peer), fmt.Sprintf("%s asked to retry (%s); next attempt %s",
					peerID, a.Reason, ids.Format(r.NextAttempt)))
			}
		}
		return nil
	}))
	return nil
}

// nextRetryAt is when to offer an envelope again after its failures-th retry
// answer (counting from 0): now plus exchange.Backoff, which is random up to
// 2 s x 2^n and at most 300 s (SPEC 3). It never lies beyond one second
// before the deadline, so the message keeps being tried until its deadline
// and the sweeper, not this function, ends it there.
func nextRetryAt(failures int, now, deadline time.Time) time.Time {
	return nextRetryAtWithCap(failures, now, deadline, exchange.BackoffCapSec)
}

func (n *Node) nextRetryAt(failures int, now, deadline time.Time) time.Time {
	return nextRetryAtWithCap(failures, now, deadline, int(n.backoffCap()/time.Second))
}

func nextRetryAtWithCap(failures int, now, deadline time.Time, capSec int) time.Time {
	next := now.Add(exchange.BackoffWithCap(failures, capSec))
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
	n.audit(map[string]any{"side": "receiver", "event": "retry_requested", "msg_id": msgID, "peer": peerID, "reason": why})
	return store.Answer{MsgID: msgID, Status: store.AnswerRetry, Reason: "receiver_store_error"}
}

var errReceiptNotApplicable = errors.New("receipt does not match outbox row")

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
// adds no stage and moves no timestamp. It returns an error when the effect
// could not be stored durably, in which case the caller must not acknowledge
// the receipt; a redelivery then applies it again, which rewrites the row and
// so gives the effect another chance to become durable. Unknown messages
// and mismatched peers must not receive an acknowledgement either.
func (n *Node) applyReceipt(peerID string, rc *envelope.Receipt, raw []byte) error {
	err := n.st.UpdateOut(rc.For, func(r *store.OutRecord) error {
		if !ordinaryOut(r) || r.MsgID != rc.For || r.Peer != peerID || r.IsReceipt {
			return errReceiptNotApplicable
		}
		if hasReceipt(r, raw) {
			// Already recorded. A previous attempt may have written it without
			// proving durability (its directory sync failed); returning nil
			// here rewrites the same row, which is how the retry that follows
			// an unacknowledged receipt makes the effect durable.
			return nil
		}
		r.Receipts = append(r.Receipts, append(json.RawMessage(nil), raw...))
		r.ReceiptStages = append(r.ReceiptStages, rc.Stage)
		switch rc.Stage {
		case envelope.StageAccepted:
			if r.State.Undelivered() {
				r.Reason = ""
				r.AcceptedAt = rc.At
				r.SetState(envelope.Accepted, "accepted receipt")
			}
		case envelope.StageProcessed:
			r.ProcessedAt = rc.At
			if !r.State.Final() && r.State != envelope.Processed {
				r.SetState(envelope.Processed, "processed receipt")
			}
		case envelope.StageOutcome:
			if r.State.Final() {
				break
			}
			r.Outcome, r.OutcomeAt, r.OutcomeDetail = rc.Outcome, rc.At, rc.Detail
			switch rc.Outcome {
			case "done":
				r.SetState(envelope.Done, "outcome receipt: done")
			case "failed", "rejected":
				r.SetState(envelope.FailedOutcome, "outcome receipt: "+rc.Outcome)
			case "in_progress":
				// Informational only. ACCEPTED requires its own receipt.
			}
		case envelope.StageRejected:
			if !r.State.Final() {
				r.Reason = rc.Detail
				r.SetState(envelope.Rejected, "rejected receipt: "+rc.Detail)
			}
		case envelope.StageUndeliverable:
			if !r.State.Final() {
				r.Reason = rc.Detail
				r.SetState(envelope.FailedUndelivered, "undeliverable receipt: "+rc.Detail)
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
	case errors.Is(err, store.ErrNotDurable):
		// The effect is in place on disk and in memory, but the write that
		// put it there is not proven durable. It is not acknowledged: a
		// receipt that exists only until the next crash is a silent loss, and
		// the dedupe row the caller writes next would swallow the redelivery
		// that could repair it.
		n.log.Warn("receipt written, but not proven durable; not acknowledged", "for", rc.For, "peer", peerID,
			"stage", rc.Stage, "err", err.Error())
		return err
	case errors.Is(err, errReceiptNotApplicable), errors.Is(err, store.ErrNotFound):
		n.log.Warn("receipt not applied", "for", rc.For, "peer", peerID, "stage", rc.Stage, "err", err.Error())
		return err
	default:
		n.log.Error("receipt not stored", "for", rc.For, "peer", peerID, "stage", rc.Stage, "err", err.Error())
		return err
	}
}

// envOpts are the optional envelope header fields.
type envOpts struct {
	FromAgent, ToAgent, CorrelationID, InReplyTo, IdempotencyKey string
	Delegation                                                   string
	Deadline                                                     time.Time
	Refs                                                         []envelope.BlobRef
	// RosterSeq pins the envelope roster sequence when nonzero; protected
	// receipts keep using the installed policy's pinned roster sequence.
	RosterSeq uint64
}

// makeEnvelope builds, encrypts and signs an envelope to a roster peer.
func (n *Node) makeEnvelope(to string, kind envelope.Kind, plain []byte, contentType string, o envOpts) (*envelope.Envelope, json.RawMessage, error) {
	if envelope.IsProtectedKind(kind) {
		return nil, nil, envelope.ErrProtectedNotEnabled
	}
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
	rosterSeq := n.rs.Seq()
	if o.RosterSeq != 0 {
		rosterSeq = o.RosterSeq
	}
	e := &envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: n.cfg.NodeID, FromAgent: o.FromAgent,
		To: to, ToAgent: o.ToAgent, Kind: kind, CorrelationID: o.CorrelationID, InReplyTo: o.InReplyTo,
		IdempotencyKey: o.IdempotencyKey, Delegation: o.Delegation, CreatedAt: ids.Now(), Deadline: ids.Format(o.Deadline),
		RosterSeq: rosterSeq, Payload: p, PayloadHash: envelope.PayloadHash(plain), PayloadRefs: o.Refs}
	// The agent the envelope names signs it with its own key when this host
	// holds one (batch nineteen, part B). The host key still signs for an agent
	// with no key, unless require_agent_keys says it may not.
	pub, keyID, err := n.signerFor(o.FromAgent)
	if err != nil {
		return nil, nil, err
	}
	e.KeyID = keyID
	raw, err := envelope.Sign(e, pub)
	return e, raw, err
}

// makeReceipt returns a signed receipt envelope for one of peerID's messages.
func (n *Node) makeReceipt(peerID, forID, stage, outcome, detail string) (json.RawMessage, error) {
	return n.makeReceiptFor(&store.InRecord{From: peerID, MsgID: forID}, stage, outcome, detail)
}

func (n *Node) makeReceiptFor(r *store.InRecord, stage, outcome, detail string) (json.RawMessage, error) {
	rc := envelope.Receipt{For: r.MsgID, Stage: stage, Outcome: outcome, Detail: detail, At: ids.Now()}
	plain, _ := json.Marshal(rc)
	// A sender using the hub may be offline for the original delivery
	// window. Keep the usual 24 hours for short deadlines and direct mail.
	deadline := wallClock(time.Now().Add(24 * time.Hour))
	if r.Path == pathHub && r.Deadline.After(deadline) {
		deadline = r.Deadline
	}
	var rosterSeq uint64
	if envelope.IsProtectedKind(r.Kind) && n.delegationPolicy != nil && n.delegationPolicy.RosterSeq > 0 {
		rosterSeq = uint64(n.delegationPolicy.RosterSeq)
	}
	_, raw, err := n.makeEnvelope(r.From, envelope.KindReceipt, plain, "application/json",
		envOpts{InReplyTo: r.MsgID, CorrelationID: stage, Deadline: deadline, RosterSeq: rosterSeq})
	return raw, err
}

func (n *Node) storedReceipt(peerID, forID string, raw json.RawMessage) *envelope.Envelope {
	if e := envelope.ParseOrdinaryStored(raw, envelope.KindReceipt); e != nil {
		_, ok := n.checkEnvelopeSignature(e, raw)
		if ok && e.From == n.cfg.NodeID && e.To == peerID && e.InReplyTo == forID {
			return e
		}
	}
	n.warnReceiptWithheld(peerID, forID)
	return nil
}

// warnReceiptWithheld reports an unusable stored receipt once per process.
// Legacy receipts that are no longer sendable stay on disk as terminal rows;
// outbox scans must not re-log every one of them on every sync tick.
func (n *Node) warnReceiptWithheld(peerID, forID string) {
	if n.log == nil {
		return
	}
	key := peerID + "\x00" + forID
	n.receiptWarnMu.Lock()
	if n.receiptWarnSeen == nil {
		n.receiptWarnSeen = make(map[string]struct{})
	}
	_, seen := n.receiptWarnSeen[key]
	if !seen {
		n.receiptWarnSeen[key] = struct{}{}
	}
	n.receiptWarnMu.Unlock()
	if !seen {
		n.log.Warn("receipt withheld", "for", forID, "reason", "invalid stored receipt")
	}
}

func (n *Node) queueReceiptDurable(peerID, forID, stage string, raw json.RawMessage) bool {
	e := n.storedReceipt(peerID, forID, raw)
	if e == nil || e.CorrelationID != stage {
		return false
	}
	dl, _ := ids.Parse(e.Deadline)
	o := &store.OutRecord{MsgID: e.MsgID, Peer: peerID, Kind: envelope.KindReceipt, IsReceipt: true, ReceiptFor: forID, CorrelationID: stage,
		PayloadHash: e.PayloadHash, ContentType: e.Payload.ContentType, ContentTypeKnown: true,
		CreatedAt: e.CreatedAt, Deadline: wallClock(dl), Envelope: raw}
	o.SetState(n.initialState(peerID), "receipt")
	// Insert and, when the id is already stored, the read-back and directory
	// sync are one store operation. There is no gap in which the row can
	// change between the duplicate check and the durability proof.
	err := n.st.PutOutDurable(o)
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			n.log.Warn("receipt duplicate is not acknowledged", "msg_id", e.MsgID, "err", err.Error())
		}
		return false
	}
	n.wakePeer(peerID)
	return true
}

// commitReceipt answers one local transition and the receipt it owes the sender
// as one durable write: the inbox row is updated and the signed receipt bytes
// are stored in it, so a crash after the state change cannot leave the sender
// with no receipt. flushReceipts then turns the recorded receipt into an outbox
// row; if that is interrupted the next flush, including the one at start-up,
// finishes the job.
//
// check (when selecting by ID alone) and fn run under one inbox lock.
// Either can refuse the transition before any receipt is recorded.
func (n *Node) commitReceipt(peerID, forID, stage, outcome, detail string, check func(*store.InboxTx) error, fn func(*store.InRecord) error) error {
	if err := n.st.WithInbox(func(tx *store.InboxTx) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		return tx.Update(peerID, forID, func(r *store.InRecord) error {
			if !ordinaryIn(r) {
				return envelope.ErrProtectedNotEnabled
			}
			if err := fn(r); err != nil {
				return err
			}
			raw, err := n.makeReceiptFor(r, stage, outcome, detail)
			if err != nil {
				if r.Path == pathHub {
					return err
				}
				// Preserve direct operation when a sender has left the roster.
				n.log.Error("receipt cannot be built for a local transition", "for", forID, "peer", peerID,
					"stage", stage, "err", err.Error())
				return nil
			}
			if stage == envelope.StageOutcome {
				r.PendingOutcome = raw
			} else {
				r.PendingReceipt = raw
			}
			return nil
		})
	}); err != nil {
		return err
	}
	n.flushReceipts()
	return nil
}

// flushReceipts promotes every receipt an inbox row records as owed into the
// outbox, then clears the record. Both steps are idempotent, so a crash between
// them costs at most a repeated promotion that finds its row already there.
func (n *Node) flushReceipts() {
	n.repairLegacyReceipts()
	for _, r := range n.st.ListIn(func(r *store.InRecord) bool {
		return ordinaryIn(r) && (len(r.PendingReceipt) > 0 || len(r.PendingOutcome) > 0)
	}) {
		n.flushOwed(r)
	}
}

// flushOwed reports whether all stages on this snapshot are durably queued.
// Each stage can succeed independently. Clear only the bytes we confirmed.
func (n *Node) flushOwed(r *store.InRecord) bool {
	if !ordinaryIn(r) {
		return false
	}
	snapshot := *r
	r = &snapshot
	receipt := n.promotePending(r, false)
	outcome := n.promotePending(r, true)
	allQueued := (receipt || len(r.PendingReceipt) == 0) && (outcome || len(r.PendingOutcome) == 0)
	if !receipt && !outcome {
		return allQueued
	}
	_ = n.st.UpdateIn(r.From, r.MsgID, func(x *store.InRecord) error {
		if !ordinaryIn(x) {
			return envelope.ErrProtectedNotEnabled
		}
		if receipt && bytes.Equal(x.PendingReceipt, r.PendingReceipt) {
			x.PendingReceipt = nil
		}
		if outcome && bytes.Equal(x.PendingOutcome, r.PendingOutcome) {
			x.PendingOutcome = nil
		}
		return nil
	})
	return allQueued
}
