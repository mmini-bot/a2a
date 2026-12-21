package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/store"
)

const hubPassLimit = 16

func (n *Node) relayOn() bool {
	return n != nil && n.cfg != nil && n.cfg.Relay.Enabled && n.cfg.Relay.Hub != ""
}

// isHub reports whether this node serves the hub mailbox routes. A retired
// hub is still the hub: it refuses deposits and fetches explicitly instead
// of losing the routes, even though its mailbox is gone and never reopened.
func (n *Node) isHub() bool {
	return n.relayOn() && n.cfg.Relay.Hub == n.cfg.NodeID
}

type hubDepositRequest struct {
	EnvelopeB64 string          `json:"envelope_b64"`
	Envelope    json.RawMessage `json:"envelope,omitempty"`
	// Older senders strictly decode the signed reply and only know stored.
	ReportDurability bool `json:"report_durability,omitempty"`
	WantGeneration   bool `json:"want_generation,omitempty"`
}

type hubDepositReply struct {
	Stored            string `json:"stored"`
	Durability        string `json:"durability,omitempty"`
	MailboxGeneration string `json:"mailbox_generation,omitempty"`
}

func (n *Node) handleHubDeposit(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	if n.hubIsRetired() {
		http.Error(w, "the hub mailbox is retired", http.StatusNotFound)
		return
	}
	if n.hubDraining() {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "the hub mailbox is draining; new deposits are paused", http.StatusServiceUnavailable)
		return
	}
	var req hubDepositRequest
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "envelope is required", http.StatusBadRequest)
		return
	}
	raw := req.Envelope
	if req.EnvelopeB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.EnvelopeB64)
		if err != nil || len(decoded) == 0 {
			http.Error(w, "envelope_b64 is not valid base64", http.StatusBadRequest)
			return
		}
		raw = decoded
	}
	if len(raw) == 0 {
		http.Error(w, "envelope is required", http.StatusBadRequest)
		return
	}
	meta, err := n.validateHubDeposit(peerID, raw)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errHubSender) {
			code = http.StatusForbidden
		}
		http.Error(w, err.Error(), code)
		return
	}
	reply, err := n.storeHubEnvelope(meta, raw)
	if err != nil {
		n.hubPutError(w, err)
		return
	}
	if !req.ReportDurability {
		reply.Durability = ""
	}
	if !req.WantGeneration {
		reply.MailboxGeneration = ""
	}
	n.writeSigned(w, r, peerID, f.Nonce, reply)
}

func (n *Node) storeHubEnvelope(meta hub.Meta, raw json.RawMessage) (hubDepositReply, error) {
	grade, err := n.hub.PutWithDurability(raw, wallClock(time.Now()))
	if err != nil {
		return hubDepositReply{}, err
	}
	reply := hubDepositReply{Stored: meta.MsgID, Durability: grade.String(),
		MailboxGeneration: n.hub.Generation()}
	n.reportHubDurability(reply)
	return reply, nil
}

func (n *Node) reportHubDurability(reply hubDepositReply) {
	if reply.Durability != fsutil.DurabilityFull.String() {
		n.warn("hub storage uses journal-only durability; the mailbox journal covers deposits",
			"hub", n.cfg.Relay.Hub, "msg_id", reply.Stored, "durability", reply.Durability)
	}
}

var errHubSender = errors.New("the envelope sender does not match the authenticated peer")

// validateHubDeposit applies the same admission rules before submission and
// at the hub, including when the sender is itself the configured hub.
func (n *Node) validateHubDeposit(peerID string, raw json.RawMessage) (hub.Meta, error) {
	meta, err := hub.Inspect(raw)
	if err != nil {
		return hub.Meta{}, err
	}
	if meta.From != peerID {
		return hub.Meta{}, errHubSender
	}
	e, err := envelope.Parse(raw)
	if err != nil || e.V != envelope.Version {
		return hub.Meta{}, errors.New("envelope is not a supported signed message")
	}
	if envelope.IsProtectedKind(e.Kind) {
		return hub.Meta{}, envelope.ErrProtectedNotEnabled
	}
	if _, ok := n.rosterNode(meta.To); !ok || meta.To == peerID {
		return hub.Meta{}, errors.New("the envelope recipient is not another roster node")
	}
	// Stage 2 covers ordinary inline messages and their receipts. Leave
	// ciphertext and retained-key verification to the destination.
	if !envelope.ValidKind(e.Kind) || envelope.IsAccessKind(e.Kind) || e.Kind == envelope.KindFile || len(e.PayloadRefs) != 0 {
		return hub.Meta{}, errors.New("relay requires an ordinary inline message or receipt")
	}
	if p := e.Payload; p == nil || p.Enc != envelope.EncScheme || p.RcptKey == "" || p.Size < 0 || p.Size > envelope.MaxInlinePayload {
		return hub.Meta{}, hub.ErrBadEnvelope
	}
	if reason, ok := n.checkEnvelopeSignature(e, raw); !ok {
		n.log.Warn("hub deposit refused: signature check failed",
			"peer", peerID, "msg_id", meta.MsgID, "reason", reason)
		return hub.Meta{}, errors.New("envelope signature check failed")
	}
	return meta, nil
}

func (n *Node) hubPutError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hub.ErrFull):
		w.Header().Set("Retry-After", "60")
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, hub.ErrWindow), errors.Is(err, hub.ErrBadEnvelope), errors.Is(err, hub.ErrTooLarge):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, hub.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "the envelope could not be stored", http.StatusInternalServerError)
	}
}

// The legacy request is an empty object (or no body). Either pagination
// field opts in. No request may select a mailbox on behalf of another peer.
func parseHubFetch(body []byte) (limit int, cursor string, err error) {
	if len(body) == 0 {
		return 0, "", nil
	}
	bad := errors.New("expected a positive limit and optional mailbox cursor")
	if len(body) > 1024 {
		return 0, "", bad
	}
	v, err := jcs.Decode(body)
	fields, ok := v.(map[string]any)
	if err != nil || !ok {
		return 0, "", bad
	}
	if len(fields) == 0 {
		return 0, "", nil
	}
	limit = hub.MaxPageEntries
	for key, value := range fields {
		switch key {
		case "limit":
			num, ok := value.(json.Number)
			if !ok {
				return 0, "", bad
			}
			n, err := num.Int64()
			if err != nil || n <= 0 {
				return 0, "", bad
			}
			limit = int(min(n, hub.MaxPageEntries))
		case "cursor":
			cursor, ok = value.(string)
			if !ok {
				return 0, "", bad
			}
		default:
			return 0, "", bad
		}
	}
	return limit, cursor, nil
}

func (n *Node) handleHubFetch(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	if n.hubIsRetired() {
		http.Error(w, "the hub mailbox is retired", http.StatusNotFound)
		return
	}
	limit, cursor, err := parseHubFetch(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var page hub.Page
	now := wallClock(time.Now())
	if limit == 0 {
		page.Envelopes, err = n.hub.List(peerID, now)
	} else {
		page, err = n.hub.ListPage(peerID, now, limit, cursor)
	}
	switch {
	case errors.Is(err, hub.ErrCursorOwner):
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	case errors.Is(err, hub.ErrCursor):
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	case err != nil:
		http.Error(w, "the mailbox could not be read", http.StatusInternalServerError)
		return
	}
	encoded := make([]string, 0, len(page.Envelopes))
	for _, env := range page.Envelopes {
		if e, err := envelope.Parse(env); err != nil || e.Kind == "" || envelope.IsProtectedKind(e.Kind) {
			n.log.Warn("hub envelope withheld", "peer", peerID, "reason", envelope.ErrProtectedNotEnabled)
			continue
		}
		encoded = append(encoded, base64.StdEncoding.EncodeToString(env))
	}
	reply := map[string]any{"envelopes_b64": encoded}
	if limit != 0 {
		reply["next_cursor"] = page.NextCursor
	}
	if r.Header.Get("X-A2A-Want-Generation") == "1" {
		reply["mailbox_generation"] = n.hub.Generation()
	}
	n.writeSigned(w, r, peerID, f.Nonce, reply)
}

func (n *Node) handleHubAck(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	if n.hubIsRetired() {
		http.Error(w, "the hub mailbox is retired", http.StatusNotFound)
		return
	}
	var req struct {
		Acks []hub.Ref `json:"acks"`
	}
	if jcs.Unmarshal(body, &req) != nil || len(req.Acks) == 0 {
		http.Error(w, "acks must name each envelope's from and msg_id", http.StatusBadRequest)
		return
	}
	for _, ref := range req.Acks {
		if ref.From == "" || ref.MsgID == "" {
			http.Error(w, "each ack needs from and msg_id", http.StatusBadRequest)
			return
		}
	}
	// peerID is the authenticated recipient. Ack uses it as the mailbox owner,
	// so this node can delete only mail addressed to itself.
	if err := n.hub.Ack(peerID, req.Acks); err != nil {
		http.Error(w, "the mailbox could not be updated", http.StatusInternalServerError)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, map[string]any{"acked": len(req.Acks)})
}

// hubExchange deposits waiting sealed envelopes and pulls this node's mailbox.
// It does nothing when relay is off. The hub stores the envelope bytes it is
// given; this method does not decrypt them.
func (n *Node) hubExchange(ctx context.Context) {
	if !n.relayOn() || n.st == nil {
		return
	}
	// Deposit and pull have separate budgets so a slow deposit cannot consume
	// the time the pull needs.
	depCtx, depCancel := context.WithTimeout(ctx, 8*time.Second)
	n.hubDepositWaiting(depCtx)
	depCancel()
	pullCtx, pullCancel := context.WithTimeout(ctx, 8*time.Second)
	n.hubPull(pullCtx)
	pullCancel()
	if n.isHub() && !n.hubIsRetired() {
		if removed, err := n.hub.Sweep(wallClock(time.Now())); err != nil {
			n.log.Warn("hub sweep failed", "err", err.Error())
		} else if removed > 0 {
			n.log.Info("hub dropped expired envelopes", "count", removed)
		}
	}
}

func (n *Node) hubDepositWaiting(ctx context.Context) {
	if !n.relayOn() {
		return
	}
	now := wallClock(time.Now())
	pending := n.st.ListOut(func(o *store.OutRecord) bool {
		if !n.canSendStored(o) || o.RequirePath || !o.HubDeposited.IsZero() ||
			!now.Before(wallClock(o.Deadline)) || now.Before(wallClock(o.HubNext)) {
			return false
		}
		if o.State == envelope.Queued {
			// THEY_DIAL keeps mail queued for direct collection. A peer
			// without a listener may never call while we are online.
			peer, ok := n.rosterNode(o.Peer)
			return ok && len(peer.Listen) == 0
		}
		return o.State == envelope.WaitingPath
	})
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].HubNext.Equal(pending[j].HubNext) {
			return pending[i].MsgID < pending[j].MsgID
		}
		if pending[i].HubNext.IsZero() {
			return true
		}
		if pending[j].HubNext.IsZero() {
			return false
		}
		return pending[i].HubNext.Before(pending[j].HubNext)
	})
	if len(pending) > hubPassLimit {
		pending = pending[:hubPassLimit]
	}
	for _, o := range pending {
		if ctx.Err() != nil {
			return
		}
		// Sign emits compact JSON. The indented outbox file adds whitespace
		// to RawMessage on reload. Restore the sender's wire encoding on
		// every attempt, leaving the hub's byte comparison exact.
		raw, err := json.Marshal(o.Envelope)
		gen := ""
		if err == nil {
			gen, err = n.depositOneGen(ctx, raw)
		}
		if err != nil {
			n.log.Warn("hub deposit failed; the message stays in this outbox",
				"msg_id", o.MsgID, "peer", o.Peer, "err", err.Error())
			next := wallClock(time.Now().Add(hubRetryDelay(err)))
			if deadline := wallClock(o.Deadline); next.After(deadline) {
				next = deadline
			}
			n.updateOutIf(o.MsgID, "hub deposit retry", func(r *store.OutRecord) error {
				if !r.State.Undelivered() || !r.HubDeposited.IsZero() {
					return errOutMoved
				}
				r.HubNext = next
				return nil
			})
			continue
		}
		n.updateOutIf(o.MsgID, "hub deposit", func(r *store.OutRecord) error {
			if !r.State.Undelivered() || !r.HubDeposited.IsZero() {
				return errOutMoved
			}
			r.HubDeposited = wallClock(time.Now())
			r.HubNext = time.Time{}
			r.HubGeneration = gen
			return nil
		})
	}
}

// hubRetryDelay keeps the default 30 s retry unless the hub asked for a
// longer wait with a quota or busy answer. The caller caps it at the deadline.
func hubRetryDelay(err error) time.Duration {
	delay := 30 * time.Second
	var q *quotaRefusal
	if errors.As(err, &q) && q.after > delay {
		delay = q.after
	}
	var b *busyError
	if errors.As(err, &b) && b.after > delay {
		delay = b.after
	}
	return delay
}

func (n *Node) depositOne(ctx context.Context, raw json.RawMessage) error {
	_, err := n.depositOneGen(ctx, raw)
	return err
}

func (n *Node) depositOneGen(ctx context.Context, raw json.RawMessage) (string, error) {
	meta, err := n.validateHubDeposit(n.cfg.NodeID, raw)
	if err != nil {
		return "", err
	}
	if n.isHub() {
		if n.hubIsRetired() || n.hubDraining() {
			return "", &busyError{after: 60 * time.Second}
		}
		reply, err := n.storeHubEnvelope(meta, raw)
		if err != nil {
			return "", err
		}
		return reply.MailboxGeneration, nil
	}
	p, ok := n.peer(n.cfg.Relay.Hub)
	if !ok {
		return "", errors.New("the configured hub is not a roster peer")
	}
	body, err := json.Marshal(hubDepositRequest{EnvelopeB64: base64.StdEncoding.EncodeToString(raw),
		ReportDurability: true, WantGeneration: true})
	if err != nil {
		return "", err
	}
	reply, err := n.call(ctx, p, http.MethodPost, "/v1/hub/deposit", body)
	if err != nil {
		return "", err
	}
	var resp hubDepositReply
	if jcs.Unmarshal(reply, &resp) != nil || resp.Stored != meta.MsgID {
		return "", errors.New("hub did not confirm custody of the submitted message ID")
	}
	n.reportHubDurability(resp)
	return resp.MailboxGeneration, nil
}

func (n *Node) hubPull(ctx context.Context) {
	if n.isHub() && n.hubIsRetired() {
		return
	}
	var fetch func(string) (hub.Page, string, error)
	var ack func([]hub.Ref) error
	if n.isHub() {
		fetch = func(cursor string) (hub.Page, string, error) {
			page, err := n.hub.ListPage(n.cfg.NodeID, wallClock(time.Now()), hub.MaxPageEntries, cursor)
			gen := ""
			if err == nil {
				// The generation is read even for an empty page: an empty
				// mailbox after a replacement must still report the new
				// generation, or stale custody is never reconciled and the
				// mail is never re-deposited.
				gen = n.hub.Generation()
			}
			return page, gen, err
		}
		ack = func(refs []hub.Ref) error { return n.hub.Ack(n.cfg.NodeID, refs) }
	} else {
		p, ok := n.peer(n.cfg.Relay.Hub)
		if !ok {
			n.log.Warn("relay is configured but the hub is not a roster peer", "hub", n.cfg.Relay.Hub)
			return
		}
		fetch = func(cursor string) (hub.Page, string, error) {
			return n.fetchHubPage(ctx, p, cursor)
		}
		ack = func(refs []hub.Ref) error {
			b, err := json.Marshal(map[string]any{"acks": refs})
			if err != nil {
				return err
			}
			_, err = n.call(ctx, p, http.MethodPost, "/v1/hub/ack", b)
			return err
		}
	}

	// Even if a hub cycles cursors or receives continuous deposits, one
	// pass need never exceed a full mailbox of single-record pages.
	seen := make(map[string]bool)
	cursor := ""
	for len(seen) < hub.MaxEnvelopesPerRecipient && ctx.Err() == nil {
		seen[cursor] = true
		page, gen, err := fetch(cursor)
		if err != nil {
			n.log.Warn("hub fetch failed; direct delivery is unchanged", "hub", n.cfg.Relay.Hub, "err", err.Error())
			return
		}
		if gen != "" {
			n.reconcileHubGeneration(gen)
		}
		if refs := n.acceptHubPage(page.Envelopes); len(refs) > 0 {
			if err := ack(refs); err != nil {
				n.log.Warn("hub ack failed; the envelopes can be fetched again", "err", err.Error())
			}
		}
		cursor = page.NextCursor
		if cursor == "" || seen[cursor] {
			return
		}
	}
}

func (n *Node) fetchHubPage(ctx context.Context, p *peer, cursor string) (hub.Page, string, error) {
	req, err := json.Marshal(map[string]any{"limit": hub.MaxPageEntries, "cursor": cursor})
	if err != nil {
		return hub.Page{}, "", err
	}
	// The extra header is ignored by older hubs, which keep returning the
	// legacy reply without a generation. New hubs opt in with the field.
	body, err := n.callWithHeaders(ctx, p, http.MethodPost, "/v1/hub/fetch", req,
		map[string]string{"X-A2A-Want-Generation": "1"})
	if err != nil {
		return hub.Page{}, "", err
	}
	// Old hubs ignore the request fields and return one complete listing.
	// Decode each item independently so one bad value cannot hide the tail.
	var resp struct {
		Envelopes         []json.RawMessage `json:"envelopes_b64"`
		NextCursor        *string           `json:"next_cursor"`
		MailboxGeneration string            `json:"mailbox_generation"`
	}
	if json.Unmarshal(body, &resp) != nil {
		return hub.Page{}, "", errors.New("invalid hub mailbox listing")
	}
	var page hub.Page
	entries, budget := hub.MaxEnvelopesPerRecipient, hub.MaxBytesPerRecipient
	if resp.NextCursor != nil {
		page.NextCursor = *resp.NextCursor
		entries, budget = hub.MaxPageEntries, hub.MaxPageBytes
	}
	if len(resp.Envelopes) > entries || len(page.NextCursor) > hub.MaxCursorBytes {
		return hub.Page{}, "", errors.New("hub mailbox listing exceeds limits")
	}
	for _, entry := range resp.Envelopes {
		var enc string
		if json.Unmarshal(entry, &enc) != nil || len(enc) > base64.StdEncoding.EncodedLen(hub.MaxEnvelopeBytes) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(raw) > hub.MaxEnvelopeBytes {
			n.log.Warn("invalid hub fetch entry", "hub", p.id)
			continue
		}
		budget -= len(raw)
		if budget < 0 {
			return hub.Page{}, "", errors.New("hub mailbox listing exceeds byte limit")
		}
		page.Envelopes = append(page.Envelopes, raw)
	}
	return page, resp.MailboxGeneration, nil
}

// reconcileHubGeneration clears recorded custody whose hub mailbox generation
// no longer exists. The envelope itself stays in the outbox and becomes
// eligible for a fresh relay deposit; a duplicate deposit is idempotent.
func (n *Node) reconcileHubGeneration(gen string) {
	var cleared int
	rows := n.st.ListOut(func(o *store.OutRecord) bool {
		return ordinaryOut(o) && o.State.Undelivered() && !o.HubDeposited.IsZero() && o.HubGeneration != gen
	})
	for _, o := range rows {
		if n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if !ordinaryOut(r) || !r.State.Undelivered() || r.HubDeposited.IsZero() || r.HubGeneration == gen {
				return nil
			}
			r.HubDeposited, r.HubNext, r.HubGeneration = time.Time{}, time.Time{}, ""
			return nil
		}) == nil {
			cleared++
		}
	}
	if cleared > 0 {
		n.log.Warn("hub mailbox generation changed; clearing prior custody for re-deposit",
			"hub", n.cfg.Relay.Hub, "rows", cleared)
	}
}

func (n *Node) acceptHubPage(raws []json.RawMessage) []hub.Ref {
	var acked []hub.Ref
	for _, raw := range raws {
		e, err := envelope.Parse(raw)
		if err != nil || e.To != n.cfg.NodeID || e.From == "" || e.MsgID == "" {
			continue
		}
		if envelope.IsProtectedKind(e.Kind) {
			n.log.Warn("hub pickup refused", "msg_id", e.MsgID, "kind", e.Kind, "reason", envelope.ErrProtectedNotEnabled)
			continue
		}
		// The hub is not an authenticated sender. Verify the roster signature
		// before any inbox dedupe lookup, and do not persist a rejection for a
		// forged from/msg_id. A failed check is only logged. The stored copy
		// stays until its deadline, so acknowledging a bad signature cannot
		// delete a genuine envelope that reused the same message id.
		if reason, ok := n.checkEnvelopeSignature(e, raw); !ok {
			n.log.Warn("hub envelope failed its signature check and was left at the hub",
				"msg_id", e.MsgID, "from", e.From, "reason", reason)
			continue
		}
		ans := n.acceptInbound(e.From, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}, pathHub)
		if ans.Status == store.AnswerRetry {
			continue
		}
		// Only a receipt itself can be acknowledged without a signed answer.
		if ans.Status == store.AnswerRejected && ans.Reason == errLegacyAnswer.Error() && len(ans.Receipt) == 0 {
			n.log.Error("retiring unrecoverable legacy answer", "msg_id", e.MsgID, "peer", e.From)
			acked = append(acked, hub.Ref{From: e.From, MsgID: e.MsgID})
			continue
		}
		if e.Kind != envelope.KindReceipt && (len(ans.Receipt) == 0 || !n.queueReceiptDurable(e.From, e.MsgID, answerStage(ans.Status), ans.Receipt)) {
			n.log.Warn("hub pickup receipt was not queued; the envelope stays at the hub",
				"msg_id", e.MsgID, "from", e.From)
			continue
		}
		switch ans.Status {
		case store.AnswerAccepted, store.AnswerRejected, store.AnswerUndeliverable:
			acked = append(acked, hub.Ref{From: e.From, MsgID: e.MsgID})
		}
	}
	return acked
}
