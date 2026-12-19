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
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

const hubPassLimit = 16

func (n *Node) relayOn() bool {
	return n != nil && n.cfg != nil && n.cfg.Relay.Enabled && n.cfg.Relay.Hub != ""
}

func (n *Node) isHub() bool {
	return n.relayOn() && n.hub != nil && n.cfg.Relay.Hub == n.cfg.NodeID
}

func (n *Node) handleHubDeposit(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	var req struct {
		EnvelopeB64 string          `json:"envelope_b64"`
		Envelope    json.RawMessage `json:"envelope"`
	}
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
	meta, err := hub.Inspect(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if meta.From != peerID {
		http.Error(w, "the envelope sender does not match the authenticated peer", http.StatusForbidden)
		return
	}
	if _, ok := n.rosterNode(meta.To); !ok || meta.To == peerID {
		http.Error(w, "the envelope recipient is not another roster node", http.StatusBadRequest)
		return
	}
	// The hub holds the roster, so it checks the signature before the bytes
	// occupy a mailbox slot. An invalid signature is not stored, and it cannot
	// fill the recipient's cap until the deadline.
	e, perr := envelope.Parse(raw)
	if perr != nil {
		http.Error(w, "envelope is not a signed message", http.StatusBadRequest)
		return
	}
	if reason, ok := n.checkEnvelopeSignature(e, raw); !ok {
		n.log.Warn("hub deposit refused: signature check failed",
			"peer", peerID, "msg_id", meta.MsgID, "reason", reason)
		http.Error(w, "envelope signature check failed", http.StatusBadRequest)
		return
	}
	if err := n.hub.Put(raw, wallClock(time.Now())); err != nil {
		n.hubPutError(w, err)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, map[string]any{"stored": meta.MsgID})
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

func (n *Node) handleHubFetch(w http.ResponseWriter, r *http.Request, peerID string, _ []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	envs, err := n.hub.List(peerID, wallClock(time.Now()))
	if err != nil {
		http.Error(w, "the mailbox could not be read", http.StatusInternalServerError)
		return
	}
	encoded := make([]string, 0, len(envs))
	for _, env := range envs {
		encoded = append(encoded, base64.StdEncoding.EncodeToString(env))
	}
	n.writeSigned(w, r, peerID, f.Nonce, map[string]any{"envelopes_b64": encoded})
}

func (n *Node) handleHubAck(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	var req struct {
		Acks []hub.Ref `json:"acks"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Acks) == 0 {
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
	if n.isHub() {
		if removed, err := n.hub.Sweep(wallClock(time.Now())); err != nil {
			n.log.Warn("hub sweep failed", "err", err.Error())
		} else if removed > 0 {
			n.log.Info("hub dropped expired envelopes", "count", removed)
		}
	}
}

func (n *Node) hubDepositWaiting(ctx context.Context) {
	now := wallClock(time.Now())
	pending := n.st.ListOut(func(o *store.OutRecord) bool {
		if o.State != envelope.WaitingPath || !o.HubDeposited.IsZero() || len(o.Envelope) == 0 {
			return false
		}
		if !now.Before(wallClock(o.Deadline)) {
			return false
		}
		return o.HubNext.IsZero() || !now.Before(wallClock(o.HubNext))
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
		if err := n.depositOne(ctx, o.Envelope); err != nil {
			n.log.Warn("hub deposit failed; the message stays in this outbox",
				"msg_id", o.MsgID, "peer", o.Peer, "err", err.Error())
			next := wallClock(time.Now().Add(30 * time.Second))
			n.updateOutIf(o.MsgID, "hub deposit retry", func(r *store.OutRecord) error {
				if !r.HubDeposited.IsZero() {
					return errOutMoved
				}
				r.HubNext = next
				return nil
			})
			continue
		}
		n.updateOutIf(o.MsgID, "hub deposit", func(r *store.OutRecord) error {
			if !r.HubDeposited.IsZero() {
				return nil
			}
			r.HubDeposited = wallClock(time.Now())
			r.HubNext = time.Time{}
			return nil
		})
	}
}

func (n *Node) depositOne(ctx context.Context, raw json.RawMessage) error {
	meta, err := hub.Inspect(raw)
	if err != nil {
		return err
	}
	if meta.From != n.cfg.NodeID {
		return errors.New("refusing to deposit an envelope this node did not sign")
	}
	if n.isHub() {
		return n.hub.Put(raw, wallClock(time.Now()))
	}
	p, ok := n.peer(n.cfg.Relay.Hub)
	if !ok {
		return errors.New("the configured hub is not a roster peer")
	}
	body, err := json.Marshal(map[string]string{"envelope_b64": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		return err
	}
	_, err = n.call(ctx, p, http.MethodPost, "/v1/hub/deposit", body)
	return err
}

func (n *Node) hubPull(ctx context.Context) {
	var raws []json.RawMessage
	var ack func([]hub.Ref) error
	if n.isHub() {
		envs, err := n.hub.List(n.cfg.NodeID, wallClock(time.Now()))
		if err != nil {
			n.log.Warn("hub mailbox could not be listed", "err", err.Error())
			return
		}
		raws = envs
		ack = func(refs []hub.Ref) error { return n.hub.Ack(n.cfg.NodeID, refs) }
	} else {
		p, ok := n.peer(n.cfg.Relay.Hub)
		if !ok {
			n.log.Warn("relay is configured but the hub is not a roster peer", "hub", n.cfg.Relay.Hub)
			return
		}
		body, err := n.call(ctx, p, http.MethodPost, "/v1/hub/fetch", []byte(`{}`))
		if err != nil {
			n.log.Warn("hub fetch failed; direct delivery is unchanged", "hub", n.cfg.Relay.Hub, "err", err.Error())
			return
		}
		var resp struct {
			Envelopes []string `json:"envelopes_b64"`
		}
		if json.Unmarshal(body, &resp) != nil {
			n.log.Warn("hub fetch response was not a mailbox listing", "hub", n.cfg.Relay.Hub)
			return
		}
		for _, enc := range resp.Envelopes {
			raw, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				n.log.Warn("hub fetch entry was not base64", "hub", n.cfg.Relay.Hub)
				continue
			}
			raws = append(raws, raw)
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
	var acked []hub.Ref
	for _, raw := range raws {
		e, err := envelope.Parse(raw)
		if err != nil || e.To != n.cfg.NodeID || e.From == "" || e.MsgID == "" {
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
		ans := n.acceptInbound(e.From, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}, "hub")
		if ans.Status == store.AnswerRetry {
			continue
		}
		if len(ans.Receipt) > 0 && !n.queueReceiptDurable(e.From, e.MsgID, ans.Receipt) {
			n.log.Warn("hub pickup receipt was not queued; the envelope stays at the hub",
				"msg_id", e.MsgID, "from", e.From)
			continue
		}
		switch ans.Status {
		case store.AnswerAccepted, store.AnswerRejected, store.AnswerUndeliverable:
			acked = append(acked, hub.Ref{From: e.From, MsgID: e.MsgID})
		}
	}
	if len(acked) > 0 {
		if err := ack(acked); err != nil {
			n.log.Warn("hub ack failed; the envelopes can be fetched again", "err", err.Error())
		}
	}
}
