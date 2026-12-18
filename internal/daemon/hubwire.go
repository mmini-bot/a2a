package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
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
		Envelope json.RawMessage `json:"envelope"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Envelope) == 0 {
		http.Error(w, "envelope is required", http.StatusBadRequest)
		return
	}
	meta, err := hub.Inspect(req.Envelope)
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
	if err := n.hub.Put(req.Envelope, time.Now()); err != nil {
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
	envs, err := n.hub.List(peerID)
	if err != nil {
		http.Error(w, "the mailbox could not be read", http.StatusInternalServerError)
		return
	}
	if envs == nil {
		envs = []json.RawMessage{}
	}
	n.writeSigned(w, r, peerID, f.Nonce, map[string]any{"envelopes": envs})
}

func (n *Node) handleHubAck(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.isHub() {
		http.Error(w, "relay is not enabled on this node", http.StatusNotFound)
		return
	}
	var req struct {
		MsgIDs []string `json:"msg_ids"`
	}
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "msg_ids is required", http.StatusBadRequest)
		return
	}
	if err := n.hub.Ack(peerID, req.MsgIDs); err != nil {
		http.Error(w, "the mailbox could not be updated", http.StatusInternalServerError)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, map[string]any{"acked": len(req.MsgIDs)})
}

// hubExchange deposits waiting sealed envelopes and pulls this node's mailbox.
// It does nothing when relay is off. The hub stores the envelope bytes it is
// given; this method does not decrypt them.
func (n *Node) hubExchange(ctx context.Context) {
	if !n.relayOn() || n.st == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	n.hubDepositWaiting(ctx)
	n.hubPull(ctx)
	if n.isHub() {
		if removed, err := n.hub.Sweep(time.Now()); err != nil {
			n.log.Warn("hub sweep failed", "err", err.Error())
		} else if removed > 0 {
			n.log.Info("hub dropped expired envelopes", "count", removed)
		}
	}
}

func (n *Node) hubDepositWaiting(ctx context.Context) {
	now := time.Now()
	pending := n.st.ListOut(func(o *store.OutRecord) bool {
		return o.State == envelope.WaitingPath && o.HubDeposited.IsZero() && now.Before(o.Deadline) && len(o.Envelope) > 0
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
			continue
		}
		n.outboxWritten(o.MsgID, "hub deposit", n.st.UpdateOut(o.MsgID, func(r *store.OutRecord) error {
			if r.HubDeposited.IsZero() {
				r.HubDeposited = time.Now()
			}
			return nil
		}))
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
		return n.hub.Put(raw, time.Now())
	}
	p, ok := n.peer(n.cfg.Relay.Hub)
	if !ok {
		return errors.New("the configured hub is not a roster peer")
	}
	body, err := json.Marshal(map[string]json.RawMessage{"envelope": raw})
	if err != nil {
		return err
	}
	_, err = n.call(ctx, p, http.MethodPost, "/v1/hub/deposit", body)
	return err
}

func (n *Node) hubPull(ctx context.Context) {
	var raws []json.RawMessage
	var ack func([]string) error
	if n.isHub() {
		envs, err := n.hub.List(n.cfg.NodeID)
		if err != nil {
			n.log.Warn("hub mailbox could not be listed", "err", err.Error())
			return
		}
		raws = envs
		ack = func(ids []string) error { return n.hub.Ack(n.cfg.NodeID, ids) }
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
			Envelopes []json.RawMessage `json:"envelopes"`
		}
		if json.Unmarshal(body, &resp) != nil {
			n.log.Warn("hub fetch response was not a mailbox listing", "hub", n.cfg.Relay.Hub)
			return
		}
		raws = resp.Envelopes
		ack = func(ids []string) error {
			b, err := json.Marshal(map[string]any{"msg_ids": ids})
			if err != nil {
				return err
			}
			_, err = n.call(ctx, p, http.MethodPost, "/v1/hub/ack", b)
			return err
		}
	}
	var acked []string
	for _, raw := range raws {
		e, err := envelope.Parse(raw)
		if err != nil || e.To != n.cfg.NodeID || e.From == "" {
			continue
		}
		ans := n.acceptInbound(e.From, envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}, "hub")
		switch ans.Status {
		case store.AnswerAccepted, store.AnswerRejected, store.AnswerUndeliverable:
			acked = append(acked, e.MsgID)
		}
	}
	if len(acked) > 0 {
		if err := ack(acked); err != nil {
			n.log.Warn("hub ack failed; the envelopes can be fetched again", "err", err.Error())
		}
	}
}
