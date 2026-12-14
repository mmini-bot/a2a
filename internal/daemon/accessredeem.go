package daemon

import (
	"encoding/json"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// answerRedeem spends a grant and answers with a result.
//
// A redemption is the one place in this protocol where a message changes durable
// state by design, so the order matters: every check runs before the ledger records
// anything, and the ledger's record is the single point that decides which of two
// concurrent redemptions wins. Nothing after that record can turn a refusal back into
// a success.
//
// **What this build does not do: deliver data.** The result says the authorisation was
// honoured and carries no payload. That is a real limit, not an oversight: the wire
// format allows inline data or payload_refs, and neither is designed yet - a ref needs
// a resolution mechanism and a lifetime, and inline data needs the 256 KiB boundary
// enforced at the sender. Issuing a result with `delivered: false` tells the requester
// the truth, which is better than a placeholder document that looks like data.
func (n *Node) answerRedeem(peerID string, e *envelope.Envelope, plain []byte) {
	var r access.Redeem
	if err := json.Unmarshal(plain, &r); err != nil {
		n.log.Error("redeem stored but not decodable; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}
	if err := r.Validate(); err != nil {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_invalid", "peer": peerID, "grant_id": r.GrantID,
		})
		return
	}

	// The redemption has to name the same node the envelope came from. A peer that
	// forwards somebody else's grant id is either confused or trying to spend a grant
	// it was not given.
	if r.RedeemedBy.Node != e.From {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_identity_mismatch",
			"envelope_from": e.From, "claims": r.RedeemedBy.Node, "grant_id": r.GrantID,
		})
		n.log.Warn("redeem names a different node than the envelope sender; refused",
			"grant_id", r.GrantID, "envelope_from", e.From, "claims", r.RedeemedBy.Node)
		n.sendResult(peerID, r.RequestID, "refused", nil, "the redemption did not come from the node it names")
		return
	}

	g, ok := n.st.IssuedGrantByID(r.GrantID)
	if !ok {
		// Either this node never issued it, or it issued it on a different host. Both
		// mean there is no authorisation to spend here.
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_unknown_grant", "grant_id": r.GrantID, "peer": peerID,
		})
		n.sendResult(peerID, r.RequestID, "refused", nil, "no such grant was issued here")
		return
	}
	// Only the node the grant names may spend it. Without this check a grant id leaked
	// to a third node would be a grant the third node could use.
	if g.Requester != e.From {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_wrong_requester",
			"grant_id": r.GrantID, "requester": g.Requester, "spender": e.From,
		})
		n.log.Warn("a grant was presented by a node other than the one it names; refused",
			"grant_id", r.GrantID, "grant_requester", g.Requester, "presented_by", e.From)
		n.sendResult(peerID, r.RequestID, "refused", nil, "the grant names a different requester")
		return
	}
	if !g.NotAfter.IsZero() && time.Now().UTC().After(g.NotAfter) {
		n.sendResult(peerID, r.RequestID, "expired", nil, "the grant has expired")
		return
	}

	// The ledger decides. O_EXCL means exactly one of two concurrent redemptions
	// creates the record; the other is told the grant is spent.
	err := n.st.RedeemGrant(store.Redemption{
		GrantID: r.GrantID, RequestID: r.RequestID,
		RedeemedBy: e.From, Agent: r.RedeemedBy.Agent, At: time.Now().UTC(),
	})
	if err != nil {
		if err == store.ErrAlreadyRedeemed {
			n.audit(map[string]any{
				"side": "holder", "event": "redeem_second_use", "grant_id": r.GrantID, "peer": peerID,
			})
			n.log.Warn("a grant was presented a second time; refused",
				"grant_id", r.GrantID, "peer", peerID)
			n.sendResult(peerID, r.RequestID, "refused", nil, "this grant has already been redeemed")
			return
		}
		// A ledger that could not record the redemption must not be followed by data:
		// handing data over for an unrecorded redemption is how a grant gets spent
		// twice after a crash.
		n.log.Error("redemption not recorded; refusing", "grant_id", r.GrantID, "err", err.Error())
		n.sendResult(peerID, r.RequestID, "refused", nil, "the redemption could not be recorded")
		return
	}

	n.audit(map[string]any{
		"side": "holder", "event": "grant_redeemed", "grant_id": r.GrantID,
		"request_id": r.RequestID, "requester": e.From, "dataset": g.Dataset,
	})
	n.sendResult(peerID, r.RequestID, "granted", &g, "")
}

// sendResult queues the last message in an exchange.
func (n *Node) sendResult(peerID, requestID, outcome string, g *store.IssuedGrant, detail string) {
	res := access.Result{
		RequestID: requestID,
		Outcome:   outcome,
		Detail:    detail,
		// Delivered is false in every case this build can produce: no data is
		// attached to a result yet. Saying so is the difference between "you are
		// authorised and nothing was sent" and a document that looks like data.
		Delivered: false,
	}
	if g != nil {
		res.Grant = &access.Grant{
			GrantID:   g.GrantID,
			Holder:    g.Holder,
			Requester: access.Principal{Node: g.Requester, Agent: g.Agent},
			NotBefore: ids.Format(g.NotBefore),
			NotAfter:  ids.Format(g.NotAfter),
		}
	}
	if err := res.Validate(); err != nil {
		n.log.Error("refusing to send a result that does not validate",
			"request_id", requestID, "outcome", outcome, "err", err.Error())
		return
	}
	plain, err := json.Marshal(res)
	if err != nil {
		return
	}
	if err := n.enqueueNodeMessage(peerID, envelope.KindAccessResult, plain); err != nil {
		n.log.Error("result not queued", "request_id", requestID, "peer", peerID, "err", err.Error())
	}
}
