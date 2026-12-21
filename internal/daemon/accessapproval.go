package daemon

import (
	"encoding/json"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

// answerApproval is the escalating host's side of SPEC 8: a human at the approver
// node answered the question this host asked, and the host turns that into its own
// grant.
//
// It checks what the specification names, and nothing here is optional:
//
//   - the approver key: the envelope came from a roster node that pins one, and the
//     approval verifies under it. This is the only kind of message in the protocol
//     whose signature is not a node key, so it is also the only one where a node
//     cannot answer on its own behalf.
//   - the request it is about: the request id and scope hash have to match a request
//     this host actually stored. An approval for a request that was never made - or
//     for a wider scope than the one asked about - is refused.
//   - the window: a granting approval must have one, and it must be open now.
//
// A denial is honoured as a denial: it issues no grant, and the requester is told no
// rather than left waiting on a question that has already been answered.
func (n *Node) answerApproval(peerID string, e *envelope.Envelope, plain []byte) {
	var a access.ApprovalSigned
	if err := json.Unmarshal(plain, &a); err != nil {
		n.log.Error("approval stored but not decodable; ignoring",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}

	// The envelope's sender must be the node whose approver key signed this. Using
	// peerID rather than trusting anything in the document: the document names the
	// host that escalated, not who signed.
	node, ok := n.rosterNode(e.From)
	if !ok || node.ApproverKey == "" {
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_from_node_without_approver_key",
			"peer": peerID, "request_id": a.RequestID,
		})
		n.log.Warn("an approval arrived from a node that pins no approver key; ignored",
			"peer", peerID, "request_id", a.RequestID)
		return
	}
	pub, err := identity.ParseSignKey(node.ApproverKey)
	if err != nil {
		n.log.Error("the approver key on a roster node does not parse",
			"peer", peerID, "err", err.Error())
		return
	}
	if !a.Verify(pub) {
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_signature_bad",
			"peer": peerID, "request_id": a.RequestID, "approval_id": a.ApprovalID,
		})
		n.log.Warn("an approval did not verify under the approver key of the node that sent it",
			"peer", peerID, "request_id", a.RequestID)
		return
	}
	if a.Decision != "grant" && a.Decision != "refuse" {
		n.log.Warn("an approval carries a decision that is neither grant nor refuse",
			"request_id", a.RequestID, "decision", a.Decision)
		return
	}

	// The request this approval is about has to be one this host stored. Looking it
	// up by request id, then comparing the scope hash, is what stops an approval for
	// a narrower question being used to answer a wider one.
	req, found := n.findStoredRequest(a.RequestID)
	if !found {
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_for_unknown_request",
			"request_id": a.RequestID, "peer": peerID,
		})
		n.log.Warn("an approval names a request this host did not store; ignored",
			"request_id", a.RequestID, "peer", peerID)
		return
	}
	if a.ScopeHash != req.ScopeHash {
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_scope_mismatch",
			"request_id": a.RequestID, "approval_hash": a.ScopeHash, "request_hash": req.ScopeHash,
		})
		n.log.Warn("an approval's scope hash does not match the request it names; ignored",
			"request_id", a.RequestID)
		return
	}
	if a.Dataset != req.Dataset || a.RequestID != req.RequestID {
		n.log.Warn("an approval disagrees with the stored request about the dataset",
			"request_id", a.RequestID, "approval_dataset", a.Dataset, "request_dataset", req.Dataset)
		return
	}
	now := time.Now().UTC()
	if err := a.ValidWindow(now); err != nil {
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_window_bad",
			"request_id": a.RequestID, "err": err.Error(),
		})
		n.log.Warn("an approval's window is not usable now", "request_id", a.RequestID, "err", err.Error())
		return
	}

	if a.Decision == "refuse" {
		// A denial is an answer. The requester is told no instead of being left
		// waiting on a question that has already been answered.
		n.audit(map[string]any{
			"side": "escalated", "event": "approval_denied",
			"request_id": a.RequestID, "approver_node": peerID,
		})
		n.sendResult(a.Requester.Node, a.RequestID, "refused", nil, "the approver denied the request", nil)
		return
	}

	// A grant from an approval carries the window the approver gave it, not one this
	// host picks: the person chose how long.
	dec := access.Decision{
		RequestID: a.RequestID,
		Decision:  "grant",
		DecidedBy: n.cfg.NodeID,
		Dataset:   req.Dataset,
		ScopeHash: req.ScopeHash,
		Reason:    "approved by the approver at " + peerID,
		Grant: &access.Grant{
			GrantID:   ids.UUIDv7(),
			Holder:    n.cfg.NodeID,
			Requester: access.Principal{Node: req.RequesterNode, Agent: req.RequesterAgent},
			NotBefore: a.NotBefore,
			NotAfter:  a.NotAfter,
		},
	}
	if err := dec.Validate(); err != nil {
		n.log.Error("a decision built from an approval does not validate; not sending",
			"request_id", a.RequestID, "err", err.Error())
		return
	}
	n.recordIssuedGrant(req.Req, dec, req.RequesterNode, req.RequesterAgent)
	body, err := json.Marshal(dec)
	if err != nil {
		return
	}
	if err := n.enqueueNodeMessage(a.Requester.Node, envelope.KindAccessDecision, body); err != nil {
		n.log.Error("an approval's grant was not queued",
			"request_id", a.RequestID, "to", a.Requester.Node, "err", err.Error())
		return
	}
	n.audit(map[string]any{
		"side": "escalated", "event": "approval_granted", "request_id": a.RequestID,
		"approver_node": peerID, "grant_id": dec.Grant.GrantID,
	})
}

// storedRequest is the part of a stored access.request the approval check needs.
type storedRequest struct {
	Req            access.Request
	RequestID      string
	Dataset        string
	ScopeHash      string
	RequesterNode  string
	RequesterAgent string
}

// findStoredRequest looks for an access.request this host accepted, by request id.
func (n *Node) findStoredRequest(requestID string) (*storedRequest, bool) {
	for _, r := range n.st.ListIn(func(r *store.InRecord) bool { return ordinaryIn(r) && r.Kind == envelope.KindAccessRequest }) {
		var req access.Request
		if json.Unmarshal(r.Plaintext, &req) != nil {
			continue
		}
		if req.RequestID == requestID {
			return &storedRequest{
				Req: req, RequestID: req.RequestID, Dataset: req.Dataset, ScopeHash: req.ScopeHash,
				RequesterNode: r.From, RequesterAgent: r.FromAgent,
			}, true
		}
	}
	return nil, false
}
