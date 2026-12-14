package daemon

import (
	"encoding/json"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/policy"
)

// sendEscalation passes an escalated request to the human's approver node
// (SPEC 8). It is the only message this protocol sends that a person is expected to
// answer, and the only one that waits.
//
// A policy with no approver named escalates to nobody: the audit line already
// records the decision, and there is no host to ask. Sending it nowhere silently
// would leave a requester waiting on a question that was never put.
//
// The recommendation is the rule's own, and empty reads as refuse. An escalation
// that carries no opinion must not arrive looking like a request for approval.
func (n *Node) sendEscalation(peerID string, e *envelope.Envelope, req access.Request, ans policy.Answer, forwarded bool) {
	n.audit(map[string]any{
		"side": "escalating", "event": "access_escalated", "request_id": req.RequestID,
		"peer": peerID, "dataset": req.Dataset, "purpose": req.Purpose,
		"recommendation": ans.Recommendation, "why": ans.Why, "forwarded": forwarded,
	})
	if n.policy == nil || n.policy.Approver == "" {
		n.log.Warn("a request was escalated but this node has no approver configured; nobody will be asked",
			"request_id", req.RequestID, "peer", peerID, "dataset", req.Dataset)
		return
	}
	if n.policy.Approver == n.cfg.NodeID {
		// Escalating to oneself is not a question; the approver is a person at a
		// different machine, and a loop here would be a request nobody answers.
		n.log.Error("policy names this node as its own approver; not escalating",
			"request_id", req.RequestID)
		return
	}
	rec := ans.Recommendation
	if rec != "grant" && rec != "refuse" {
		rec = "refuse"
	}
	esc := access.Escalation{
		RequestID:      req.RequestID,
		EscalatedBy:    n.cfg.NodeID,
		Recommendation: rec,
		Reason:         ans.Capped,
		Request:        req,
	}
	if esc.Reason == "" {
		esc.Reason = ans.Why
	}
	plain, err := json.Marshal(esc)
	if err != nil {
		n.log.Error("escalation not encodable", "request_id", req.RequestID, "err", err.Error())
		return
	}
	if err := n.enqueueNodeMessage(n.policy.Approver, envelope.KindAccessEscalation, plain); err != nil {
		n.log.Error("escalation not queued", "request_id", req.RequestID,
			"approver", n.policy.Approver, "err", err.Error())
		return
	}
	n.log.Info("escalated a request to the approver",
		"request_id", req.RequestID, "approver", n.policy.Approver, "recommendation", rec)
}
