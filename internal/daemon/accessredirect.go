package daemon

import (
	"encoding/json"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/policy"
	"github.com/mmini-bot/a2a/internal/roster"
)

// keeperNode returns the roster's Keeper, if the roster names one.
func (n *Node) keeperNode() (roster.Node, bool) {
	r, _ := n.rs.Current()
	if r == nil {
		return roster.Node{}, false
	}
	for _, node := range r.Nodes {
		if node.Role == "keeper" && node.ID != n.cfg.NodeID {
			return node, true
		}
	}
	return roster.Node{}, false
}

// holdsDataset reports whether this node's policy claims the dataset. The policy file
// is the only place a node says what it holds: there is no dataset field in the
// roster, and inventing one would put a data inventory in the document every node
// publishes.
func (n *Node) holdsDataset(dataset string) bool {
	if n.policy == nil {
		return false
	}
	_, ok := n.policy.Datasets[dataset]
	return ok
}

// amKeeper reports whether this node is the roster's Keeper. Being named Keeper
// confers authority to answer a grant (SPEC 7); it does not make a dataset appear in
// this node's policy.
func (n *Node) amKeeper() bool {
	r, _ := n.rs.Current()
	if r == nil {
		return false
	}
	for _, node := range r.Nodes {
		if node.ID == n.cfg.NodeID {
			return node.Role == "keeper"
		}
	}
	return false
}

// redirectAccess forwards a request this node does not hold to the Keeper (SPEC 7,
// Case B). It carries the original request and its original signature verbatim, so
// the Keeper verifies the requester rather than the intermediary: a redirector that
// could re-sign would be able to speak as the requester, which is exactly the
// authority it does not have.
//
// Returns false when no redirect was queued, and the reason is always logged. The
// three ways that happens are all cases where forwarding would be worse than
// silence: there is no Keeper, this node IS the Keeper (so there is nobody to
// forward to and the request has reached the end of the chain), or the original
// signature cannot be recovered from the stored envelope.
func (n *Node) redirectAccess(peerID string, e *envelope.Envelope, req access.Request, raw []byte) bool {
	if n.amKeeper() {
		// This node is the last stop. A request for a dataset the Keeper's policy
		// does not mention is refused by the policy path, not forwarded in a circle.
		return false
	}
	keeper, ok := n.keeperNode()
	if !ok {
		n.audit(map[string]any{
			"side": "holder", "event": "access_no_keeper", "request_id": req.RequestID,
			"peer": peerID, "dataset": req.Dataset,
		})
		n.log.Warn("access request for a dataset this node does not hold, and the roster names no keeper to forward it to",
			"request_id", req.RequestID, "peer", peerID, "dataset", req.Dataset)
		return false
	}
	if len(raw) == 0 {
		// Without the original envelope there is nothing for the Keeper to verify the
		// signature over, so forwarding would launder an identity.
		n.log.Error("access request has no stored envelope to carry in a redirect",
			"request_id", req.RequestID, "peer", peerID)
		return false
	}
	red := access.Redirect{
		RequestID:       req.RequestID,
		RedirectedBy:    n.cfg.NodeID,
		RedirectReason:  "not_holder",
		Request:         req,
		RequestEnvelope: raw,
		RequestFrom:     e.From,
		RequestAgent:    e.FromAgent,
	}
	if err := red.Validate(); err != nil {
		n.log.Error("refusing to send a redirect that does not validate",
			"request_id", req.RequestID, "err", err.Error())
		return false
	}
	plain, err := json.Marshal(red)
	if err != nil {
		n.log.Error("redirect not encodable", "request_id", req.RequestID, "err", err.Error())
		return false
	}
	if err := n.enqueueNodeMessage(keeper.ID, envelope.KindAccessRedirect, plain); err != nil {
		n.log.Error("redirect not queued", "request_id", req.RequestID, "keeper", keeper.ID, "err", err.Error())
		return false
	}
	n.audit(map[string]any{
		"side": "forwarder", "event": "access_redirected", "request_id": req.RequestID,
		"from": peerID, "to": keeper.ID, "dataset": req.Dataset,
	})
	// A redirect is progress, not a failure: the requester is told so, and the
	// audit records who forwarded it to whom.
	n.log.Info("forwarded an access request to the keeper",
		"request_id", req.RequestID, "peer", peerID, "keeper", keeper.ID, "dataset", req.Dataset)
	return true
}

// redirectGrantsAndAnswer is redirectAccess plus the status message that tells the
// requester its request moved. A requester that hears nothing cannot tell "still
// being decided" from "sent to a node that dropped it".
func (n *Node) redirectAndTell(peerID string, e *envelope.Envelope, req access.Request, raw []byte) {
	if !n.redirectAccess(peerID, e, req, raw) {
		return
	}
	st := access.Status{
		RequestID: req.RequestID,
		State:     "REDIRECTED",
		At:        ids.Format(time.Now().UTC()),
		Detail:    "this node does not hold the dataset; the request was forwarded to the keeper",
	}
	if err := st.Validate(); err != nil {
		return
	}
	plain, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := n.enqueueNodeMessage(peerID, envelope.KindAccessStatus, plain); err != nil {
		n.log.Warn("redirect status not queued", "request_id", req.RequestID, "peer", peerID, "err", err.Error())
	}
}

// answerRedirect is the Keeper's side of Case B: a peer forwarded a request it does
// not hold, and this node decides it on the original requester's behalf.
//
// What it verifies, and what it cannot:
//
//   - The original envelope's signature is checked against the requester's roster key,
//     so the request really came from the node the redirect names. This is what stops
//     a forwarder from inventing a requester.
//   - The plaintext request cannot be checked against that envelope: the envelope was
//     sealed to the forwarder, and the Keeper has no key that opens it. So the Keeper
//     trusts the forwarder for the content and the signature for the provenance.
//     Case B therefore rests on forwarders being honest roster members - a compromised
//     peer can forward a request that is not the one it received. That is stated in
//     SPEC 7 and in the threat model rather than fixed here, because no amount of
//     checking available to a Keeper closes it: the data it would need is encrypted to
//     somebody else.
func (n *Node) answerRedirect(peerID string, e *envelope.Envelope, plain []byte) {
	var red access.Redirect
	if err := json.Unmarshal(plain, &red); err != nil {
		n.log.Error("redirect stored but not decodable; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}
	if err := red.Validate(); err != nil {
		n.log.Error("redirect stored but invalid; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}
	// The forwarder must be the node that sent this envelope. A redirect that names
	// one node as its author and arrives from another is either a bug or an attempt
	// to attribute a request to a third party.
	if red.RedirectedBy != e.From {
		n.audit(map[string]any{
			"side": "keeper", "event": "redirect_attribution_mismatch", "request_id": red.RequestID,
			"envelope_from": e.From, "claims_to_be": red.RedirectedBy,
		})
		n.log.Warn("redirect names a different forwarder than the envelope sender; dropped",
			"request_id", red.RequestID, "envelope_from", e.From, "claims", red.RedirectedBy)
		return
	}
	if !n.holdsDataset(red.Request.Dataset) {
		// The Keeper does not hold it either. Answering would be this node judging a
		// dataset it knows nothing about; forwarding would be a circle. Silence plus
		// an audit line is the honest outcome.
		n.audit(map[string]any{
			"side": "keeper", "event": "redirect_not_held", "request_id": red.RequestID,
			"forwarder": peerID, "dataset": red.Request.Dataset,
		})
		n.log.Warn("a redirected request reached the keeper for a dataset the keeper does not hold",
			"request_id", red.RequestID, "forwarder", peerID, "dataset", red.Request.Dataset)
		return
	}
	pub, err := n.signKey(red.RequestFrom)
	if err != nil {
		n.log.Warn("redirect names a requester not in the roster; dropped",
			"request_id", red.RequestID, "requester", red.RequestFrom)
		return
	}
	orig, err := envelope.VerifyRaw(red.RequestEnvelope, pub)
	if err != nil {
		n.audit(map[string]any{
			"side": "keeper", "event": "redirect_signature_bad", "request_id": red.RequestID,
			"requester": red.RequestFrom, "forwarder": peerID,
		})
		n.log.Warn("the envelope a redirect carried does not verify against the requester it names",
			"request_id", red.RequestID, "requester", red.RequestFrom, "err", err.Error())
		return
	}
	if orig.Kind != envelope.KindAccessRequest || orig.MsgID == "" {
		n.log.Warn("the envelope a redirect carried is not an access request",
			"request_id", red.RequestID, "kind", orig.Kind)
		return
	}
	req := red.Request
	if req.RequestID != red.RequestID {
		n.log.Warn("redirect's carried request names a different request id",
			"redirect_id", red.RequestID, "carried_id", req.RequestID)
		return
	}

	requester, ok := n.rosterNode(red.RequestFrom)
	if !ok {
		n.log.Warn("redirect's requester left the roster; dropped", "requester", red.RequestFrom)
		return
	}
	agent := ""
	if red.RequestAgent != "" {
		agent = red.RequestFrom + "/" + red.RequestAgent
	}
	ans := n.policy.Decide(policy.Ask{
		Dataset: req.Dataset, Purpose: req.Purpose, Role: requester.Role, Agent: agent, Request: req,
	})
	n.audit(map[string]any{
		"side": "keeper", "event": "access_decided", "request_id": req.RequestID,
		"requester": red.RequestFrom, "forwarded_by": peerID,
		"dataset": req.Dataset, "decision": string(ans.Decision), "why": ans.Why,
	})
	if ans.Decision == policy.Escalate {
		n.sendEscalation(peerID, e, req, ans, true)
		return
	}
	dec := access.Decision{
		RequestID: req.RequestID, Decision: string(ans.Decision), DecidedBy: n.cfg.NodeID,
		Dataset: req.Dataset, ScopeHash: req.ScopeHash, Reason: decisionReason(ans),
	}
	if ans.Decision == policy.Grant {
		now := time.Now().UTC()
		dec.Grant = &access.Grant{
			GrantID:   ids.UUIDv7(),
			Holder:    n.cfg.NodeID,
			Requester: access.Principal{Node: red.RequestFrom, Agent: red.RequestAgent},
			NotBefore: ids.Format(now),
			NotAfter:  ids.Format(now.Add(defaultGrantWindow)),
		}
	}
	if err := dec.Validate(); err != nil {
		n.log.Error("refusing to send a decision that does not validate",
			"request_id", req.RequestID, "err", err.Error())
		return
	}
	n.recordIssuedGrant(req, dec, red.RequestFrom, red.RequestAgent)
	out, err := json.Marshal(dec)
	if err != nil {
		return
	}
	// The answer goes to the requester, not the forwarder: the requester asked, and a
	// decision delivered to an intermediary is one the requester never receives.
	if err := n.enqueueNodeMessage(red.RequestFrom, envelope.KindAccessDecision, out); err != nil {
		n.log.Error("decision not queued", "request_id", req.RequestID, "requester", red.RequestFrom, "err", err.Error())
	}
}
