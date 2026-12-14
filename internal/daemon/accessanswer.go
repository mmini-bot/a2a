package daemon

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/policy"
	"github.com/mmini-bot/a2a/internal/store"
)

// defaultGrantWindow is how long a grant this node issues stays valid when the
// policy does not cap it lower. It is deliberately short: a grant is a live
// authorisation, and one that outlives the conversation it belongs to is the wrong
// default.
const defaultGrantWindow = time.Hour

// answerAccessRequest decides one access.request and queues the decision.
//
// It runs after the row is committed, never before: the request is recorded whether
// or not this node has an opinion about it, and a failure to answer cannot turn an
// accepted message into a rejected one. The answer is best effort by design - the
// requester sees no decision and retries, which is a better outcome than a receipt
// that says "accepted" for a message this node then refuses to remember.
//
// Three things it does not do:
//
//   - It does not answer an escalate. A policy that escalates is asking a human;
//     queueing "escalate" as if it were an answer would close a request that is
//     still open.
//   - It does not answer when there is no policy. nil policy means this node has no
//     opinion, not that it approves.
//   - It does not answer twice for the same request: the decision's message id is
//     derived from the request, so a redelivery queues the same row and the store's
//     duplicate check absorbs it.
func (n *Node) answerAccessRequest(peerID string, e *envelope.Envelope, plain []byte, raw []byte) {
	// A person's approval and a requester's redemption do not need this node to have
	// a policy: one is somebody else's decision arriving, the other is spending a grant
	// it already issued. Only the kinds this node decides itself need a policy to
	// decide them with.
	switch e.Kind {
	case envelope.KindAccessApproval:
		n.answerApproval(peerID, e, plain)
		return
	case envelope.KindAccessRedeem:
		n.answerRedeem(peerID, e, plain)
		return
	case envelope.KindAccessRequest, envelope.KindAccessRedirect:
	default:
		return
	}
	if n.policy == nil {
		return
	}
	if e.Kind == envelope.KindAccessRedirect {
		n.answerRedirect(peerID, e, plain)
		return
	}
	var req access.Request
	// The payload was validated on the way in, so a decode failure here is a bug in
	// this node rather than in the message. It is logged and dropped: the request is
	// already stored, and refusing to answer is the safe side.
	if err := json.Unmarshal(plain, &req); err != nil {
		n.log.Error("access request stored but not decodable; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}

	node, ok := n.rosterNode(e.From)
	if !ok {
		n.log.Warn("access request from a node not in the roster; not answering",
			"msg_id", e.MsgID, "peer", peerID)
		return
	}
	// Case B (SPEC 7): a node that does not hold the dataset forwards the request
	// instead of judging it. The policy file is what says a node holds a dataset, so
	// "not in my policy" means "not mine to answer" - not "refuse". A refusal here
	// would be this node answering for a dataset it knows nothing about, which is the
	// misdirection the Keeper exists to absorb.
	if !n.holdsDataset(req.Dataset) {
		n.redirectAndTell(peerID, e, req, raw)
		return
	}
	agent := ""
	if e.FromAgent != "" {
		agent = e.From + "/" + e.FromAgent
	}
	ans := n.policy.Decide(policy.Ask{
		Dataset: req.Dataset,
		Purpose: req.Purpose,
		Role:    node.Role,
		Agent:   agent,
		Request: req,
	})
	n.audit(map[string]any{
		"side": "holder", "event": "access_decided", "request_id": req.RequestID,
		"peer": peerID, "dataset": req.Dataset, "purpose": req.Purpose,
		"decision": string(ans.Decision), "why": ans.Why,
	})

	if ans.Decision == policy.Escalate {
		// Left for a human: the escalation goes to the approver node, and nothing
		// answers the requester until that person does.
		n.sendEscalation(peerID, e, req, ans, false)
		return
	}

	dec := access.Decision{
		RequestID: req.RequestID,
		Decision:  string(ans.Decision),
		DecidedBy: n.cfg.NodeID,
		Dataset:   req.Dataset,
		ScopeHash: req.ScopeHash,
		Reason:    decisionReason(ans),
	}
	if ans.Decision == policy.Grant {
		now := time.Now().UTC()
		window := defaultGrantWindow
		dec.Grant = &access.Grant{
			GrantID:   ids.UUIDv7(),
			Holder:    n.cfg.NodeID,
			Requester: access.Principal{Node: e.From, Agent: e.FromAgent},
			NotBefore: ids.Format(now),
			NotAfter:  ids.Format(now.Add(window)),
		}
	}
	if err := dec.Validate(); err != nil {
		// A decision this node cannot validate is one it must not send: the peer
		// would refuse it, and the audit would show this node emitting documents it
		// does not itself accept.
		n.log.Error("refusing to send a decision that does not validate",
			"request_id", req.RequestID, "decision", dec.Decision, "err", err.Error())
		return
	}
	// Recorded after validation: a grant this node would not send is not one it should
	// be able to redeem later.
	n.recordIssuedGrant(req, dec, e.From, e.FromAgent)
	plainDec, err := json.Marshal(dec)
	if err != nil {
		n.log.Error("decision not encodable", "request_id", req.RequestID, "err", err.Error())
		return
	}
	if err := n.enqueueNodeMessage(peerID, envelope.KindAccessDecision, plainDec); err != nil {
		n.log.Error("decision not queued", "request_id", req.RequestID, "peer", peerID, "err", err.Error())
	}
}

// recordIssuedGrant keeps the local copy of a grant this node signed. A redemption
// names only the grant id, so this is what lets the holder distinguish its own grant
// from an invented one. Failure is logged and the decision still goes out: a grant the
// holder cannot look up will be refused at redemption, which is a worse outcome for
// the requester than a decision not sent, but not worse than silently issuing nothing.
func (n *Node) recordIssuedGrant(req access.Request, d access.Decision, requester, agent string) {
	if d.Grant == nil {
		return
	}
	nb, _ := ids.Parse(d.Grant.NotBefore)
	na, _ := ids.Parse(d.Grant.NotAfter)
	if err := n.st.PutIssuedGrant(store.IssuedGrant{
		GrantID: d.Grant.GrantID, RequestID: req.RequestID, Holder: n.cfg.NodeID,
		Requester: requester, Agent: agent, Dataset: req.Dataset, ScopeHash: req.ScopeHash,
		NotBefore: nb, NotAfter: na,
	}); err != nil {
		n.log.Error("issued grant not recorded locally; a redemption of it will be refused",
			"grant_id", d.Grant.GrantID, "request_id", req.RequestID, "err", err.Error())
	}
}

func decisionReason(a policy.Answer) string {
	if a.Capped != "" {
		return a.Capped
	}
	return a.Why
}

// enqueueNodeMessage puts a message this node originates into the outbox. It is the
// path receipts already took (makeEnvelope, then a row, then a wake), generalised so
// a second kind of node-originated message does not need a second copy of it.
func (n *Node) enqueueNodeMessage(peerID string, kind envelope.Kind, plain []byte) error {
	_, raw, err := n.makeEnvelope(peerID, kind, plain, "application/json",
		envOpts{Deadline: time.Now().Add(24 * time.Hour)})
	if err != nil {
		return err
	}
	e, err := envelope.Parse(raw)
	if err != nil {
		return err
	}
	dl, _ := ids.Parse(e.Deadline)
	o := &store.OutRecord{MsgID: e.MsgID, Peer: peerID, Kind: kind,
		PayloadHash: e.PayloadHash, ContentType: e.Payload.ContentType, ContentTypeKnown: true,
		CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw}
	o.SetState(n.initialState(peerID), "node message")
	if err := n.st.PutOut(o); err != nil && !errors.Is(err, store.ErrNotDurable) && !errors.Is(err, store.ErrDuplicate) {
		return err
	}
	n.wakePeer(peerID)
	return nil
}
