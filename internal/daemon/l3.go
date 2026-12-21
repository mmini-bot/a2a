package daemon

// L3 reference-only enforcement on the send path (ARCH-342, design v0.1
// section 4.3). A2A may carry a request id, purpose, operation, a reference, a
// content hash and an approval id + status. It may not carry raw L3 values,
// credentials, documents, inline attachments or prose. apiSend is the single
// choke point; this file holds the classification, the allow-lists and the
// audit, and internal/l3scan holds the document and secret-shape checks.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"os"
	"strings"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// l3Policy is this node's L3 allow-lists, both default empty (fail closed).
//
//   - receivers: the node ids on A2A_L3_RECEIVERS. The operator asserts that
//     these peers understand references; it is not a remote attestation.
//   - purposes: the purpose codes on A2A_L3_PURPOSES. A purpose not on this
//     list is L3_PAYLOAD_FORBIDDEN, never defaulted.
type l3Policy struct {
	receivers map[string]bool
	purposes  map[string]bool
}

// l3Refuse is a send-path refusal with the local API code and the fixed audit
// reason that must be written for it. Msg is a fixed sentence, never built from
// the payload: the only interpolated value is the destination, which is a
// roster id by the time a refusal can name it.
type l3Refuse struct {
	Code   string
	Reason string
	Msg    string
}

func (e *l3Refuse) Error() string { return e.Code + ": " + e.Msg }

func (e *l3Refuse) asAPI() error {
	return &localapi.Error{Code: e.Code, Message: e.Msg}
}

// loadL3Policy reads both allow-lists from the environment. A malformed entry
// is an error and yields an empty policy: a typo must not silently allow
// traffic, and it must not be echoed either (an entry could itself be a
// sensible-looking secret), so the message names the position only.
func loadL3Policy(getenv func(string) string) (l3Policy, error) {
	p := l3Policy{receivers: map[string]bool{}, purposes: map[string]bool{}}
	entries := splitList(getenv("A2A_L3_RECEIVERS"))
	for i, e := range entries {
		if !identity.ValidNodeID(e) {
			return l3Policy{receivers: map[string]bool{}, purposes: map[string]bool{}},
				fmt.Errorf("A2A_L3_RECEIVERS entry %d is not a node id; the list is empty, so every L3 send is refused", i+1)
		}
		p.receivers[e] = true
	}
	for i, e := range splitList(getenv("A2A_L3_PURPOSES")) {
		if !l3scan.ValidPurpose(e) {
			return l3Policy{receivers: map[string]bool{}, purposes: map[string]bool{}},
				fmt.Errorf("A2A_L3_PURPOSES entry %d does not match the purpose grammar; the list is empty, so every L3 send is refused", i+1)
		}
		p.purposes[e] = true
	}
	return p, nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// l3Send is the classification of one send: the declared class, whether the
// message is effective-L3, and, when it is, the validated document and the
// marker type the envelope must carry.
type l3Send struct {
	effL3   bool
	isReply bool
	media   string
	body    []byte
	ref     *l3scan.Reference
	outcome *l3scan.Outcome
}

// classifyL3 is steps 1-3 of section 4.3: validate the declared class, decide
// whether the message is effective-L3 (declared, marker type, or a reply whose
// parent row is L3), and validate the payload that role requires.
//
// An effective-L3 message is one of two documents and nothing else: a new
// message carries a reference, a reply carries an outcome. The reference rule
// is not applied to an outcome and vice versa; a mismatch is
// L3_PAYLOAD_FORBIDDEN.
func (n *Node) classifyL3(req *localapi.SendRequest, kind envelope.Kind) (l3Send, error) {
	switch req.DataClass {
	case "", "L0", "L1", "L2", "L3":
	default:
		return l3Send{}, apiErr(localapi.CodeBadRequest, "data_class must be empty, L0, L1, L2 or L3")
	}
	out := l3Send{}
	marker, err := l3scan.MarkerOf(req.ContentType)
	if err != nil {
		return out, asL3Refuse(err, "the content type is a variant of an L3 marker; only the exact marker type declares an L3 payload")
	}
	if req.ContentType != "" {
		if _, _, perr := mime.ParseMediaType(req.ContentType); perr != nil {
			return out, apiErr(localapi.CodeBadRequest, "content_type is not a media type")
		}
	}
	out.isReply = req.InReplyTo != ""
	parentL3 := false
	if out.isReply {
		var found bool
		parentL3, found = n.replyParentIsL3(req.InReplyTo)
		if !found {
			// An unknown parent is not evidence of a non-L3 thread: a reply
			// cannot escape the class of a thread this node does not hold.
			return out, apiErr(localapi.CodeBadRequest,
				"in_reply_to names no message in this node's inbox or outbox; nothing queued")
		}
	}
	out.effL3 = req.DataClass == "L3" || marker != l3scan.MarkerNone || parentL3
	if !out.effL3 {
		return out, nil
	}
	// Neither role may carry bytes: a reference names a handle, an outcome is
	// a code. The check is before the role branch so a reply cannot smuggle an
	// attachment past a rule written only for new messages.
	if req.Attach != "" || kind == envelope.KindFile {
		return out, &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonAttachment,
			Msg: "an L3 message may not carry an attachment or a blob; nothing queued"}
	}
	if out.isReply {
		if marker == l3scan.MarkerRef {
			return out, &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonReplyRole,
				Msg: "a reply in an L3 thread carries an outcome document, not a reference; nothing queued"}
		}
		o, canon, verr := l3scan.ValidateOutcome([]byte(req.Text))
		if verr != nil {
			return out, asL3Refuse(verr, "the reply body is not the L3 outcome document; nothing queued")
		}
		if verr := l3scan.CheckOutcomeFields(o); verr != nil {
			return out, asL3Refuse(verr, "the reply body carries a known secret shape; nothing queued")
		}
		out.media, out.body, out.outcome = l3scan.MediaOutcome, canon, o
	} else {
		if marker == l3scan.MarkerOutcome {
			return out, &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonReplyRole,
				Msg: "an outcome document is a reply; a new message carries a reference; nothing queued"}
		}
		r, canon, verr := l3scan.ValidateReference([]byte(req.Text), n.l3.purposes)
		if verr != nil {
			return out, asL3Refuse(verr, "the body is not a valid L3 reference document; nothing queued")
		}
		if verr := l3scan.CheckReferenceFields(r); verr != nil {
			return out, asL3Refuse(verr, "the reference carries a known secret shape; nothing queued")
		}
		out.media, out.body, out.ref = l3scan.MediaRef, canon, r
	}
	// The request-level identifiers ride the same envelope. On L3 traffic they
	// must at least look like ids, and are scanned for known secret shapes.
	for _, f := range []struct{ name, value string }{
		{"idem", req.IdempotencyKey},
		{"corr", req.CorrelationID},
	} {
		if f.value == "" {
			continue
		}
		if !l3scan.ValidIdentifier(f.value) {
			return out, &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonIdentifier,
				Msg: "idem and corr must match the identifier grammar on an L3 message; nothing queued"}
		}
		if verr := l3scan.CheckString(f.name, f.value); verr != nil {
			return out, asL3Refuse(verr, "idem or corr carries a known secret shape; nothing queued")
		}
	}
	return out, nil
}

// asL3Refuse turns a document/scan refusal into a send refusal with the fixed
// reason the audit records. The refusal's Field is a schema member name, never
// the value that failed.
func asL3Refuse(err error, sentence string) error {
	var rf *l3scan.Refusal
	if errors.As(err, &rf) {
		msg := sentence
		// Field names a member of our own schema, so it is a constant and
		// safe to name. An unknown member's name lives in Member and is
		// never rendered, here or anywhere else.
		if rf.Field != "" {
			msg += " (" + rf.Field + ")"
		}
		return &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: rf.Reason, Msg: msg}
	}
	return err
}

// replyParentIsL3 finds the message a reply answers in both local stores: the
// inbox (a reply to a message this node received) and the outbox (a follow-up
// to a message this node sent). Every inbox row with that id is consulted, not
// the first one: the inbox is keyed by sender and id, so two peers can present
// the same id, and one peer's ordinary row must not decide the class of
// another peer's thread. The same holds between the stores, so an ordinary
// inbox row cannot mask an L3 outbox row. A stored row is classified by family,
// not by exact match, because it was written by a peer and the class must not
// be escapable by spelling it differently. A row that exists but cannot be read
// is treated as L3, not as evidence of a non-L3 thread.
func (n *Node) replyParentIsL3(msgID string) (isL3 bool, found bool) {
	for _, in := range n.st.FindInAll(msgID) {
		found = true
		if !ordinaryIn(in) || l3scan.StoredIsL3(in.ContentType) {
			isL3 = true
		}
	}
	if out, ok := n.st.GetOut(msgID); ok {
		found = true
		e, err := envelope.Parse(out.Envelope)
		if err != nil || e.Kind != out.Kind || envelope.IsProtectedKind(e.Kind) || e.Payload == nil {
			isL3 = true
		} else if l3scan.StoredIsL3(e.Payload.ContentType) {
			isL3 = true
		}
	}
	return isL3, found
}

// l3AuditRefID is HMAC(handle) keyed by a per-node audit key. The code base has
// no separate audit key, so one is derived deterministically from the node's
// signing key: stable across restarts, not reversible, and different for every
// node. The handle itself never reaches the audit log.
func (n *Node) l3AuditRefID(handle string) string {
	if n.keys == nil || len(n.keys.Sign) == 0 {
		return ""
	}
	k := hmac.New(sha256.New, n.keys.Sign.Seed())
	k.Write([]byte("a2a l3 audit ref id v1"))
	mac := hmac.New(sha256.New, k.Sum(nil))
	mac.Write([]byte(handle))
	return hex.EncodeToString(mac.Sum(nil))
}

// auditL3Refusal writes the refusal event. Only the event, the fixed reason and
// the peer/agent are recorded: no body-derived field is written, so a refusal
// cannot echo a candidate value into the log (section 4.6).
func (n *Node) auditL3Refusal(fromAgent, peer string, rf *l3Refuse) {
	event := "l3_payload_forbidden"
	if rf.Code == localapi.CodeL3ReceiverUnverified {
		event = "l3_receiver_unverified"
	}
	n.audit(map[string]any{
		"side": "sender", "event": event, "reason": rf.Reason,
		"peer": peer, "from_agent": fromAgent,
	})
}

// auditL3Accepted writes the acceptance event: fields only, no body and no
// digest. A reference is audited as l3_reference_accepted, an outcome as
// l3_answer_sent (the daemon that sends the answer emits it).
func (n *Node) auditL3Accepted(ls l3Send, fromAgent, to, msgID string) {
	ev := map[string]any{
		"side": "sender", "msg_id": msgID, "from": n.cfg.NodeID, "from_agent": fromAgent,
		"to": to, "data_class": "L3",
	}
	if ls.ref != nil {
		ev["event"] = "l3_reference_accepted"
		ev["request_id"] = ls.ref.RequestID
		ev["operation"] = ls.ref.Operation
		ev["ref_id"] = n.l3AuditRefID(ls.ref.Ref)
		ev["approval_id"] = ls.ref.Approval.ID
		ev["approval_status"] = ls.ref.Approval.Status
	} else if ls.outcome != nil {
		ev["event"] = "l3_answer_sent"
		ev["request_id"] = ls.outcome.RequestID
		ev["outcome"] = ls.outcome.Outcome
	}
	n.audit(ev)
}

// checkL3Completion applies the completion vocabulary to an inbound marker row
// (section 4.3): a non-rejected completion's text is one of the five outcome
// codes, and a rejected completion carries empty text or a fixed reason code.
// Free prose is refused on every branch. The row is classified by family, so a
// peer that wrote a marker variant does not get prose completion either.
func (n *Node) checkL3Completion(m *store.InRecord, req *localapi.CompleteRequest) error {
	if !l3scan.StoredIsL3(m.ContentType) {
		return nil
	}
	if req.Outcome == "rejected" {
		if !l3scan.ValidRejectReason(req.Text) {
			return &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonCompletionProse,
				Msg: "a rejected completion on an L3 message carries no prose: empty text or a fixed reason code"}
		}
		return nil
	}
	if !l3scan.ValidOutcomeCode(req.Text) {
		return &l3Refuse{Code: localapi.CodeL3PayloadForbidden, Reason: l3scan.ReasonCompletionNotCode,
			Msg: "completion of an L3 message carries one of done, ref_unavailable, approval_pending, approval_denied, out_of_scope"}
	}
	return nil
}

// nodeL3Policy loads the policy for this process, warning (and failing closed)
// when the environment names an unusable list.
func nodeL3Policy(log *slog.Logger) l3Policy {
	p, err := loadL3Policy(os.Getenv)
	if err != nil {
		log.Warn("L3 allow-list is unusable; every L3 send will be refused", "err", err.Error())
	}
	return p
}
