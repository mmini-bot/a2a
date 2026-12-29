package daemon

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// maxBroadcastRecipients bounds one broadcast. A wider roster is refused
// outright: the call does not send to a silent subset.
const maxBroadcastRecipients = 64

var (
	errBroadcastNone = errors.New("broadcast: no peers")
	errBroadcastWide = errors.New("broadcast: too many peers")
)

// broadcastPeerIDs returns roster ids except self, in roster order, without
// duplicates. More than maxBroadcastRecipients is an error and an empty
// result is an error. Nothing is sent by this function.
func broadcastPeerIDs(ids []string, self string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if id == "" || id == self || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, errBroadcastNone
	}
	if len(out) > maxBroadcastRecipients {
		return out, errBroadcastWide
	}
	return out, nil
}

func (n *Node) broadcastTargets() ([]string, error) {
	if n.rs == nil {
		return nil, apiErr(localapi.CodeBroadcastNone, "this node has no roster")
	}
	r, _ := n.rs.Current()
	if r == nil {
		return nil, apiErr(localapi.CodeBroadcastNone, "this node has no roster")
	}
	var ids []string
	for _, rn := range r.Nodes {
		ids = append(ids, rn.ID)
	}
	out, err := broadcastPeerIDs(ids, n.cfg.NodeID)
	if errors.Is(err, errBroadcastWide) {
		return nil, &localapi.Error{
			Code:     localapi.CodeBroadcastTooWide,
			Message:  fmt.Sprintf("broadcast resolved %d destination nodes, above the configured limit of %d; nothing was queued", len(out), maxBroadcastRecipients),
			Resolved: len(out),
			Limit:    maxBroadcastRecipients,
			Guidance: "reduce the roster or send separate messages to a subset; the cap counts destination nodes, not agents",
		}
	}
	if err != nil {
		return nil, apiErr(localapi.CodeBroadcastNone, "the roster has no other node to broadcast to")
	}
	return out, nil
}

// apiBroadcast fans a local send out to every other roster node. Each copy is
// a normal signed, encrypted envelope. Receiving nodes do not forward it, so
// the fan-out stays one hop. A peer that cannot be addressed is skipped and
// named; a payload the policy forbids fails the call before anything is queued
// when it is the first check, and a later hard error stops the rest.
func (n *Node) apiBroadcast(r *http.Request, req localapi.SendRequest) (any, error) {
	if req.To != "" && req.To != "*" {
		return nil, apiErr(localapi.CodeBadRequest, "broadcast does not take one recipient; omit to or set it to *")
	}
	if req.InReplyTo != "" {
		return nil, apiErr(localapi.CodeBadRequest, "a broadcast cannot be a reply; that would fan one thread out to every node")
	}
	kind := envelope.Kind(req.Kind)
	if kind == "" {
		kind = envelope.KindText
	}
	if envelope.IsProtectedKind(kind) {
		return nil, apiErr(localapi.CodeBadRequest, "kind %q is not enabled", kind)
	}
	if kind == envelope.KindReceipt || envelope.IsAccessKind(kind) || !envelope.ValidKind(kind) {
		return nil, apiErr(localapi.CodeBadRequest, "kind %q cannot be broadcast", kind)
	}
	peers, err := n.broadcastTargets()
	if err != nil {
		return nil, err
	}
	resp := &localapi.SendResponse{
		OperationID: ids.UUIDv7(),
		Resolved:    len(peers),
		Limit:       maxBroadcastRecipients,
	}
	for _, peer := range peers {
		one := req
		one.Broadcast = false
		one.To = peer
		one.Kind = string(kind)
		if one.IdempotencyKey != "" {
			one.IdempotencyKey = one.IdempotencyKey + "/" + peer
		}
		res, err := n.sendDecoded(r, one)
		if err != nil {
			var le *localapi.Error
			if errors.As(err, &le) && (le.Code == localapi.CodeUnroutable || le.Code == localapi.CodeNoCurrentPath ||
				le.Code == localapi.CodeL3ReceiverUnverified || le.Code == localapi.CodeL1L2PublicPathForbidden) {
				resp.Skipped = append(resp.Skipped, localapi.BroadcastSkip{Peer: peer, Code: le.Code, Message: le.Message})
				continue
			}
			return nil, err
		}
		sent, ok := res.(*localapi.SendResponse)
		if !ok || sent == nil {
			return nil, apiErr(localapi.CodeInternal, "broadcast to %s did not return a message id", peer)
		}
		resp.Recipients = append(resp.Recipients, localapi.BroadcastRecipient{
			Peer: peer, MsgID: sent.MsgID, State: sent.State, Deadline: sent.Deadline,
		})
	}
	if len(resp.Recipients) == 0 {
		return nil, apiErr(localapi.CodeBroadcastNone, "nothing was queued; every peer was skipped")
	}
	resp.State = "BROADCAST"
	return resp, nil
}
