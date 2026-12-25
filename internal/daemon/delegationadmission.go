package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

const delegationAdmissionPath = "/v1/delegation/admission"

// handleDelegationAdmission answers one authenticated admission-recovery query
// from the requester's own durable admission state. It never creates an
// admission, reissues a credential, or reports another node's operations.
func (n *Node) handleDelegationAdmission(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	unavailable := func() { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable) }
	badQuery := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	if n == nil || n.cfg == nil || n.protection == nil || n.delegationPolicy == nil ||
		n.delegationAdmission == nil || !n.cfg.DelegationReceiverEnabled {
		unavailable()
		return
	}
	q, err := dx.ParseAdmissionQuery(body)
	if err != nil || q.From != peerID || q.To != n.cfg.NodeID || q.Domain != n.delegationPolicy.Domain {
		badQuery()
		return
	}
	decision, receipt, err := n.delegationAdmission.ResolveQuery(q)
	if err != nil {
		unavailable()
		return
	}
	rawReceipt := json.RawMessage("null")
	if decision == dx.DecisionAdmitted {
		if len(receipt) == 0 || !json.Valid(receipt) || bytes.TrimSpace(receipt)[0] != '{' {
			unavailable()
			return
		}
		rawReceipt = json.RawMessage(bytes.Clone(receipt))
	}
	now := time.Now().UTC()
	if err := n.recordDelegationRecovery(q, decision, now); err != nil {
		unavailable()
		return
	}
	issued, err := ids.Parse(ids.Format(now))
	if err != nil {
		unavailable()
		return
	}
	digest, err := q.Digest()
	if err != nil {
		badQuery()
		return
	}
	resp := dx.AdmissionResponse{
		V: dx.Version, Type: dx.AdmissionType, Domain: q.Domain,
		ReceiverNode: n.cfg.NodeID, RequesterNode: peerID, RequestDigest: digest,
		Challenge: q.Challenge, RequestID: q.RequestID, MsgID: q.MsgID,
		ActionDigest: q.ActionDigest, EnvelopeDigest: q.EnvelopeDigest,
		Decision: decision, Receipt: rawReceipt,
		IssuedAt: ids.Format(issued), NotAfter: ids.Format(issued.Add(dx.MaxAdmissionLifetime)),
		KeyID: n.keys.KeyID(),
	}
	raw, err := dx.SignAdmissionResponse(&resp, n.keys.Sign)
	if err != nil {
		unavailable()
		return
	}
	signed, err := dx.ParseAdmissionResponse(raw)
	if err != nil || signed.CheckBindings(q) != nil {
		unavailable()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

// fetchDelegationAdmission sends one admission-recovery query to peerID and
// verifies the signed response and every request binding against q.
func (n *Node) fetchDelegationAdmission(ctx context.Context, peerID string, q *dx.AdmissionQuery) ([]byte, *dx.AdmissionResponse, error) {
	p, ok := n.peer(peerID)
	if !ok {
		return nil, nil, fmt.Errorf("unknown peer %q", peerID)
	}
	if q == nil || q.From != n.cfg.NodeID || q.To != peerID {
		return nil, nil, errors.New("invalid admission query endpoints")
	}
	if _, err := q.Digest(); err != nil {
		return nil, nil, err
	}
	body, err := json.Marshal(q)
	if err != nil {
		return nil, nil, err
	}
	raw, err := n.call(ctx, p, http.MethodPost, delegationAdmissionPath, body)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch delegation admission: %w", err)
	}
	pub, err := n.signKey(peerID)
	if err != nil {
		return nil, nil, err
	}
	resp, err := dx.VerifyAdmissionResponse(raw, pub)
	if err != nil {
		return nil, nil, err
	}
	if err := resp.CheckBindings(q); err != nil {
		return nil, nil, err
	}
	return raw, resp, nil
}
