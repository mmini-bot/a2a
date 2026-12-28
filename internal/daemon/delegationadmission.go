package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const delegationAdmissionPath = "/v1/delegation/admission"

// handleDelegationAdmission answers one authenticated admission-recovery query
// from the requester's own durable admission state. It never creates an
// admission, reissues a credential, or reports another node's operations.
func (n *Node) handleDelegationAdmission(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	unavailable := func() { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable) }
	badQuery := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	if n == nil || n.cfg == nil || !n.delegationAllowsNormalEndpoint() || n.protection == nil || n.delegationPolicy == nil ||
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
	trusted, terr := n.admissionQueryTime()
	if terr != nil {
		unavailable()
		return
	}
	now := trusted.Now.UTC()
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
// verifies the signed response, every request binding against q, and the
// response validity interval against a time sampled after the response arrives.
func (n *Node) fetchDelegationAdmission(ctx context.Context, peerID string, q *dx.AdmissionQuery) ([]byte, *dx.AdmissionResponse, error) {
	return n.fetchDelegationAdmissionAt(ctx, peerID, q, nil)
}

// fetchDelegationAdmissionAt is fetchDelegationAdmission with an optional
// trusted time. A nil clock samples local time after the response is verified.
func (n *Node) fetchDelegationAdmissionAt(ctx context.Context, peerID string, q *dx.AdmissionQuery, clock *delegationclock.TrustedTime) ([]byte, *dx.AdmissionResponse, error) {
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
	body, err := jcs.Marshal(q)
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
	var trusted delegationclock.TrustedTime
	if clock != nil {
		trusted = *clock
	} else {
		var err error
		trusted, err = n.admissionQueryTime()
		if err != nil {
			return nil, nil, err
		}
	}
	if err := checkAdmissionResponseValidity(resp, trusted); err != nil {
		return nil, nil, err
	}
	return raw, resp, nil
}

// admissionQueryTime samples the trusted delegation time used by every
// protected check. There is no zero-uncertainty wall-clock fallback: a node
// with a durable clock floor observes the durable monitor with a fresh OS
// sample, and sender/issuer nodes sample the OS reader directly at 2000 ms.
// A missing, unsynchronized or failed reader fails closed with a typed error.
func (n *Node) admissionQueryTime() (delegationclock.TrustedTime, error) {
	if n == nil || n.cfg == nil {
		return delegationclock.TrustedTime{}, errors.New("missing node")
	}
	return n.trustedDelegationTime()
}

// checkAdmissionResponseValidity applies the bounded response window used for
// signed status and snapshot answers (sections 4.3 and 4.9): the interval is
// positive and at most 30 seconds, issued_at is not implausibly future
// (issued_at <= T + U + 2s), and the response is unexpired (T + U < not_after).
// There is no expiry grace period.
func checkAdmissionResponseValidity(resp *dx.AdmissionResponse, trusted delegationclock.TrustedTime) error {
	if resp == nil {
		return errors.New("missing admission response")
	}
	issued, err1 := ids.Parse(resp.IssuedAt)
	end, err2 := ids.Parse(resp.NotAfter)
	if err1 != nil || err2 != nil || ids.Format(issued) != resp.IssuedAt || ids.Format(end) != resp.NotAfter ||
		!issued.Before(end) || end.Sub(issued) > dx.MaxAdmissionLifetime {
		return errors.New("invalid admission response validity interval")
	}
	if trusted.Now.IsZero() || trusted.Uncertainty < 0 || trusted.Uncertainty > delegationclock.MaxUncertainty {
		return errors.New("invalid admission response time")
	}
	if err := trusted.CheckIssuancePlausible(issued); err != nil {
		return fmt.Errorf("admission response issued_at: %w", err)
	}
	if !trusted.Now.UTC().Add(trusted.Uncertainty).Before(end) {
		return errors.New("admission response expired")
	}
	return nil
}
