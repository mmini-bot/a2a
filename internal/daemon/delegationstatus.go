package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
)

const (
	delegationStatusPath   = "/v1/delegation/status"
	delegationSnapshotPath = "/v1/delegation/snapshot"
)

// DelegationStatusAuthority authorizes queries and returns unsigned answers.
// The daemon checks bindings and signs with its own node key.
type DelegationStatusAuthority interface {
	StatusResponse(ctx context.Context, q *dx.StatusQuery, now time.Time) (*dx.StatusResponse, error)
	SnapshotResponse(ctx context.Context, q *dx.SnapshotQuery, now time.Time) (*dx.SnapshotResponse, error)
}

func fetchAuthorityResponse[
	Q interface{ Digest() (string, error) },
	R interface{ CheckBindings(Q) error },
](ctx context.Context, n *Node, peerID, path string, q Q,
	verify func([]byte, ed25519.PublicKey) (R, error),
) ([]byte, R, error) {
	var zero R
	p, ok := n.peer(peerID)
	if !ok {
		return nil, zero, fmt.Errorf("unknown peer %q", peerID)
	}
	if _, err := q.Digest(); err != nil {
		return nil, zero, err
	}
	body, err := json.Marshal(q)
	if err != nil {
		return nil, zero, err
	}
	raw, err := n.call(ctx, p, http.MethodPost, path, body)
	if err != nil {
		return nil, zero, fmt.Errorf("fetch %s: %w", path, err)
	}
	pub, err := n.signKey(peerID)
	if err != nil {
		return nil, zero, err
	}
	resp, err := verify(raw, pub)
	if err != nil {
		return nil, zero, err
	}
	if err := resp.CheckBindings(q); err != nil {
		return nil, zero, err
	}
	return raw, resp, nil
}

func (n *Node) handleDelegationStatus(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if n.protection == nil || n.delegationStatus == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	q, err := dx.ParseStatusQuery(body)
	if err != nil || q.StatusNode != n.cfg.NodeID || q.ReceiverNode != peerID {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	// Keep the authenticated query intact across the authority call.
	query := *q
	resp, err := n.delegationStatus.StatusResponse(r.Context(), &query, time.Now().UTC())
	if err != nil || resp == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	invalid := func() { http.Error(w, "authority_invalid", http.StatusServiceUnavailable) }
	if resp.StatusNode != n.cfg.NodeID || resp.ReceiverNode != peerID || resp.Domain != q.Domain || resp.StatusKID != n.keys.KeyID() {
		invalid()
		return
	}
	raw, err := dx.SignStatusResponse(resp, n.keys.Sign)
	if err != nil {
		invalid()
		return
	}
	signed, err := dx.ParseStatusResponse(raw)
	if err != nil || signed.CheckBindings(q) != nil {
		invalid()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

func (n *Node) fetchDelegationStatus(ctx context.Context, peerID string, q *dx.StatusQuery) ([]byte, *dx.StatusResponse, error) {
	if q == nil || q.StatusNode != peerID || q.ReceiverNode != n.cfg.NodeID {
		return nil, nil, errors.New("invalid delegation status query endpoints")
	}
	return fetchAuthorityResponse(ctx, n, peerID, delegationStatusPath, q, dx.VerifyStatusResponse)
}

func (n *Node) handleDelegationSnapshot(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if n.protection == nil || n.delegationStatus == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	q, err := dx.ParseSnapshotQuery(body)
	if err != nil || q.StatusNode != n.cfg.NodeID || q.ReceiverNode != peerID {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	// Keep the authenticated query intact across the authority call.
	query := *q
	resp, err := n.delegationStatus.SnapshotResponse(r.Context(), &query, time.Now().UTC())
	if err != nil || resp == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	invalid := func() { http.Error(w, "authority_invalid", http.StatusServiceUnavailable) }
	if resp.StatusNode != n.cfg.NodeID || resp.ReceiverNode != peerID || resp.Domain != q.Domain || resp.StatusKID != n.keys.KeyID() {
		invalid()
		return
	}
	raw, err := dx.SignSnapshotResponse(resp, n.keys.Sign)
	if err != nil {
		invalid()
		return
	}
	signed, err := dx.ParseSnapshotResponse(raw)
	if err != nil || signed.CheckBindings(q) != nil {
		invalid()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

func (n *Node) fetchDelegationSnapshot(ctx context.Context, peerID string, q *dx.SnapshotQuery) ([]byte, *dx.SnapshotResponse, error) {
	if q == nil || q.StatusNode != peerID || q.ReceiverNode != n.cfg.NodeID {
		return nil, nil, errors.New("invalid delegation snapshot query endpoints")
	}
	return fetchAuthorityResponse(ctx, n, peerID, delegationSnapshotPath, q, dx.VerifySnapshotResponse)
}
