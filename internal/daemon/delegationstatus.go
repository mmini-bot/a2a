package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/identity"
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

func (n *Node) loadDelegationStatus() (*delegationstatus.Store, error) {
	if !n.cfg.DelegationStatusEnabled {
		return nil, nil
	}
	p := n.delegationPolicy
	if n.protection == nil || p == nil {
		return nil, errors.New("protection and delegation policy required")
	}
	var rule *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		matches := n.cfg.DelegationStatusRuleID != "" && r.RuleID == n.cfg.DelegationStatusRuleID
		if n.cfg.DelegationStatusRuleID == "" && r.Enabled && r.StatusNode == n.cfg.NodeID && r.Issuer == r.StatusNode {
			matches = true
		}
		if matches {
			if rule != nil {
				return nil, errors.New("duplicate status rule")
			}
			rule = r
		}
	}
	if rule == nil {
		return nil, errors.New("missing status rule")
	}
	// Co-located roles require distinct policy keys. The node key still
	// authenticates transport and the local storage checkpoint.
	key := n.keys.Sign
	if rule.StatusNode == n.cfg.NodeID && rule.Issuer == rule.StatusNode {
		var err error
		key, err = identity.LoadEd25519(filepath.Join(n.dataDir, "keys", "delegation-status.ed25519"))
		if err != nil {
			return nil, fmt.Errorf("load delegation status key: %w", err)
		}
	}
	pub := key.Public().(ed25519.PublicKey)
	if rule.StatusNode != n.cfg.NodeID || rule.StatusKey != identity.SignKeyString(pub) {
		return nil, errors.New("status rule does not authorize local node and key")
	}
	if p.Seq < 1 || p.Seq > 1<<53-1 || !n.policyRosterCurrent() {
		return nil, errors.New("invalid or stale delegation heads")
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	cfg := delegationstatus.Config{Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID, StatusNode: n.cfg.NodeID, StatusKID: identity.Fingerprint(pub)}
	statusDir := filepath.Join(n.dataDir, "state", "delegation-status")
	statusCP := filepath.Join(n.dataDir, "protected", "delegation-status.head")
	mode, _, _ := n.currentDelegationMode()
	provisioned := !(mode == "" || mode == delegationprovisioning.ModeUnprovisioned)
	if provisioned {
		// Recovery belongs to P1-P5; the provisioned loader verifies a clean
		// store read-only and refuses to repair a lagging or partial store.
		insp, ierr := delegationstatus.InspectRecovery(statusDir, statusCP, n.keys.Sign)
		if ierr != nil {
			return nil, fmt.Errorf("inspect delegation status before load: %w", ierr)
		}
		if insp.NeedsRecovery {
			return nil, fmt.Errorf("%w: %w: delegation status storage requires recovery before load",
				delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure)
		}
	}
	store, err := delegationstatus.OpenStore(statusDir, statusCP, n.keys.Sign, cfg)
	if err != nil {
		return nil, err
	}
	heads := delegationstatus.Heads{RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: digest}
	// Provisioned nodes apply automatic SetHeads and SetRuleEnabled(false)
	// mutations exclusively in normal-mode P6 under the write-ahead audit
	// protocol (design sections 5.2 and 11.2). The loader is a read-only
	// verification of the state P6 produced; it never mutates the store.
	// The legacy unprovisioned path keeps its load-time behaviour so existing
	// non-manifest deployments and tests remain unchanged.
	if !provisioned {
		// Disabled policy persists a disable. Enabled policy preserves the operator setting.
		if err = store.SetHeads(heads); err == nil && !rule.Enabled {
			err = store.SetRuleEnabled(false)
		}
		if err != nil {
			store.Close()
			return nil, err
		}
	} else {
		cur, herr := store.CopyHeads()
		if herr != nil {
			store.Close()
			return nil, fmt.Errorf("verify delegation status heads: %w", herr)
		}
		if cur != heads {
			store.Close()
			return nil, fmt.Errorf("%w: %w: delegation status heads %+v disagree with policy heads %+v; run protected recovery so normal P6 applies SetHeads",
				delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, cur, heads)
		}
		if !rule.Enabled {
			enabled, rerr := store.RuleEnabled()
			if rerr != nil {
				store.Close()
				return nil, fmt.Errorf("verify delegation status rule state: %w", rerr)
			}
			if enabled {
				store.Close()
				return nil, fmt.Errorf("%w: %w: delegation status rule is enabled while the installed policy disables it; run protected recovery so normal P6 applies SetRuleEnabled(false)",
					delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure)
			}
		}
	}
	n.statusSigningKey = key
	n.statusRulePolicyAllowed = rule.Enabled
	return store, nil
}

func (n *Node) acquireAuthority(ctx context.Context) bool {
	n.authorityOnce.Do(func() { n.authoritySem = make(chan struct{}, 1) })
	select {
	case <-ctx.Done():
		return false
	case n.authoritySem <- struct{}{}:
		// Both cases may be ready for an already canceled request.
		if ctx.Err() != nil {
			n.releaseAuthority()
			return false
		}
		return true
	}
}

func (n *Node) releaseAuthority() { <-n.authoritySem }

// Keep the semaphore through copying even if the handler stops waiting.
// A late result fits in the buffer without a receiver.
func callAuthority[Q, R any](ctx context.Context, n *Node, query Q,
	call func(context.Context, *Q, time.Time) (*R, error), cloneSlices func(*R),
) *R {
	trusted, terr := n.admissionQueryTime()
	if terr != nil || !n.acquireAuthority(ctx) {
		return nil
	}
	result := make(chan *R, 1)
	go func() {
		defer n.releaseAuthority()
		// An authority panic in this goroutine cannot reach HTTP recovery.
		defer func() {
			if recover() != nil {
				result <- nil
			}
		}()
		answer, err := call(ctx, &query, trusted.Now.UTC())
		if err != nil || answer == nil {
			result <- nil
			return
		}
		resp := *answer
		if cloneSlices != nil {
			cloneSlices(&resp)
		}
		result <- &resp
	}()
	select {
	case <-ctx.Done():
		return nil
	case resp := <-result:
		if ctx.Err() != nil {
			return nil
		}
		return resp
	}
}

// The store checks the query against its heads under lock. Compare the
// bound answer with the daemon's current policy and roster before sending.
func (n *Node) authorityCurrent(h delegationstatus.Heads) bool {
	if _, stored := n.delegationStatus.(*delegationstatus.Store); !stored && !n.cfg.DelegationStatusEnabled {
		return true
	}
	p := n.delegationPolicy
	if p == nil {
		return false
	}
	digest, err := p.Digest()
	return err == nil && h == (delegationstatus.Heads{RosterSeq: p.RosterSeq, RosterDigest: p.RosterDigest, PolicySeq: p.Seq, PolicyDigest: digest}) && n.policyRosterCurrent()
}

func (n *Node) statusSigner() ed25519.PrivateKey {
	if n.statusSigningKey != nil {
		return n.statusSigningKey
	}
	return n.keys.Sign
}

func (n *Node) statusVerificationKey(peerID, domain, issuer, ruleID string) (ed25519.PublicKey, error) {
	if p := n.delegationPolicy; p != nil {
		for _, rule := range p.Rules {
			if domain == p.Domain && rule.RuleID == ruleID && rule.Issuer == issuer && rule.StatusNode == peerID {
				return identity.ParseSignKey(rule.StatusKey)
			}
		}
		return nil, errors.New("status authority not authorized by policy")
	}
	return n.signKey(peerID)
}

func fetchAuthorityResponse[
	Q interface{ Digest() (string, error) },
	R interface{ CheckBindings(Q) error },
](ctx context.Context, n *Node, peerID, path, domain, issuer, ruleID string, q Q,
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
	pub, err := n.statusVerificationKey(peerID, domain, issuer, ruleID)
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
	if !n.delegationAllowsNormalEndpoint() || n.protection == nil || n.delegationStatus == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	q, err := dx.ParseStatusQuery(body)
	if err != nil || q.StatusNode != n.cfg.NodeID || q.ReceiverNode != peerID {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp := callAuthority(ctx, n, *q, n.delegationStatus.StatusResponse, nil)
	if resp == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	invalid := func() { http.Error(w, "authority_invalid", http.StatusServiceUnavailable) }
	key := n.statusSigner()
	if resp.StatusNode != n.cfg.NodeID || resp.ReceiverNode != peerID || resp.Domain != q.Domain || resp.StatusKID != identity.Fingerprint(key.Public().(ed25519.PublicKey)) {
		invalid()
		return
	}
	raw, err := dx.SignStatusResponse(resp, key)
	if err != nil {
		invalid()
		return
	}
	signed, err := dx.ParseStatusResponse(raw)
	if err != nil || signed.CheckBindings(q) != nil {
		invalid()
		return
	}
	heads := delegationstatus.Heads{RosterSeq: signed.RosterSeq, RosterDigest: signed.RosterDigest, PolicySeq: signed.PolicySeq, PolicyDigest: signed.PolicyDigest}
	if !n.authorityCurrent(heads) || ctx.Err() != nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

func (n *Node) fetchDelegationStatus(ctx context.Context, peerID string, q *dx.StatusQuery) ([]byte, *dx.StatusResponse, error) {
	if q == nil || q.StatusNode != peerID || q.ReceiverNode != n.cfg.NodeID {
		return nil, nil, errors.New("invalid delegation status query endpoints")
	}
	return fetchAuthorityResponse(ctx, n, peerID, delegationStatusPath, q.Domain, q.Issuer, q.RuleID, q, dx.VerifyStatusResponse)
}

func (n *Node) handleDelegationSnapshot(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	if !n.delegationAllowsNormalEndpoint() || n.protection == nil || n.delegationStatus == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	q, err := dx.ParseSnapshotQuery(body)
	if err != nil || q.StatusNode != n.cfg.NodeID || q.ReceiverNode != peerID {
		http.Error(w, "bad_query", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp := callAuthority(ctx, n, *q, n.delegationStatus.SnapshotResponse, func(resp *dx.SnapshotResponse) {
		resp.ActiveCredentials = slices.Clone(resp.ActiveCredentials)
		resp.RevokedIDs = slices.Clone(resp.RevokedIDs)
		resp.RevokedKIDs = slices.Clone(resp.RevokedKIDs)
		resp.DisabledAgents = slices.Clone(resp.DisabledAgents)
	})
	if resp == nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	invalid := func() { http.Error(w, "authority_invalid", http.StatusServiceUnavailable) }
	key := n.statusSigner()
	if resp.StatusNode != n.cfg.NodeID || resp.ReceiverNode != peerID || resp.Domain != q.Domain || resp.StatusKID != identity.Fingerprint(key.Public().(ed25519.PublicKey)) {
		invalid()
		return
	}
	raw, err := dx.SignSnapshotResponse(resp, key)
	if err != nil {
		invalid()
		return
	}
	signed, err := dx.ParseSnapshotResponse(raw)
	if err != nil || signed.CheckBindings(q) != nil {
		invalid()
		return
	}
	heads := delegationstatus.Heads{RosterSeq: signed.RosterSeq, RosterDigest: signed.RosterDigest, PolicySeq: signed.PolicySeq, PolicyDigest: signed.PolicyDigest}
	if !n.authorityCurrent(heads) || ctx.Err() != nil {
		http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable)
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, raw)
}

func (n *Node) fetchDelegationSnapshot(ctx context.Context, peerID string, q *dx.SnapshotQuery) ([]byte, *dx.SnapshotResponse, error) {
	if q == nil || q.StatusNode != peerID || q.ReceiverNode != n.cfg.NodeID {
		return nil, nil, errors.New("invalid delegation snapshot query endpoints")
	}
	return fetchAuthorityResponse(ctx, n, peerID, delegationSnapshotPath, q.Domain, q.Issuer, q.RuleID, q, dx.VerifySnapshotResponse)
}
