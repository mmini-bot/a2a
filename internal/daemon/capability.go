package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

const capabilityPath = "/v1/delegation/capabilities"

// loadDelegationPolicy authenticates the checkpointed policy chain at startup
// and returns one immutable snapshot. Runtime policy updates require a restart;
// never trust a later on-disk head without checkpoint validation.
func loadDelegationPolicy(dataDir string, cfg *config.Config, keys *identity.Keys) (*delegationpolicy.Policy, error) {
	if !cfg.DelegationPolicyEnabled {
		return nil, nil
	}
	pub, err := cfg.PolicyPublicKey()
	if err != nil {
		return nil, err
	}
	s, err := delegationpolicy.OpenStore(filepath.Join(dataDir, "state", "delegation-policy"), filepath.Join(dataDir, "protected", "delegation-policy.head"), keys.Sign, pub)
	if err != nil {
		return nil, err
	}
	adminDir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	_, dirErr := os.Stat(adminDir)
	_, cpErr := os.Stat(adminCP)
	adminExists := dirErr == nil && cpErr == nil
	manifestExists := false
	if _, merr := os.Stat(filepath.Join(dataDir, "protected", "provisioning.json")); merr == nil {
		manifestExists = true
	}
	if adminExists || manifestExists {
		if !adminExists {
			return nil, errors.New("missing admin audit store for policy chain audit")
		}
		audit, aerr := delegationadminaudit.Open(adminDir, adminCP, keys.Sign)
		if aerr != nil {
			return nil, aerr
		}
		verr := s.VerifyPolicyChainAudit(audit)
		aerr = audit.Close()
		if verr != nil {
			return nil, fmt.Errorf("delegation policy chain audit: %w", verr)
		}
		if aerr != nil {
			return nil, aerr
		}
	}
	p, err := s.VerifiedHead()
	if err != nil || p == nil {
		return nil, errors.New("missing delegation policy head")
	}
	return p, nil
}

func (n *Node) policyRosterCurrent() bool {
	if n == nil || n.rs == nil || n.delegationPolicy == nil {
		return false
	}
	current, raw := n.rs.Current()
	seq := n.rs.Seq()
	if current == nil || len(raw) == 0 || seq == 0 || seq > 1<<53-1 || current.Seq != seq {
		return false
	}
	digest, err := roster.Hash(raw)
	if err != nil {
		return false
	}
	policy := n.delegationPolicy
	if int64(seq) == policy.RosterSeq && digest == policy.RosterDigest {
		return true
	}
	if policy.RosterSeq <= 0 || int64(seq) <= policy.RosterSeq {
		return false
	}
	// A pure renewal keeps the pinned policy usable only when the pinned
	// roster from authenticated history still hashes to the policy digest and
	// differs from the current roster only in envelope fields.
	pinnedRaw, err := n.rs.Get(uint64(policy.RosterSeq))
	if err != nil {
		return false
	}
	pinnedDigest, err := roster.Hash(pinnedRaw)
	if err != nil || pinnedDigest != policy.RosterDigest {
		return false
	}
	pinned, err := roster.Parse(pinnedRaw)
	if err != nil || pinned.Seq != uint64(policy.RosterSeq) {
		return false
	}
	same, err := roster.SameContent(pinnedRaw, raw)
	return err == nil && same
}

func (n *Node) handleDelegationCapabilities(w http.ResponseWriter, r *http.Request, peerID string, body []byte, f *auth.Fields) {
	const maxSeq = 1<<53 - 1
	unavailable := func() { http.Error(w, "delegation_unavailable", http.StatusServiceUnavailable) }
	badQuery := func() { http.Error(w, "bad_query", http.StatusBadRequest) }
	if !n.delegationAllowsNormalEndpoint() || n.protection == nil || n.delegationPolicy == nil {
		unavailable()
		return
	}
	selector := n.protection.selector.Load()
	q, err := delegationexchange.ParseCapabilityQuery(body)
	if err != nil || q.From != peerID || q.To != n.cfg.NodeID {
		badQuery()
		return
	}
	policy := n.delegationPolicy
	if policy.Seq <= 0 || policy.Seq > maxSeq || policy.RosterSeq <= 0 || policy.RosterSeq > maxSeq {
		unavailable()
		return
	}
	pd, err := policy.Digest()
	if err != nil {
		unavailable()
		return
	}
	if q.Domain != policy.Domain {
		badQuery()
		return
	}

	if !n.policyRosterCurrent() {
		http.Error(w, "stale_heads", http.StatusServiceUnavailable)
		return
	}
	state, err := selector.Resolve(q.Operation, q.MessageKind, q.RepresentedAgent, q.DestinationAgent)
	if err != nil {
		badQuery()
		return
	}
	fresh := "fresh"
	if state == delegationprotection.RequiredBounded {
		fresh = "bounded"
	}
	issued, err := ids.Parse(policy.IssuedAt)
	if err != nil || ids.Format(issued) != policy.IssuedAt {
		unavailable()
		return
	}
	expiry, err := ids.Parse(policy.NotAfter)
	now := time.Now().UTC()
	if err != nil || ids.Format(expiry) != policy.NotAfter || !now.Before(expiry) || issued.After(now.Add(2*time.Second)) {
		unavailable()
		return
	}
	end := now.Add(delegationexchange.MaxCapabilityLifetime)
	if expiry.Before(end) {
		end = expiry
	}
	requestDigest, err := q.Digest()
	if err != nil {
		badQuery()
		return
	}
	c := delegationexchange.Capability{
		V: 1, Type: delegationexchange.CapabilityType, Domain: q.Domain,
		RequesterNode: q.From, ReceiverNode: q.To, Challenge: q.Challenge, RequestDigest: requestDigest,
		SubjectAgent: q.SubjectAgent, RepresentedAgent: q.RepresentedAgent, Operation: q.Operation,
		MessageKind: q.MessageKind, DestinationAgent: q.DestinationAgent,
		ProtocolVersions: []int64{1}, CredentialVersions: []int64{2}, Freshness: []string{fresh}, Protection: string(state),
		RosterSeq: policy.RosterSeq, RosterDigest: policy.RosterDigest, PolicySeq: policy.Seq, PolicyDigest: pd,
		IssuedAt: ids.Format(now), NotAfter: ids.Format(end), KeyID: n.keys.KeyID(),
	}
	signed, err := delegationexchange.SignCapability(&c, n.keys.Sign)
	if err != nil {
		unavailable()
		return
	}
	n.writeSigned(w, r, peerID, f.Nonce, signed)
}

func (n *Node) fetchDelegationCapability(ctx context.Context, peerID string, q *delegationexchange.CapabilityQuery) ([]byte, *delegationexchange.Capability, error) {
	p, ok := n.peer(peerID)
	if !ok {
		return nil, nil, fmt.Errorf("unknown peer %q", peerID)
	}
	if q == nil || q.From != n.cfg.NodeID || q.To != peerID {
		return nil, nil, errors.New("invalid capability query endpoints")
	}
	if _, err := q.Digest(); err != nil {
		return nil, nil, err
	}
	body, err := json.Marshal(q)
	if err != nil {
		return nil, nil, err
	}
	raw, err := n.call(ctx, p, http.MethodPost, capabilityPath, body)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch delegation capability: %w", err)
	}
	pub, err := n.signKey(peerID)
	if err != nil {
		return nil, nil, err
	}
	c, err := delegationexchange.VerifyCapability(raw, pub)
	if err != nil {
		return nil, nil, err
	}
	if err := c.CheckBindings(q); err != nil {
		return nil, nil, err
	}
	return raw, c, nil
}
