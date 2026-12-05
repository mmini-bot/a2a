package daemon

// Batch nineteen, part B: the signing side of per-agent keys.
//
// The host key used to sign every envelope this node sent, whatever agent the
// envelope named. A tenant process on a shared host could therefore ask for a
// signature as another agent, and the signature was indistinguishable from a
// legitimate one. Now:
//
//   - an agent with a key of its own on this host signs its own envelopes, and
//     the envelope's key id is that agent key's fingerprint;
//   - an agent with no key yet is still signed by the host key, so an existing
//     host keeps working (the migration path);
//   - with config require_agent_keys set, that fallback is refused and the
//     refusal says how to enrol the agent.
//
// The receiver's side is in validateInbound: a key the roster pins for an agent
// is the only key accepted for that agent, so the host key cannot speak for an
// agent whose key is enrolled.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
)

// agentKeys caches the agent keys loaded from the data directory, so a key
// created through the running daemon is used by the next send without a
// restart.
type agentKeyCache struct {
	mu   sync.Mutex
	keys map[string]*identity.AgentKey
}

// ErrAgentKeyMissing is what the signing path returns when this node requires
// agent keys and the agent has none of its own: the send is refused, and the
// sentence says how to enrol.
var ErrAgentKeyMissing = errors.New("agent key missing")

// isHostIdentity reports whether an envelope's from_agent names the host itself
// rather than an agent on it: no agent (receipts, host traffic) or the operator,
// whose credential *is* the host key. Those are not agents that could have a key
// of their own, and the roster's agent scope does not govern them.
func isHostIdentity(agent string) bool {
	return agent == "" || agent == agenttok.OperatorAgent
}

// signerFor returns the key and key id that sign for agent on this node.
func (n *Node) signerFor(agent string) (ed25519.PrivateKey, string, error) {
	host := n.keys.Sign
	hostID := n.keys.KeyID()
	if isHostIdentity(agent) {
		return host, hostID, nil
	}
	if err := n.loadAgentKeys(); err != nil {
		return nil, "", err
	}
	n.agentKeyMu.Lock()
	k, ok := n.agentKeys[agent]
	unbound := n.agentKeyErrs[agent]
	n.agentKeyMu.Unlock()
	if ok {
		return k.Sign, k.KeyID(), nil
	}
	if unbound != nil {
		// The host has a key file for this agent and it cannot be bound to it.
		// Falling back to the host key would sign as the agent on evidence the
		// record contradicts, so the send is refused and the loader's sentence
		// (which names both sides) is what the caller sees.
		return nil, "", unbound
	}
	if n.cfg != nil && n.cfg.RequireAgentKeys {
		return nil, "", fmt.Errorf("%w: %s", ErrAgentKeyMissing, identity.DescribeMissingKey(agent))
	}
	return host, hostID, nil
}

// loadAgentKeys refreshes the cache from disk.
func (n *Node) loadAgentKeys() error {
	if n.agentKeyMu.TryLock() == false {
		// Someone is loading it; use what is there.
		return nil
	}
	defer n.agentKeyMu.Unlock()
	infos, err := identity.AgentKeys(n.dataDir)
	if err != nil {
		return err
	}
	if n.agentKeys == nil {
		n.agentKeys = map[string]*identity.AgentKey{}
	}
	if n.agentKeyErrs == nil {
		n.agentKeyErrs = map[string]error{}
	}
	for _, info := range infos {
		if _, ok := n.agentKeys[info.Agent]; ok {
			continue
		}
		k, err := identity.LoadAgentKey(n.dataDir, info.Agent)
		if err != nil {
			// A key file that exists and cannot be bound to its agent is a
			// refusal for that agent, remembered so the signing path cannot
			// quietly fall back to the host key (batch twenty, item 6). A key
			// that is simply absent is not an error here: that is the
			// migration path.
			if !os.IsNotExist(err) {
				n.agentKeyErrs[info.Agent] = err
			}
			continue // reported by `a2a agent list` and doctor as well
		}
		delete(n.agentKeyErrs, info.Agent)
		n.agentKeys[info.Agent] = k
	}
	return nil
}

// forgetAgentKey drops a cached key (used when an operator retires one).
func (n *Node) forgetAgentKey(agent string) {
	n.agentKeyMu.Lock()
	delete(n.agentKeys, agent)
	delete(n.agentKeyErrs, agent)
	n.agentKeyMu.Unlock()
}

// agentScopeCheck refuses a signature for an agent the roster does not give the
// sending node, and enforces a pinned agent key. It is the receiving half of
// the rule: the host key may still speak for an agent with no key, but not for
// one whose key is enrolled, and never for an agent the roster does not name.
func agentScopeCheck(rn agentScopeRoster, from, agent string) (key ed25519.PublicKey, pinned bool, reason string) {
	if !rn.HasAgent(agent) {
		return nil, false, "unknown_agent"
	}
	if pinnedRaw, ok := rn.AgentKey(agent); ok {
		pub, err := identity.ParseSignKey(pinnedRaw)
		if err != nil {
			return nil, false, "agent_key_unreadable"
		}
		return pub, true, ""
	}
	return nil, false, ""
}

// agentScopeRoster is the part of a roster node the rule needs, kept narrow so
// the check is testable without a whole roster.
type agentScopeRoster interface {
	HasAgent(agent string) bool
	AgentKey(agent string) (string, bool)
}

// agentKeySentence is what doctor and `a2a agent list` say about one agent.
func agentKeySentence(agent, keyID string, pinned bool) string {
	switch {
	case keyID == "":
		return fmt.Sprintf("%s: on the host key (no key of its own; enrol with a2a agent keygen --agent %s)", agent, agent)
	case pinned:
		return fmt.Sprintf("%s: agent key %s, pinned in the roster", agent, keyID)
	default:
		return fmt.Sprintf("%s: agent key %s, NOT pinned in the roster (peers still accept the host key for it)", agent, keyID)
	}
}

// apiAgents is GET /local/v1/agents: the operator's view of this host's agents
// and the keys they sign with.
func (n *Node) apiAgents(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a agent list"); err != nil {
		return nil, err
	}
	v, err := opview.Agents(n.dataDir)
	if err != nil {
		return nil, apiErr(localapi.CodeInternal, "%v", err)
	}
	return v, nil
}

// apiAgentKeygen is POST /local/v1/agents/keygen. Enrolment is explicit: the
// agent must be one the signed roster gives this node, and an existing key is
// never replaced.
func (n *Node) apiAgentKeygen(r *http.Request) (any, error) {
	if err := operatorOnly(r, "a2a agent keygen"); err != nil {
		return nil, err
	}
	var req localapi.AgentKeygenRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Agent == "" {
		return nil, apiErr(localapi.CodeBadRequest, "agent is empty")
	}
	if !identity.ValidAgentName(req.Agent) {
		return nil, apiErr(localapi.CodeBadRequest, "%q is not an agent name", req.Agent)
	}
	if rn, ok := n.rosterNode(n.cfg.NodeID); ok {
		if !rn.HasAgent(req.Agent) {
			return nil, apiErr(localapi.CodeConflict,
				"the roster does not give this node the agent %q: add it to this node's agent scope in a signed roster first", req.Agent)
		}
	} else {
		return nil, apiErr(localapi.CodeConflict, "this node is not in the current roster: nothing may be enrolled for it")
	}
	k, err := identity.CreateAgentKey(n.dataDir, n.cfg.NodeID, req.Agent)
	if err != nil {
		return nil, apiErr(localapi.CodeConflict, "%v", err)
	}
	n.forgetAgentKey(req.Agent)
	if err := n.loadAgentKeys(); err != nil {
		n.log.Warn("the new agent key could not be loaded into the running cache", "agent", req.Agent, "err", err.Error())
	}
	n.log.Info("agent key enrolled", "agent", req.Agent, "key_id", k.KeyID(), "path", identity.AgentKeyPath(n.dataDir, req.Agent))
	return &localapi.AgentKeygenResponse{
		Agent: req.Agent, KeyID: k.KeyID(),
		SignKey: identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey)),
		Since:   k.CreatedAt,
		Note:    "peers accept this key only once the signed roster pins it in this node's agent_keys; until then the host key still signs for the agent",
	}, nil
}
