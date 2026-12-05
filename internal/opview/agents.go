package opview

// Batch nineteen, part B: the operator's view of one host's agents and the keys
// they sign with. Built once, so the daemon and the direct-read fallback cannot
// disagree, and answered by the daemon (GET /local/v1/agents) because the daemon
// is the process that holds the keys.
//
// One row per agent this host could speak as: the roster's agent scope for this
// node, the local bearer tokens, and the agent keys on disk - the union, so an
// agent that exists in only one of the three is visible rather than silently
// absent. Each row says whether the agent has a key of its own, since when, and
// whether that key is pinned in the signed roster (which is what a peer checks).

import (
	"fmt"
	"sort"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// AgentView is one agent of this host.
type AgentView struct {
	Agent string `json:"agent"`
	// HasKey is whether this host holds a signing key for the agent.
	HasKey bool   `json:"has_key"`
	KeyID  string `json:"key_id,omitempty"`
	Since  string `json:"since,omitempty"`
	// Pinned is whether the roster pins that key in this node's agent scope.
	Pinned    bool   `json:"pinned"`
	PinnedKey string `json:"pinned_key,omitempty"`
	// InRoster is whether the roster gives this node the agent at all.
	InRoster bool `json:"in_roster"`
	// HasToken is whether a local bearer token is scoped to the agent.
	HasToken bool `json:"has_token"`
	// OnHostKey is true when the agent has no key of its own: its traffic is
	// signed by the host key (the migration path).
	OnHostKey bool   `json:"on_host_key"`
	Note      string `json:"note,omitempty"`
}

// AgentsView is the whole answer.
type AgentsView struct {
	Node             string      `json:"node"`
	RosterSeq        uint64      `json:"roster_seq,omitempty"`
	RequireAgentKeys bool        `json:"require_agent_keys"`
	Agents           []AgentView `json:"agents"`
	// OnHostKey is how many agents are still signed by the host key: the
	// number doctor reports and the number require_agent_keys would start
	// refusing.
	OnHostKey int `json:"on_host_key"`
}

// Agents builds the view from the data directory: no writes, no daemon needed.
func Agents(dataDir string) (AgentsView, error) {
	v := AgentsView{Agents: []AgentView{}}
	cfg, err := config.Load(dataDir)
	if err != nil {
		return v, err
	}
	v.Node = cfg.NodeID
	v.RequireAgentKeys = cfg.RequireAgentKeys

	keys := map[string]bool{}
	if tokens, err := agenttok.List(dataDir); err == nil {
		for _, a := range tokens {
			// The operator's credential is the host itself, not an agent that
			// could have a key of its own.
			if a == agenttok.OperatorAgent {
				continue
			}
			keys[a] = true
		}
	}
	var pins map[string]string
	var inScope []string
	if kr, err := cfg.Keyring(); err == nil {
		if rs, err := roster.OpenStoreReadOnly(dataDir, kr); err == nil {
			if cur, _ := rs.Current(); cur != nil {
				v.RosterSeq = cur.Seq
				if nd, ok := cur.Lookup(cfg.NodeID); ok {
					inScope = nd.Agents
					pins = nd.AgentKeys
				}
			}
		}
	}
	localKeys, err := identity.AgentKeys(dataDir)
	if err != nil {
		return v, err
	}
	local := map[string]identity.AgentKeyInfo{}
	for _, k := range localKeys {
		local[k.Agent] = k
	}

	seen := map[string]bool{}
	add := func(agent string) *AgentView {
		if seen[agent] {
			for i := range v.Agents {
				if v.Agents[i].Agent == agent {
					return &v.Agents[i]
				}
			}
		}
		seen[agent] = true
		v.Agents = append(v.Agents, AgentView{Agent: agent})
		return &v.Agents[len(v.Agents)-1]
	}
	for _, a := range inScope {
		add(a)
	}
	for a := range keys {
		add(a)
	}
	for a := range local {
		add(a)
	}
	for i := range v.Agents {
		row := &v.Agents[i]
		row.InRoster = contains(inScope, row.Agent)
		row.HasToken = keys[row.Agent]
		if k, ok := local[row.Agent]; ok {
			row.HasKey, row.KeyID, row.Since = true, k.KeyID, k.CreatedAt
			if k.Node != "" && k.Node != cfg.NodeID {
				row.Note = fmt.Sprintf("this key was created on node %s, not on %s", k.Node, cfg.NodeID)
			}
		} else {
			row.OnHostKey = true
			v.OnHostKey++
		}
		if pin, ok := pins[row.Agent]; ok && pin != "" {
			row.Pinned = true
			row.PinnedKey = pin
			if row.HasKey {
				if pub, err := identity.ParseSignKey(pin); err == nil && identity.Fingerprint(pub) != row.KeyID {
					row.Note = "the local key is NOT the key the roster pins for this agent: peers will refuse its traffic"
				}
			} else {
				row.Note = "the roster pins a key for this agent but this host holds none: its traffic cannot be signed as that agent"
			}
		}
		if !row.InRoster {
			row.Note = "the roster does not give this node this agent: its traffic is refused by peers"
		}
	}
	sort.Slice(v.Agents, func(i, j int) bool { return v.Agents[i].Agent < v.Agents[j].Agent })
	return v, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
