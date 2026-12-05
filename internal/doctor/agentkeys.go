package doctor

// Batch nineteen, part B: what doctor says about per-agent keys.
//
// The migration has three states and doctor must not blur them:
//
//   - an agent with no key of its own is on the host key. That works, and it is
//     the gap per-agent keys exist to close: warn, and name the count.
//   - an agent with a key the roster pins is enrolled, and peers will refuse
//     anything else for it. Pass.
//   - an agent with a key the roster does not pin is enrolled locally but not in
//     the signed document: peers still accept the host key for it, so the
//     protection is not in force. Warn, because a document that promises more
//     than the build is a bug and so is one that promises less than the
//     operator believes.
//
// Two states are failures: a pin the host cannot honour (the roster says peers
// must see a key this node does not hold, so its traffic is refused), and a key
// whose record names another node (a copied data directory). With
// require_agent_keys set, an agent still on the host key is a failure too.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func checkAgentKeys(rep *Report, cfg *config.Config, dataDir string, rs *roster.Store) {
	name := "agent_keys"
	if cfg == nil {
		rep.add(name, Unknown, "no config, so this node's agent scope is unknown")
		return
	}
	if rs == nil {
		rep.add(name, Unknown, "no verified roster to compare this host's agent keys with")
		return
	}
	cur, _ := rs.Current()
	if cur == nil {
		rep.add(name, Unknown, "no roster is installed")
		return
	}
	nd, ok := cur.Lookup(cfg.NodeID)
	if !ok {
		rep.add(name, Fail, "node %q is not in roster seq %d", cfg.NodeID, cur.Seq)
		return
	}
	local, err := identity.AgentKeys(dataDir)
	if err != nil {
		rep.add(name, Fail, "the agent keys cannot be listed: %v", err)
		return
	}
	byAgent := map[string]identity.AgentKeyInfo{}
	for _, k := range local {
		byAgent[k.Agent] = k
	}

	var problems, warnings []string
	onHost := 0
	enrolled := 0
	agents := append([]string{}, nd.Agents...)
	sort.Strings(agents)
	for _, a := range agents {
		k, has := byAgent[a]
		pin, pinned := nd.AgentKey(a)
		switch {
		case has && pinned:
			if pub, err := identity.ParseSignKey(pin); err != nil || identity.Fingerprint(pub) != k.KeyID {
				problems = append(problems, fmt.Sprintf("agent %q: the roster pins %s but this host holds %s: every peer will refuse its traffic",
					a, shortKey(pin), shortKey(k.KeyID)))
				continue
			}
			enrolled++
		case has && !pinned:
			warnings = append(warnings, fmt.Sprintf("agent %q has a key of its own but the roster does not pin it (peers still accept the host key for it)", a))
		case !has && pinned:
			problems = append(problems, fmt.Sprintf("agent %q: the roster pins %s and this host holds no key for it: its traffic cannot be signed as the roster says",
				a, shortKey(pin)))
		default:
			onHost++
		}
	}
	// A key for an agent the roster does not give this node, or a key that was
	// created on another node, is a claim the signed document does not support.
	var extra []string
	for agent, k := range byAgent {
		if !nd.HasAgent(agent) {
			extra = append(extra, agent)
		}
		if err := identity.CheckAgentKeyOwnership(k, cfg.NodeID); err != nil {
			problems = append(problems, fmt.Sprintf("agent %q: %v", agent, err))
		}
	}
	sort.Strings(extra)
	for _, a := range extra {
		problems = append(problems, fmt.Sprintf("this host holds a key for agent %q, which roster seq %d does not give node %q", a, cur.Seq, cfg.NodeID))
	}

	switch {
	case len(problems) > 0:
		rep.add(name, Fail, "%s", strings.Join(problems, "; "))
	case onHost > 0 && cfg.RequireAgentKeys:
		rep.add(name, Fail, "%d agent(s) still on the host key and require_agent_keys is set: %s",
			onHost, onHostKeyList(nd, byAgent))
	case onHost > 0:
		msg := fmt.Sprintf("%d agent(s) still on the host key: %s (enrol each with a2a agent keygen --agent <id>)",
			onHost, onHostKeyList(nd, byAgent))
		if len(warnings) > 0 {
			msg += "; " + strings.Join(warnings, "; ")
		}
		rep.add(name, Warn, "%s", msg)
	case len(warnings) > 0:
		rep.add(name, Warn, "%s", strings.Join(warnings, "; "))
	case len(agents) == 0:
		rep.add(name, Pass, "roster seq %d gives this node no agents, so nothing needs a key of its own", cur.Seq)
	default:
		rep.add(name, Pass, "%d enrolled agent(s) sign with their own keys, every one pinned in roster seq %d", enrolled, cur.Seq)
	}
}

func onHostKeyList(nd *roster.Node, byAgent map[string]identity.AgentKeyInfo) string {
	var out []string
	for _, a := range nd.Agents {
		if _, has := byAgent[a]; !has {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func shortKey(id string) string {
	if len(id) > 23 {
		return id[:23] + "..."
	}
	if id == "" {
		return "(none)"
	}
	return id
}
