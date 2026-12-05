package roster

// Batch nineteen, part B, item 4: the roster's agent scope is where a key is
// pinned, so the scope must refuse a pin that cannot be honoured:
//
//   - a pin for an agent the node does not list (nobody could carry it);
//   - a pin that is not an Ed25519 key;
//   - a pin equal to the node's own host key (which would say "this agent is
//     the host", the thing per-agent keys exist to stop).
//
// Removing an agent from the scope is also the revocation path: its key is not
// in the scope any more, so no peer will accept it for that node.

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
)

func agentScopeRoster(t *testing.T, k map[string]string, agents ...string) *Roster {
	t.Helper()
	_, hostSK, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostPub := hostSK.Public().(ed25519.PublicKey)
	return &Roster{Nodes: []Node{{
		ID: "a", SignKey: identity.SignKeyString(hostPub),
		Agents:    agents,
		AgentKeys: k,
	}}}
}

func TestAgentKeyPinsMustBeCarryable(t *testing.T) {
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub := sk.Public().(ed25519.PublicKey)

	// A pin for a listed agent, not the host key: accepted.
	r := agentScopeRoster(t, map[string]string{"claude": identity.SignKeyString(agentPub)}, "claude")
	if err := CheckAgents(r); err != nil {
		t.Fatalf("a valid pin was refused: %v", err)
	}

	// A pin for an agent the node does not list.
	r = agentScopeRoster(t, map[string]string{"claude": identity.SignKeyString(agentPub)})
	if err := CheckAgents(r); err == nil || !strings.Contains(err.Error(), "does not name") {
		t.Fatalf("a pin for an unlisted agent was %v", err)
	}

	// A pin that is not a key.
	r = agentScopeRoster(t, map[string]string{"claude": "not-a-key"}, "claude")
	if err := CheckAgents(r); err == nil {
		t.Fatalf("a pin that is not an Ed25519 key was accepted")
	}

	// A pin equal to the host key.
	r = agentScopeRoster(t, map[string]string{}, "claude")
	r.Nodes[0].AgentKeys["claude"] = r.Nodes[0].SignKey
	if err := CheckAgents(r); err == nil || !strings.Contains(err.Error(), "host key") {
		t.Fatalf("a pin equal to the host key was %v", err)
	}
}

func TestRemovingAnAgentFromTheScopeRevokesItsKey(t *testing.T) {
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := identity.SignKeyString(sk.Public().(ed25519.PublicKey))
	r := agentScopeRoster(t, map[string]string{"claude": key}, "claude", "codex")
	nd := r.Nodes[0]
	if pin, ok := nd.AgentKey("claude"); !ok || pin != key {
		t.Fatalf("the pin is not readable: %q %v", pin, ok)
	}
	// Revocation: the agent leaves the scope (and its pin with it). Peers check
	// HasAgent first, so its key is refused for that node and the other agent's
	// is untouched.
	nd.Agents = []string{"codex"}
	nd.AgentKeys = map[string]string{}
	if nd.HasAgent("claude") {
		t.Fatalf("the removed agent is still in the scope")
	}
	if _, ok := nd.AgentKey("claude"); ok {
		t.Fatalf("the removed agent still has a pin")
	}
	if !nd.HasAgent("codex") {
		t.Fatalf("removing one agent removed the other")
	}
}
