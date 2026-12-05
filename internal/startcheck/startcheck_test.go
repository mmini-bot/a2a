package startcheck

// Slice 2 of the principals design: the start-up scope check now has two roster
// sections to consult. A human must be in roster.humans (home is advisory); an
// agent must be granted to THIS node; the legacy operator bearer always passes.

import (
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/agenttok"
)

func TestScopeCheckLegacyOperatorAlwaysPasses(t *testing.T) {
	local := []agenttok.Scope{{Kind: agenttok.KindLegacy, ID: agenttok.OperatorAgent}}
	if out := OutOfScope(9, "a", nil, nil, local); len(out) != 0 {
		t.Fatalf("the legacy operator bearer was refused on an empty roster: %v", out)
	}
}

func TestScopeCheckHumanIsGrantedFromAnyNode(t *testing.T) {
	// Mark's home is "z", and this node is "a": home is advisory, never
	// authority, so the bearer is legal here.
	local := []agenttok.Scope{{Kind: agenttok.KindHuman, ID: "mark"}}
	if out := OutOfScope(9, "a", []string{"mark"}, nil, local); len(out) != 0 {
		t.Fatalf("a human named by the roster was refused: %v", out)
	}
}

func TestScopeCheckUnknownHumanIsRefusedAndNamesTheSection(t *testing.T) {
	local := []agenttok.Scope{{Kind: agenttok.KindHuman, ID: "jane"}}
	out := OutOfScope(9, "a", []string{"mark"}, nil, local)
	if len(out) != 1 {
		t.Fatalf("want one refusal, got %v", out)
	}
	for _, want := range []string{"jane", "roster.humans", "mark"} {
		if !strings.Contains(out[0], want) {
			t.Errorf("refusal %q does not mention %q", out[0], want)
		}
	}
}

func TestScopeCheckAgentForThisNode(t *testing.T) {
	local := []agenttok.Scope{{Kind: agenttok.KindAgent, ID: "a/responder"}}
	if out := OutOfScope(9, "a", nil, []string{"responder"}, local); len(out) != 0 {
		t.Fatalf("an agent this node is granted was refused: %v", out)
	}
	// The pre-principals file records no node; it is this node's agent.
	bare := []agenttok.Scope{{Kind: agenttok.KindAgent, ID: "responder"}}
	if out := OutOfScope(9, "a", nil, []string{"responder"}, bare); len(out) != 0 {
		t.Fatalf("a legacy agent token was refused: %v", out)
	}
}

func TestScopeCheckUnknownAgentIsRefusedAndNamesWhatIsGranted(t *testing.T) {
	local := []agenttok.Scope{{Kind: agenttok.KindAgent, ID: "a/nobody"}}
	out := OutOfScope(9, "a", nil, []string{"responder"}, local)
	if len(out) != 1 {
		t.Fatalf("want one refusal, got %v", out)
	}
	for _, want := range []string{"nobody", "responder", "does not give this node"} {
		if !strings.Contains(out[0], want) {
			t.Errorf("refusal %q does not mention %q", out[0], want)
		}
	}
}

func TestScopeCheckAgentOnAnotherNodeIsRefused(t *testing.T) {
	local := []agenttok.Scope{{Kind: agenttok.KindAgent, ID: "b/responder"}}
	out := OutOfScope(9, "a", nil, []string{"responder"}, local)
	if len(out) != 1 {
		t.Fatalf("an agent scope naming another node was accepted: %v", out)
	}
	for _, want := range []string{`agent "responder"`, `on node "b"`, "exactly one node", `"a"`} {
		if !strings.Contains(out[0], want) {
			t.Errorf("refusal %q does not mention %q", out[0], want)
		}
	}
}

func TestUnspokenForIgnoresHumansAndOtherNodesAgents(t *testing.T) {
	local := []agenttok.Scope{
		{Kind: agenttok.KindLegacy, ID: agenttok.OperatorAgent},
		{Kind: agenttok.KindHuman, ID: "mark"},
		{Kind: agenttok.KindAgent, ID: "a/claude"},
		{Kind: agenttok.KindAgent, ID: "b/responder"},
	}
	got := UnspokenFor("a", []string{"claude", "responder"}, local)
	if len(got) != 1 || got[0] != "responder" {
		t.Fatalf("UnspokenFor = %v, want [responder]: only this node's agents are counted", got)
	}
}
