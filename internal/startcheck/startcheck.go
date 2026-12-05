// Package startcheck holds the two decisions a node makes about what it loaded
// before it starts: whether the encryption key the signed roster gives it is
// one it can still use, and whether every local bearer scope is one the roster
// grants. The daemon applies them as refusals, and `a2a doctor` must give the
// same answer - a doctor that passes a node the daemon will refuse is a gate
// that opens onto a closed door (batch eleven, item 6).
//
// Both callers build the inputs from what they read and call these functions.
// The sentences the operator reads are here too, because "where the daemon
// refuses, doctor fails; where the daemon warns, doctor warns with the same
// words" is only true if the words live in one place.
package startcheck

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
)

// RotationWindow is how long the signed roster may keep naming an encryption
// key this node no longer holds as current but still retains, measured from the
// moment that key was retired. Inside the window the disagreement is a warning
// and a `rotation_pending` state: a rotation takes time, and refusing to start
// mid-rotation would take a node down for doing the right thing. Past the
// window it is a refused start: a permanent warning is a permanent hole,
// because nobody reads warnings forever (Mark's ruling, batch eight).
const RotationWindow = 24 * time.Hour

// KeyState is what this node knows about the encryption key the roster gives
// it: whether it holds the key at all, whether it holds it as a retained key
// rather than as the current one, and when that key was retired.
type KeyState struct {
	Held         bool // the node holds the key (as current or retained)
	Retained     bool // for a held key: it is retained, not the current one
	RetiredAt    time.Time
	RetiredKnown bool   // the retirement time could be read
	CurrentKeyID string // the key the node holds as current, for the sentence
}

// Rotation is the decision about the roster's encryption key for this node.
//   - neither field set: the roster names the key this node holds as current.
//   - Pending: the roster names a retained key, and the window that began when
//     it was retired has not run out: a rotation in progress. Warning is the
//     sentence both callers print.
//   - Fatal: a refused start. The roster names a key this node neither holds
//     nor retains, or a retained one whose window has run out, or a retained
//     one with no retirement time to measure the window from.
type Rotation struct {
	Pending  bool
	KeyID    string
	Since    time.Time
	Deadline time.Time
	Warning  string
	Fatal    string
}

// DecideRotation is the one answer to "may this node start with the encryption
// key the roster gives it". rosterKeyID is the key the roster names, already
// reduced to its fingerprint.
func DecideRotation(rosterSeq uint64, rosterKeyID string, st KeyState, now time.Time) Rotation {
	if !st.Held {
		return Rotation{Fatal: fmt.Sprintf("roster seq %d gives this node encryption key %s, which the node neither holds "+
			"nor retains: messages sealed to it could never be opened", rosterSeq, rosterKeyID)}
	}
	if !st.Retained {
		return Rotation{} // the roster names the current key
	}
	if !st.RetiredKnown {
		return Rotation{Fatal: fmt.Sprintf("roster seq %d gives this node encryption key %s, which it retains but whose "+
			"retirement time cannot be read: the window a rotation is allowed could not be measured, "+
			"so this is treated as one that has run out", rosterSeq, rosterKeyID)}
	}
	elapsed := now.Sub(st.RetiredAt)
	if elapsed >= RotationWindow {
		return Rotation{Fatal: fmt.Sprintf("roster seq %d still gives this node encryption key %s, which was retired %s ago: "+
			"a rotation is allowed %s to reach the signed roster, and this one is past it. Update the roster "+
			"(the key this node holds as current is %s)",
			rosterSeq, rosterKeyID, roundDur(elapsed), roundDur(RotationWindow), st.CurrentKeyID)}
	}
	return Rotation{
		Pending:  true,
		KeyID:    rosterKeyID,
		Since:    st.RetiredAt,
		Deadline: st.RetiredAt.Add(RotationWindow),
		Warning: fmt.Sprintf("the roster names the retained encryption key %s: the rotation has not reached the roster yet "+
			"(retired %s ago, %s left before it must). Messages sealed to it still open, and peers keep sealing to it until the roster is updated",
			rosterKeyID, roundDur(elapsed), roundDur(RotationWindow-elapsed)),
	}
}

// OutOfScope returns one sentence per local bearer scope the roster does not
// give this node.
//
// Three scope forms are legal (docs/design/principals.md):
//   - the legacy operator bearer is always granted, exactly as before;
//   - a human is granted when roster.humans names the id, from any node: a
//     human's home is advisory, never authority;
//   - an agent is granted when roster gives the agent to THIS node. An agent
//     scope that names another node is refused even if that node hosts it,
//     because an agent identity belongs to exactly one node.
func OutOfScope(rosterSeq uint64, nodeID string, humans, granted []string, local []agenttok.Scope) []string {
	humanSet := make(map[string]bool, len(humans))
	for _, h := range humans {
		humanSet[h] = true
	}
	agentSet := make(map[string]bool, len(granted))
	for _, a := range granted {
		agentSet[a] = true
	}
	var out []string
	for _, sc := range local {
		switch sc.Kind {
		case agenttok.KindLegacy:
			// The operator bearer is the identity every node has before any
			// other principal is named. It keeps passing exactly as it did.
			continue
		case agenttok.KindHuman:
			if !humanSet[sc.ID] {
				out = append(out, fmt.Sprintf("a bearer token is scoped to human %q, which roster seq %d does not name "+
					"in roster.humans (it names %s)", sc.ID, rosterSeq, describeNames(humans, "no humans")))
			}
		case agenttok.KindAgent:
			if sc.Node() != "" && sc.Node() != nodeID {
				out = append(out, fmt.Sprintf("a bearer token is scoped to agent %q on node %q, but this node is %q: "+
					"an agent principal belongs to exactly one node", sc.Name(), sc.Node(), nodeID))
				continue
			}
			if !agentSet[sc.Name()] {
				out = append(out, fmt.Sprintf("a bearer token is scoped to agent %q, which roster seq %d does not give this node "+
					"(it gives %s)", sc.Name(), rosterSeq, describeAgents(granted)))
			}
		default:
			out = append(out, fmt.Sprintf("a bearer token names an unknown principal kind %q", sc.Kind))
		}
	}
	return out
}

// UnspokenFor names the agents the roster gives this node that have no local
// bearer token yet. It is a warning in both callers, not a refusal: a
// roster-listed agent with no local token grants nothing and withholds nothing,
// and refusing to start over a token that has not been created yet would take
// the node down for a provisioning step that grants no privilege.
//
// Human scopes are not counted: a person may act from any node, so "this node
// has no token for Mark" is not a gap in the roster's grant.
func UnspokenFor(nodeID string, granted []string, local []agenttok.Scope) []string {
	have := map[string]bool{}
	for _, sc := range local {
		if sc.Kind != agenttok.KindAgent {
			continue
		}
		if sc.Node() != "" && sc.Node() != nodeID {
			continue
		}
		have[sc.Name()] = true
	}
	var missing []string
	for _, a := range granted {
		if !have[a] {
			missing = append(missing, a)
		}
	}
	sort.Strings(missing)
	return missing
}

// UnspokenForSentence is the warning both callers print when UnspokenFor is
// not empty.
func UnspokenForSentence(missing []string) string {
	return fmt.Sprintf("the roster gives this node agent(s) %s with no local bearer token yet; "+
		"they cannot be spoken for until one is created (run/agents/<agent>.token)", strings.Join(missing, ","))
}

func describeAgents(agents []string) string {
	if len(agents) == 0 {
		return "no agents (only the operator)"
	}
	return strings.Join(agents, ",")
}

func describeNames(names []string, empty string) string {
	if len(names) == 0 {
		return empty
	}
	return strings.Join(names, ",")
}

// roundDur renders a duration to the minute: an operator reads "25h3m", not
// "90293.412s".
func roundDur(d time.Duration) string { return d.Round(time.Minute).String() }
