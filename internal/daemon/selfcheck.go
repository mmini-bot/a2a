package daemon

// Start-up identity check (SPEC 3, review finding 19, step one).
//
// The daemon loads several things that the signed roster also says something
// about: its signing key, its TLS certificate (pinned by SPKI in the roster),
// its encryption key, and - now - which agents it bears tokens for. Loading a
// roster and then running with material that disagrees with it is how a node
// ends up answering for a key nobody signed, accepting a message sealed to a
// key it does not have, or serving an agent the roster never gave it.
//
// A mismatch is a refused start (exit 78), not a warning: a node that starts in
// spite of the disagreement runs in a state no signed document describes, and
// its operator would be told about it only in a log line nobody reads.

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/startcheck"
)

// identityProblems returns everything about this node's loaded material that
// disagrees with the current roster. An empty result means the node may start.
func (n *Node) identityProblems(r *roster.Roster) []string {
	var out []string
	node, ok := r.Lookup(n.cfg.NodeID)
	if !ok {
		// Unreachable in practice: Run refuses earlier. Kept so the check is
		// complete on its own.
		return []string{fmt.Sprintf("node %q is not in roster seq %d", n.cfg.NodeID, r.Seq)}
	}
	if got := identity.SignKeyString(n.keys.Sign.Public().(ed25519.PublicKey)); got != node.SignKey {
		out = append(out, fmt.Sprintf("the loaded signing key is %s but roster seq %d gives this node %s: "+
			"every peer would refuse this node's requests", got, r.Seq, node.SignKey))
	}
	if n.keys.SPKI != node.TLSSPKI {
		out = append(out, fmt.Sprintf("the loaded TLS certificate has SPKI %s but roster seq %d pins %s: "+
			"every peer's pinned client would refuse this listener", n.keys.SPKI, r.Seq, node.TLSSPKI))
	}
	if node.EncKey != "" {
		pending, fatal := n.encryptionRotation(r)
		switch {
		case fatal != "":
			out = append(out, fatal)
		case pending != nil:
			n.setRotation(pending)
		default:
			n.setRotation(nil)
		}
	}
	out = append(out, n.scopeProblems(r)...)
	return out
}

// RotationWindow is how long the signed roster may keep naming an encryption
// key this node no longer holds as current but still retains. The number and
// the decision live in package startcheck, which `a2a doctor` calls too, so the
// warning the daemon logs and the warning doctor prints are one answer.
const RotationWindow = startcheck.RotationWindow

// encryptionRotation says what the roster's encryption key for this node means,
// as the shared decision (startcheck.DecideRotation) sees it.
//   - nil, "": the roster names the key this node holds as current.
//   - pending, "": the roster names a retained key inside its rotation window.
//   - nil, problem: a refused start - a key the node neither holds nor
//     retains, a retained one past its window, or one whose retirement time
//     cannot be measured.
func (n *Node) encryptionRotation(r *roster.Roster) (*localapi.RotationPending, string) {
	d := n.encryptionDecision(r)
	if d.Fatal != "" {
		return nil, d.Fatal
	}
	if d.Pending {
		return &localapi.RotationPending{EncKey: d.KeyID, Since: ids.Format(d.Since), Deadline: ids.Format(d.Deadline)}, ""
	}
	return nil, ""
}

// encryptionDecision is the decision itself, with the sentence to print.
func (n *Node) encryptionDecision(r *roster.Roster) startcheck.Rotation {
	node, ok := r.Lookup(n.cfg.NodeID)
	if !ok || node.EncKey == "" {
		return startcheck.Rotation{}
	}
	wantID := identity.Fingerprint(mustParseEncPublic(node.EncKey))
	return startcheck.DecideRotation(r.Seq, wantID, n.keyState(wantID), time.Now())
}

// keyState is what this node knows about the encryption key the roster names:
// whether it holds it at all, whether it is retained rather than current, and
// when it was retired.
func (n *Node) keyState(keyID string) startcheck.KeyState {
	st := startcheck.KeyState{CurrentKeyID: n.currentEncID()}
	_, retained, held := n.encryptionKey(keyID)
	st.Held, st.Retained = held, retained
	if held && retained {
		st.RetiredAt, st.RetiredKnown = n.retiredAt(keyID)
	}
	return st
}

// noteRotation refreshes the reported rotation state after a roster install
// (SPEC 9). It never refuses anything - the refusal belongs to the next start -
// so a live node's status never claims a rotation is in progress when the roster
// has already caught up.
func (n *Node) noteRotation(r *roster.Roster) {
	if r == nil {
		return
	}
	d := n.encryptionDecision(r)
	switch {
	case d.Fatal != "":
		n.log.Warn("the roster and this node's encryption key still disagree; the next start will refuse",
			"roster_seq", r.Seq, "problem", d.Fatal)
		n.setRotation(nil)
	case d.Pending:
		n.log.Warn(d.Warning, "roster", d.KeyID, "retired", ids.Format(d.Since), "deadline", ids.Format(d.Deadline), "roster_seq", r.Seq)
		n.setRotation(&localapi.RotationPending{EncKey: d.KeyID, Since: ids.Format(d.Since), Deadline: ids.Format(d.Deadline)})
	default:
		n.setRotation(nil)
	}
}

// setRotation publishes the rotation state the status output reports.
func (n *Node) setRotation(p *localapi.RotationPending) {
	n.mu.Lock()
	n.rotation = p
	n.mu.Unlock()
}

// RotationPending is the rotation state for the status output, or nil.
func (n *Node) RotationPending() *localapi.RotationPending {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rotation
}

// retiredAt is when the key named keyID was retired, from the key history.
func (n *Node) retiredAt(keyID string) (time.Time, bool) {
	if n.enc == nil {
		return time.Time{}, false
	}
	return n.enc.RetiredAt(keyID)
}

func (n *Node) currentEncID() string {
	if n.enc != nil {
		return n.enc.CurrentID()
	}
	if n.keys == nil || n.keys.Enc == nil {
		return ""
	}
	return identity.Fingerprint(n.keys.Enc.PublicKey().Bytes())
}

// scopeProblems compares the local bearer scopes with the agents the roster
// gives this node.
//
// One direction is a refusal: a local token scoped to an agent the roster does
// not give this node claims an identity the signed document never granted. The
// other direction is a warning: a roster-listed agent with no local token
// grants nothing and withholds nothing, and refusing to start over a token
// that has not been created yet would take the node down for a provisioning
// step that grants no privilege.
func (n *Node) scopeProblems(r *roster.Roster) []string {
	node, ok := r.Lookup(n.cfg.NodeID)
	if !ok {
		return []string{fmt.Sprintf("node %q is not in roster seq %d", n.cfg.NodeID, r.Seq)}
	}
	local := []agenttok.Scope{}
	if n.agents != nil {
		local = n.agents.Scopes()
	}
	humans := make([]string, 0, len(r.Humans))
	for _, h := range r.Humans {
		humans = append(humans, h.ID)
	}
	// The refusal is the shared decision (startcheck.OutOfScope), which
	// `a2a doctor` calls too, so the node and the doctor cannot disagree about
	// a scope. The other direction - a roster agent with no local token - is a
	// warning here and there.
	out := startcheck.OutOfScope(r.Seq, n.cfg.NodeID, humans, node.Agents, local)
	if missing := startcheck.UnspokenFor(n.cfg.NodeID, node.Agents, local); len(missing) > 0 {
		n.log.Warn(startcheck.UnspokenForSentence(missing), "agents", strings.Join(missing, ","), "where", "run/agents/<agent>.token")
	}
	return out
}

func mustParseEncPublic(s string) []byte {
	pub, err := identity.ParseEncKey(s)
	if err != nil {
		// An unparsable key cannot be resolved; the caller treats that as fatal,
		// which is the same answer the parse error deserves.
		return nil
	}
	return pub.Bytes()
}
