// Package delegationfirstprofile implements the offline first-deployment
// profile checks, caller approval signing, and complete coverage checks of the
// Stage 4.1 protected delegation design (sections 3.1, 3.2, 6.2, 6.3 and 7.2).
package delegationfirstprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

// ErrInvalid marks every refusal in this package.
var ErrInvalid = errors.New("invalid first-deployment profile")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// CheckRosterPins checks that p names the same roster sequence and digest as
// the authenticated roster whose signed bytes are rosterRaw (design section
// 7.1).
func CheckRosterPins(p *delegationpolicy.Policy, rosterRaw []byte, r *roster.Roster) error {
	if p == nil || r == nil || len(rosterRaw) == 0 {
		return invalidf("a policy, raw roster and authenticated roster are required")
	}
	if p.RosterSeq <= 0 || uint64(p.RosterSeq) != r.Seq {
		return invalidf("policy roster_seq %d does not match the authenticated roster seq %d", p.RosterSeq, r.Seq)
	}
	digest, err := roster.Hash(rosterRaw)
	if err != nil {
		return invalidf("roster digest: %v", err)
	}
	if p.RosterDigest != digest {
		return invalidf("policy roster_digest %s does not match the authenticated roster digest %s", p.RosterDigest, digest)
	}
	return nil
}

// CheckRosterPinsWithHistory accepts either the exact roster pin match or an
// authenticated pure renewal of the roster the policy pinned. In the renewal
// case pinnedRaw is the raw document of the roster at policy.RosterSeq as
// returned by the authenticated roster store history: its digest must equal
// policy.RosterDigest, it must parse to policy.RosterSeq, the current roster
// must be newer, and the two documents must have identical content (only seq,
// prev, issued_at and signatures may differ). Any other difference is refused.
func CheckRosterPinsWithHistory(p *delegationpolicy.Policy, rosterRaw []byte, r *roster.Roster, pinnedRaw []byte) error {
	if p == nil || r == nil || len(rosterRaw) == 0 {
		return invalidf("a policy, raw roster and authenticated roster are required")
	}
	if err := CheckRosterPins(p, rosterRaw, r); err == nil {
		return nil
	}
	if len(pinnedRaw) == 0 {
		return invalidf("policy roster_seq %d is not the authenticated roster seq %d, and the authenticated pinned roster raw is required for a pure renewal",
			p.RosterSeq, r.Seq)
	}
	pinnedDigest, err := roster.Hash(pinnedRaw)
	if err != nil {
		return invalidf("pinned roster digest: %v", err)
	}
	if p.RosterDigest != pinnedDigest {
		return invalidf("policy roster_digest %s does not match the pinned roster digest %s", p.RosterDigest, pinnedDigest)
	}
	if p.RosterSeq <= 0 {
		return invalidf("policy roster_seq %d is not a valid pinned roster sequence", p.RosterSeq)
	}
	pinned, err := roster.Parse(pinnedRaw)
	if err != nil {
		return invalidf("pinned roster: %v", err)
	}
	if uint64(p.RosterSeq) != pinned.Seq {
		return invalidf("policy roster_seq %d does not match the pinned roster seq %d", p.RosterSeq, pinned.Seq)
	}
	if r.Seq <= pinned.Seq {
		return invalidf("policy roster_seq %d pins roster seq %d, and the authenticated roster seq %d is not newer",
			p.RosterSeq, pinned.Seq, r.Seq)
	}
	same, err := roster.SameContent(pinnedRaw, rosterRaw)
	if err != nil {
		return invalidf("roster content comparison: %v", err)
	}
	if !same {
		return invalidf("roster content changed after policy roster_seq %d; only a pure renewal with identical content is accepted", p.RosterSeq)
	}
	return nil
}

// CheckRosterPinsWithStore checks the exact roster pin, or accepts a pure
// renewal when the roster store authenticates the pinned document from history
// and records no unresolved fork. A fork refuses only the history-based
// renewal exception; an exact pin match is unchanged.
func CheckRosterPinsWithStore(p *delegationpolicy.Policy, rosterRaw []byte, r *roster.Roster, rs *roster.Store) error {
	if err := CheckRosterPins(p, rosterRaw, r); err == nil {
		return nil
	}
	if p == nil || r == nil || len(rosterRaw) == 0 {
		return invalidf("a policy, raw roster and authenticated roster are required")
	}
	if rs == nil {
		return CheckRosterPinsWithHistory(p, rosterRaw, r, nil)
	}
	if f := rs.Fork(); f != nil {
		return invalidf("roster has an unresolved fork at seq %d; the pure-renewal history exception is refused", f.Seq)
	}
	if p.RosterSeq <= 0 {
		return CheckRosterPinsWithHistory(p, rosterRaw, r, nil)
	}
	pinnedRaw, err := rs.RenewalHistoryRaw(uint64(p.RosterSeq))
	if err != nil {
		pinnedRaw = nil
	}
	return CheckRosterPinsWithHistory(p, rosterRaw, r, pinnedRaw)
}

// CheckPolicy checks a policy against the authenticated roster for the
// first-deployment profile: rule shape, one enabled rule per issuer node,
// distinct enabled selector scopes, key separation, and selector scope.
func CheckPolicy(p *delegationpolicy.Policy, r *roster.Roster) error {
	if p == nil || r == nil {
		return invalidf("a policy and an authenticated roster are required")
	}
	if len(p.Rules) == 0 {
		return invalidf("a policy must contain at least one rule")
	}
	type rosterKey struct {
		label string
		fp    string
	}
	rosterKeys := make([]rosterKey, 0, len(r.Nodes)*2)
	for i := range r.Nodes {
		node := &r.Nodes[i]
		if node.SignKey != "" {
			pub, err := identity.ParseSignKey(node.SignKey)
			if err != nil || identity.SignKeyString(pub) != node.SignKey {
				return invalidf("roster node %q has an invalid sign_key", node.ID)
			}
			rosterKeys = append(rosterKeys, rosterKey{
				label: fmt.Sprintf("roster node %q sign_key", node.ID),
				fp:    identity.Fingerprint(pub),
			})
		}
		for agent, keyStr := range node.AgentKeys {
			if keyStr == "" {
				continue
			}
			apub, err := identity.ParseSignKey(keyStr)
			if err != nil || identity.SignKeyString(apub) != keyStr {
				return invalidf("roster node %q agent_key for %q is invalid", node.ID, agent)
			}
			rosterKeys = append(rosterKeys, rosterKey{
				label: fmt.Sprintf("roster node %q agent_keys value for %q", node.ID, agent),
				fp:    identity.Fingerprint(apub),
			})
		}
	}

	issuerRules := map[string]string{}
	selectorScopes := map[string]string{}
	scopeDigests := map[string]string{}
	keyOwners := map[string]string{}
	for i := range p.Rules {
		rule := &p.Rules[i]
		if !validRuleID(rule.RuleID) {
			return invalidf("rule %q: rule_id must be nonempty printable ASCII within 128 bytes without whitespace", rule.RuleID)
		}
		if rule.Operation != "send.text" {
			return invalidf("rule %q: operation must be send.text, got %q", rule.RuleID, rule.Operation)
		}
		if rule.MessageKind != "msg.text" {
			return invalidf("rule %q: message_kind must be msg.text, got %q", rule.RuleID, rule.MessageKind)
		}
		if rule.Freshness != "fresh" {
			return invalidf("rule %q: freshness must be fresh (bounded is refused)", rule.RuleID)
		}
		if rule.MaxDepth != 0 {
			return invalidf("rule %q: max_depth must be 0", rule.RuleID)
		}
		if rule.MaxLifetimeSeconds < 1 || rule.MaxLifetimeSeconds > 120 {
			return invalidf("rule %q: max_lifetime_seconds must be 1 through 120", rule.RuleID)
		}
		if rule.Issuer != rule.StatusNode {
			return invalidf("rule %q: issuer must equal status_node", rule.RuleID)
		}
		if rule.SubjectAgent != rule.RepresentedAgent {
			return invalidf("rule %q: subject_agent must equal represented_agent", rule.RuleID)
		}

		issuerPub, err := identity.ParseSignKey(rule.IssuerKey)
		if err != nil || identity.SignKeyString(issuerPub) != rule.IssuerKey {
			return invalidf("rule %q: issuer_key must be a canonical ed25519:<hex> key", rule.RuleID)
		}
		callerPub, err := identity.ParseSignKey(rule.CallerKey)
		if err != nil || identity.SignKeyString(callerPub) != rule.CallerKey {
			return invalidf("rule %q: caller_key must be a canonical ed25519:<hex> key", rule.RuleID)
		}
		statusPub, err := identity.ParseSignKey(rule.StatusKey)
		if err != nil || identity.SignKeyString(statusPub) != rule.StatusKey {
			return invalidf("rule %q: status_key must be a canonical ed25519:<hex> key", rule.RuleID)
		}
		issuerFP := identity.Fingerprint(issuerPub)
		callerFP := identity.Fingerprint(callerPub)
		statusFP := identity.Fingerprint(statusPub)
		if issuerFP == callerFP || issuerFP == statusFP || callerFP == statusFP {
			return invalidf("rule %q: issuer_key, caller_key and status_key must be pairwise distinct", rule.RuleID)
		}
		for _, entry := range []struct{ purpose, fp string }{
			{"issuer_key", issuerFP},
			{"caller_key", callerFP},
			{"status_key", statusFP},
		} {
			purpose, fp := entry.purpose, entry.fp
			if other, ok := keyOwners[fp]; ok && other != purpose {
				return invalidf("rule %q: a key is registered as both %s and %s", rule.RuleID, other, purpose)
			}
			keyOwners[fp] = purpose
			if fp == p.KeyID {
				return invalidf("rule %q: %s must differ from the policy key_id", rule.RuleID, purpose)
			}
			for _, rk := range rosterKeys {
				if fp == rk.fp {
					return invalidf("rule %q: %s reuses the %s", rule.RuleID, purpose, rk.label)
				}
			}
		}

		if !rule.Enabled {
			continue
		}
		digest, err := ScopeDigest(p, *rule)
		if err != nil {
			return err
		}
		if other, ok := scopeDigests[digest]; ok {
			return invalidf("enabled rules %q and %q share scope digest %s", other, rule.RuleID, digest)
		}
		scopeDigests[digest] = rule.RuleID
		selector := strings.Join([]string{
			rule.Operation, rule.MessageKind, rule.RepresentedAgent, rule.DestinationAgent,
		}, "\x00")
		if other, ok := selectorScopes[selector]; ok {
			return invalidf("enabled rules %q and %q share a selector scope", other, rule.RuleID)
		}
		selectorScopes[selector] = rule.RuleID
		if other, ok := issuerRules[rule.Issuer]; ok {
			return invalidf("enabled rules %q and %q share issuer node %q", other, rule.RuleID, rule.Issuer)
		}
		issuerRules[rule.Issuer] = rule.RuleID
	}

	for i := range p.Rules {
		rule := &p.Rules[i]
		subject, ok := r.Lookup(rule.SubjectNode)
		if !ok {
			return invalidf("rule %q: subject_node %q is not in the roster", rule.RuleID, rule.SubjectNode)
		}
		audience, ok := r.Lookup(rule.AudienceNode)
		if !ok {
			return invalidf("rule %q: audience_node %q is not in the roster", rule.RuleID, rule.AudienceNode)
		}
		if hosts := hostsOf(r, rule.RepresentedAgent); len(hosts) != 1 || hosts[0] != subject.ID {
			return invalidf("rule %q: selector scope requires represented agent %q to be hosted only by subject_node %q",
				rule.RuleID, rule.RepresentedAgent, rule.SubjectNode)
		}
		if hosts := hostsOf(r, rule.DestinationAgent); len(hosts) != 1 || hosts[0] != audience.ID {
			return invalidf("rule %q: selector scope requires destination agent %q to be hosted only by audience_node %q",
				rule.RuleID, rule.DestinationAgent, rule.AudienceNode)
		}
		issuer, ok := r.Lookup(rule.Issuer)
		if !ok {
			return invalidf("rule %q: issuer node %q is not in the roster", rule.RuleID, rule.Issuer)
		}
		if _, ok := r.Lookup(rule.StatusNode); !ok {
			return invalidf("rule %q: status node %q is not in the roster", rule.RuleID, rule.StatusNode)
		}
		if nodeHosts(issuer, rule.RepresentedAgent) || nodeHosts(issuer, rule.DestinationAgent) {
			return invalidf("rule %q: selector scope requires issuer node %q to host neither agent",
				rule.RuleID, rule.Issuer)
		}
	}
	return nil
}

func validRuleID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func nodeHosts(n *roster.Node, agent string) bool {
	for _, a := range n.Agents {
		if a == agent {
			return true
		}
	}
	return false
}

func hostsOf(r *roster.Roster, agent string) []string {
	var hosts []string
	for i := range r.Nodes {
		if nodeHosts(&r.Nodes[i], agent) {
			hosts = append(hosts, r.Nodes[i].ID)
		}
	}
	return hosts
}

type scopeDocument struct {
	Domain             string `json:"domain"`
	RuleID             string `json:"rule_id"`
	SubjectNode        string `json:"subject_node"`
	SubjectAgent       string `json:"subject_agent"`
	RepresentedAgent   string `json:"represented_agent"`
	CallerKey          string `json:"caller_key"`
	Operation          string `json:"operation"`
	MessageKind        string `json:"message_kind"`
	Freshness          string `json:"freshness"`
	MaxDepth           int64  `json:"max_depth"`
	MaxLifetimeSeconds int64  `json:"max_lifetime_seconds"`
	Issuer             string `json:"issuer"`
	AudienceNode       string `json:"audience_node"`
	DestinationAgent   string `json:"destination_agent"`
}

// ScopeDigest is the approved caller scope digest of section 6.2: SHA-256 over
// the JCS encoding of the scope members, prefixed "sha256:".
func ScopeDigest(p *delegationpolicy.Policy, rule delegationpolicy.Rule) (string, error) {
	if p == nil {
		return "", invalidf("nil policy")
	}
	doc := scopeDocument{
		Domain:             p.Domain,
		RuleID:             rule.RuleID,
		SubjectNode:        rule.SubjectNode,
		SubjectAgent:       rule.SubjectAgent,
		RepresentedAgent:   rule.RepresentedAgent,
		CallerKey:          rule.CallerKey,
		Operation:          rule.Operation,
		MessageKind:        rule.MessageKind,
		Freshness:          rule.Freshness,
		MaxDepth:           rule.MaxDepth,
		MaxLifetimeSeconds: rule.MaxLifetimeSeconds,
		Issuer:             rule.Issuer,
		AudienceNode:       rule.AudienceNode,
		DestinationAgent:   rule.DestinationAgent,
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return "", invalidf("scope digest: %v", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
